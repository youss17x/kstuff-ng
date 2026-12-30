#include "fpkg_msgbuf_backend.h"
#include "diag.h"
#include "fpkg_msgbuf_layout.h"
#include "fpkg_msgbuf_profile.h"
#include "a53_transport.h"
#include "fpkg_bootstrap_common.h"
#include <ps5/klog.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "utils.h"

extern uint64_t sceKernelReadTsc(void);
extern const uint8_t fpkg_msgbuf_blob_common_start[];
extern const uint8_t fpkg_msgbuf_blob_common_end[];
extern const uint8_t fpkg_alias_blob_common_start[];
extern const uint8_t fpkg_alias_blob_common_end[];

_Static_assert(FPKG_BOOTSTRAP_RECORD_COUNT == FPKG_MSGBUF_RECORD_COUNT,
               "MSGBUF worker record count");
_Static_assert(sizeof(struct fpkg_bootstrap_record) == 16,
               "MSGBUF record ABI");

_Static_assert(MSGBUF_NEW_TABLE_PUBLISH_SIZE == 0x18U &&
               MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX >=
                   MSGBUF_DECI_PREFIX_SIZE + 0x20U &&
               MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX + 0x18U + 0x117U <
                   MSGBUF_NEW_TABLE_SNAPSHOT_SIZE &&
               MSGBUF_NEW_TABLE_PUBLISH_OFF_1200 -
                   MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX +
                   MSGBUF_NEW_TABLE_SNAPSHOT_SIZE <=
                   MSGBUF_NEW_TABLE_READ_LANDING_OFF &&
               MSGBUF_NEW_TABLE_READ_LANDING_OFF < 0x2000U,
               "11.60+ table publication suffix bounds");
_Static_assert(MSGBUF_NEW_WORKER_VA_1160 + MSGBUF_NEW_MAX_LANDING_SPAN <=
                   0x123000U &&
               MSGBUF_NEW_WORKER_VA_1200 + MSGBUF_NEW_MAX_LANDING_SPAN <=
                   0x124000U,
               "11.60+ GET_MSGBUF worker must fit dev text page tail");
_Static_assert(MSGBUF_NEW_WORKER_VA_1160 - MSGBUF_DECI_PREFIX_SIZE >=
                   0x1225a0U &&
               MSGBUF_NEW_WORKER_VA_1200 - MSGBUF_DECI_PREFIX_SIZE >=
                   0x1235a0U,
               "GET_MSGBUF response must start after the dev text image");
_Static_assert(MSGBUF_NEW_WORKER_VA_12_13_DEVKIT -
                   MSGBUF_DECI_PREFIX_SIZE >= 0x12459dU + 0x80U &&
               MSGBUF_NEW_WORKER_VA_12_13_DEVKIT +
                   MSGBUF_WORKER_UPLOAD_SIZE + 0x8cU <= 0x125000U,
               "12.x/13.x devkit worker and DMA spill must fit mapped text tail");
_Static_assert(MSGBUF_WORKER_UPLOAD_SIZE <= MSGBUF_NEW_MAX_LANDING_SPAN &&
               MSGBUF_NEW_WORKER_VA_1160 +
                   MSGBUF_WORKER_UPLOAD_SIZE <= 0x123000U &&
               MSGBUF_NEW_WORKER_VA_1200 +
                   MSGBUF_WORKER_UPLOAD_SIZE <= 0x124000U,
               "GET_MSGBUF worker and table publication bounds");

static int read_dispatch_window(const struct fpkg_msgbuf_address_profile *profile,
                                uint64_t publish_pa,
                                uint8_t *window) {
    const uint32_t size = MSGBUF_NEW_TABLE_SNAPSHOT_SIZE;
    const int rc = a53_transport_msgbuf_read_window(
        profile->firmware, publish_pa - MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX,
        window, size);
    if (rc != 0) {
        klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE table window read failed: rc=%d size=0x%x\n",
               rc, size);
        return -1;
    }
    const size_t entry_off = MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX - 8U;
    uint64_t command_type, command_size, stock_handler;
    memcpy(&command_type, window + entry_off + 8, 8);
    memcpy(&command_size, window + entry_off + 0x10, 8);
    memcpy(&stock_handler, window + entry_off + 0x18, 8);
    if (command_type != 0x01050030U || command_size != 0x28U ||
        stock_handler != profile->handler_va) {
        klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE table entry mismatch: type=0x%llx "
               "size=0x%llx handler=0x%llx\n",
               (unsigned long long)command_type,
               (unsigned long long)command_size,
               (unsigned long long)stock_handler);
        return -1;
    }
    const uint32_t types[2] = {0x01040021U, 0x01190201U};
    const uint64_t handlers[2] = {profile->read_memory_handler_va,
                                  profile->msgbuf_handler_va};
    const size_t offsets[2] = {entry_off - 0x40U,
                               entry_off + 0x20U};
    for (unsigned i = 0; i < 2; ++i) {
        memcpy(&command_type, window + offsets[i] + 8, 8);
        memcpy(&command_size, window + offsets[i] + 0x10, 8);
        memcpy(&stock_handler, window + offsets[i] + 0x18, 8);
        if (command_type != types[i] || command_size != 0x28U ||
            stock_handler != handlers[i]) {
            klog_printf("kstuff-ng: fpkg: [!] A53 dispatch entry %u mismatch: type=0x%llx "
                   "size=0x%llx handler=0x%llx\n", i,
                   (unsigned long long)command_type,
                   (unsigned long long)command_size,
                   (unsigned long long)stock_handler);
            return -1;
        }
    }
    uint32_t terminator;
    memcpy(&terminator, window + entry_off + 0x68U, sizeof(terminator));
    if (terminator != 0x01ffffffU) {
        klog_printf("kstuff-ng: fpkg: [!] A53 dispatch terminator mismatch: 0x%08x\n", terminator);
        return -1;
    }
    return 0;
}

/* 14.23 alias-L2 bootstrap: the MP4 far-write aperture is closed on this
 * firmware, so the worker is uploaded into the DMA buffer and executed
 * through race-rewritten L2 aliases + GET_MMU dispatch gate. The worker
 * restores the full dispatch window from the plan snapshot. */
#define ALIAS_1423_L2_TABLE_VA    0x102000ULL
#define ALIAS_1423_L1_ENTRY_VA    0x100008ULL
#define ALIAS_1423_DISPATCH_VA    0x11F1D0ULL
#define ALIAS_1423_DISPATCH_LEN   0x290U
#define ALIAS_1423_UXN_BIT        0x0040000000000000ULL
#define ALIAS_1423_EXEC_DESC      0x780007D1ULL
#define ALIAS_1423_STOCK_TEST     0x79000741ULL
#define ALIAS_1423_STOCK_EXEC     0x79200741ULL
#define ALIAS_1423_EXEC_VA        0x79200C00ULL
#define ALIAS_1423_BLOB_OFF       0xC00U
#define ALIAS_1423_BLOB_SIZE      0x3B8U
#define ALIAS_1423_CONFIG_OFF     0x380U
#define ALIAS_1423_T_EXEC         0x88002E38ULL
/* L2[0x1CC] (VA 0x79800000) aliases PA 0x88000000 with AttrIdx4 Normal WB.
 * Writing the dispatch gate through this cacheable alias keeps the A53
 * data cache coherent with the low dispatch VA, even after a warm restart. */
#define ALIAS_1423_L2_DISP_IDX    0x1CCU
#define ALIAS_1423_L2_DISP_DESC   0x88000751ULL
#define ALIAS_1423_T_L2_DISP      0x88002E50ULL
#define ALIAS_1423_GATE_VA        0x11F2A0ULL
#define ALIAS_1423_T_GATE         0x7981F2A0ULL
#define ALIAS_1423_READ_SPAN      0x1000ULL

/* Pre-race stock window: copy up to 0x120000 (~128 KiB) instead of 0x19E000
 * (~647 KiB). All L1/L2 checks and dispatch snapshot fit below 0x11F460. */
enum {
    ALIAS_1423_PRE_READ_BASE = (int)ALIAS_1423_L1_ENTRY_VA,
    ALIAS_1423_PRE_READ_END = (int)(ALIAS_1423_DISPATCH_VA +
                                    ALIAS_1423_DISPATCH_LEN),
    ALIAS_1423_PRE_READ_LANDING = 0x120000,
    ALIAS_1423_PRE_READ_SIZE = ALIAS_1423_PRE_READ_END -
                               ALIAS_1423_PRE_READ_BASE,
};

_Static_assert(ALIAS_1423_PRE_READ_END > ALIAS_1423_PRE_READ_BASE &&
               ALIAS_1423_PRE_READ_LANDING >= ALIAS_1423_PRE_READ_END,
               "alias-1423 pre-race window bounds");
_Static_assert(ALIAS_1423_PRE_READ_SIZE <= 0x20000,
               "alias-1423 pre-race window unexpectedly large");
_Static_assert(ALIAS_1423_L2_TABLE_VA + 0x1C0U * 8U >=
                   ALIAS_1423_PRE_READ_BASE &&
               ALIAS_1423_L2_TABLE_VA + 0x1C9U * 8U + 8U <=
                   ALIAS_1423_PRE_READ_END,
               "alias-1423 L2 checks must fit the merged window");
_Static_assert(ALIAS_1423_DISPATCH_VA + ALIAS_1423_DISPATCH_LEN ==
                   ALIAS_1423_PRE_READ_END,
               "alias-1423 dispatch snapshot must end the merged window");

static int alias_1423_read_and_check_stock(uint8_t *snapshot,
                                           size_t snapshot_size) {
    uint8_t *pre = malloc(ALIAS_1423_PRE_READ_SIZE);
    if (!pre) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 pre-race window allocation failed\n");
        return -1;
    }
    const int read_rc = a53_transport_alias_read_1423(
        ALIAS_1423_PRE_READ_BASE, ALIAS_1423_PRE_READ_LANDING, pre,
        ALIAS_1423_PRE_READ_SIZE);
    if (read_rc != 0) {
        free(pre);
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 stock pre-race read failed\n");
        return -1;
    }
    uint64_t l1 = 0, buf_desc = 0, test_desc = 0, exec_desc = 0;
    memcpy(&l1, pre + (size_t)(ALIAS_1423_L1_ENTRY_VA - ALIAS_1423_PRE_READ_BASE),
           sizeof(l1));
    memcpy(&buf_desc,
           pre + (size_t)(ALIAS_1423_L2_TABLE_VA + 0x1C0U * 8U -
                          ALIAS_1423_PRE_READ_BASE),
           sizeof(buf_desc));
    memcpy(&test_desc,
           pre + (size_t)(ALIAS_1423_L2_TABLE_VA + 0x1C8U * 8U -
                          ALIAS_1423_PRE_READ_BASE),
           sizeof(test_desc));
    memcpy(&exec_desc,
           pre + (size_t)(ALIAS_1423_L2_TABLE_VA + 0x1C9U * 8U -
                          ALIAS_1423_PRE_READ_BASE),
           sizeof(exec_desc));
    memcpy(snapshot,
           pre + (size_t)(ALIAS_1423_DISPATCH_VA - ALIAS_1423_PRE_READ_BASE),
           snapshot_size);
    free(pre);

    if ((l1 & 3ULL) != 3ULL ||
        (l1 & 0x0000FFFFFFFFF000ULL) != 0x88002000ULL) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 L1[1] mismatch: 0x%llx\n",
                    (unsigned long long)l1);
        return -1;
    }
    if ((buf_desc & ~ALIAS_1423_UXN_BIT) != 0x78000741ULL ||
        (test_desc & ~ALIAS_1423_UXN_BIT) != ALIAS_1423_STOCK_TEST ||
        (exec_desc & ~ALIAS_1423_UXN_BIT) != ALIAS_1423_STOCK_EXEC) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 L2 table is not stock: "
                    "buf=0x%llx test=0x%llx exec=0x%llx\n",
                    (unsigned long long)buf_desc,
                    (unsigned long long)test_desc,
                    (unsigned long long)exec_desc);
        return -1;
    }
    uint64_t type = 0, size = 0, handler = 0;
    const size_t bb = 0x11F258U - (size_t)ALIAS_1423_DISPATCH_VA;
    const size_t mm = 0x11F298U - (size_t)ALIAS_1423_DISPATCH_VA;
    memcpy(&type, snapshot + bb + 8, 8);
    memcpy(&size, snapshot + bb + 0x10, 8);
    memcpy(&handler, snapshot + bb + 0x18, 8);
    if (type != 0x01050030ULL || size != 0x28ULL || handler != 0x111698ULL) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 GET_BACKTRACE stock mismatch\n");
        return -1;
    }
    memcpy(&type, snapshot + mm + 8, 8);
    memcpy(&size, snapshot + mm + 0x10, 8);
    memcpy(&handler, snapshot + mm + 0x18, 8);
    if (type != 0x01200021ULL || size != 0x30ULL || handler != 0x111908ULL) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 GET_MMU stock mismatch\n");
        return -1;
    }
    return 0;
}

static int alias_1423_upload_worker(
        const struct fpkg_msgbuf_address_profile *profile, uint32_t plan_size) {
    uint8_t blob[ALIAS_1423_BLOB_SIZE];
    uint8_t verify[ALIAS_1423_BLOB_SIZE];
    memcpy(blob, fpkg_alias_blob_common_start, sizeof(blob));
    struct fpkg_bootstrap_worker_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.request_bytes = plan_size;
    cfg.restore_words = ALIAS_1423_DISPATCH_LEN / 8U;
    cfg.response_va = profile->response_va;
    cfg.restore_va = ALIAS_1423_DISPATCH_VA;
    memcpy(blob + ALIAS_1423_CONFIG_OFF, &cfg, sizeof(cfg));
    if (a53_transport_alias_dma_write_1423(ALIAS_1423_BLOB_OFF, blob,
                                           sizeof(blob)) != 0 ||
        a53_transport_alias_dma_read_1423(ALIAS_1423_BLOB_OFF, verify,
                                          sizeof(verify)) != 0 ||
        memcmp(verify, blob, sizeof(blob)) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 DMA worker upload failed\n");
        return -1;
    }
    return 0;
}

/* Race L2[0x1C9] (exec alias) and L2[0x1CC] (cacheable dispatch alias),
 * then verify both descriptors from one 4 KiB read before racing the gate. */
static int alias_1423_install_aliases(void) {
    enum {
        PTE_WINDOW_BASE = (int)(ALIAS_1423_L2_TABLE_VA + 0x1C9U * 8U),
        PTE_WINDOW_END = (int)(ALIAS_1423_L2_TABLE_VA +
                               (ALIAS_1423_L2_DISP_IDX + 1U) * 8U),
        PTE_WINDOW_SIZE = PTE_WINDOW_END - PTE_WINDOW_BASE,
        PTE_EXEC_OFFSET = 0,
        PTE_DISP_OFFSET = (int)(ALIAS_1423_L2_TABLE_VA +
                                ALIAS_1423_L2_DISP_IDX * 8U) -
                          PTE_WINDOW_BASE,
    };
    _Static_assert(PTE_WINDOW_SIZE == 0x20,
                   "alias-1423 merged PTE window size");
    _Static_assert(PTE_DISP_OFFSET + 8 <= PTE_WINDOW_SIZE,
                   "alias-1423 merged PTE fields");

    uint8_t window[PTE_WINDOW_SIZE];
    uint64_t merged_exec = 0, merged_disp = 0;
    int exec_ok = 0, disp_ok = 0;
    for (unsigned attempt = 1;
         attempt <= 3 && !(exec_ok && disp_ok); attempt++) {
        if (!exec_ok &&
            a53_transport_alias_race_1423(ALIAS_1423_T_EXEC,
                                          (uint32_t)ALIAS_1423_EXEC_DESC) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] alias-1423 exec alias race failed\n");
            return -1;
        }
        if (!disp_ok &&
            a53_transport_alias_race_1423(ALIAS_1423_T_L2_DISP,
                                          (uint32_t)ALIAS_1423_L2_DISP_DESC) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] alias-1423 dispatch alias race failed\n");
            return -1;
        }
        memset(window, 0, sizeof(window));
        if (a53_transport_alias_read_1423(
                (uint64_t)PTE_WINDOW_BASE,
                (uint64_t)PTE_WINDOW_BASE + ALIAS_1423_READ_SPAN,
                window, sizeof(window)) != 0)
            break;
        memcpy(&merged_exec, window + PTE_EXEC_OFFSET, sizeof(merged_exec));
        memcpy(&merged_disp, window + PTE_DISP_OFFSET, sizeof(merged_disp));
        exec_ok = merged_exec == ALIAS_1423_EXEC_DESC;
        disp_ok = merged_disp == ALIAS_1423_L2_DISP_DESC;
        if (!exec_ok)
            klog_printf("kstuff-ng: fpkg: alias-1423 exec race retry %u merged readback 0x%llx\n",
                        attempt, (unsigned long long)merged_exec);
        if (!disp_ok)
            klog_printf("kstuff-ng: fpkg: alias-1423 dispatch alias race retry %u merged readback 0x%llx\n",
                        attempt, (unsigned long long)merged_disp);
    }
    if (!exec_ok) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 exec alias merged readback failed: 0x%llx\n",
                    (unsigned long long)merged_exec);
        return -1;
    }
    if (!disp_ok) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 dispatch alias merged PTE readback: 0x%llx\n",
                    (unsigned long long)merged_disp);
        return -1;
    }
    klog_printf("kstuff-ng: fpkg: alias-1423 merged exec/dispatch PTE readback ok\n");
    return 0;
}

static int alias_1423_install_gate(void) {
    uint32_t gate[6] = {0};
    for (unsigned attempt = 1; attempt <= 3; attempt++) {
        if (a53_transport_alias_race_1423(ALIAS_1423_T_GATE,
                                          (uint32_t)ALIAS_1423_EXEC_VA) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] alias-1423 dispatch gate race failed\n");
            return -1;
        }
        /* The gate write now goes through the cacheable 0x79800000 alias,
         * so the low-VA readback and the A53 dispatcher see the new entry
         * without a cache eviction read. */
        memset(gate, 0, sizeof(gate));
        if (a53_transport_alias_read_1423(
                ALIAS_1423_GATE_VA, ALIAS_1423_GATE_VA + ALIAS_1423_READ_SPAN,
                gate, sizeof(gate)) != 0)
            break;
        if (gate[0] == 0x28U && gate[1] == 0x28U &&
            gate[2] == 0x02050030U && gate[3] == 0U &&
            gate[4] == (uint32_t)ALIAS_1423_EXEC_VA && gate[5] == 0U)
            return 0;
        klog_printf("kstuff-ng: fpkg: alias-1423 gate race retry %u readback: "
                    "%x %x %x %x %x %x\n", attempt,
                    gate[0], gate[1], gate[2], gate[3], gate[4], gate[5]);
        if (!(gate[0] == 0x01200021U && gate[1] == 0U &&
              gate[2] == 0x30U && gate[3] == 0U &&
              gate[4] == 0x111908U && gate[5] == 0U))
            break;
    }
    klog_printf("kstuff-ng: fpkg: [!] alias-1423 gate readback mismatch: "
                "%x %x %x %x %x %x\n",
                gate[0], gate[1], gate[2], gate[3], gate[4], gate[5]);
    return -1;
}

static int alias_install_1423(const struct fpkg_msgbuf_address_profile *profile,
                              const struct fpkg_bootstrap_record *records,
                              uint32_t count) {
    extern uint64_t sceKernelReadTsc(void);
    enum { REQUEST_SIZE = 0x7A8U, PLAN_SIZE = 0x740U,
           RESTORE_OFF = 0x10U + FPKG_BOOTSTRAP_COUNT * 16U,
           RESPONSE_RESULT_OFF = 0x58U };
    _Static_assert(sizeof(struct fpkg_bootstrap_deci_plan) == RESTORE_OFF,
                   "alias plan header/records layout");
    _Static_assert(RESTORE_OFF + ALIAS_1423_DISPATCH_LEN == PLAN_SIZE,
                   "alias plan snapshot layout");
    _Static_assert(REQUEST_SIZE == 0x68U + PLAN_SIZE,
                   "alias request layout");
    if (!profile || !records || count != FPKG_BOOTSTRAP_RECORD_COUNT ||
        (profile->firmware != 0x14200000U &&
         profile->firmware != 0x14220000U &&
         profile->firmware != 0x14230000U &&
         profile->firmware != 0x14400000U &&
         profile->firmware != 0x14420000U)) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 invalid backend arguments\n");
        return FPKG_PATCH_FAILURE;
    }
    if ((uintptr_t)fpkg_alias_blob_common_end -
            (uintptr_t)fpkg_alias_blob_common_start != ALIAS_1423_BLOB_SIZE) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 worker blob size mismatch\n");
        return FPKG_PATCH_FAILURE;
    }
    const struct fpkg_bootstrap_address_range ranges[] = {
        {0x04e00000ULL, 0x04f00000ULL},
        {0x06400000ULL, 0x06500000ULL},
    };
    uint32_t invalid_index = 0;
    if (!fpkg_bootstrap_validate_records(records, count, ranges,
            sizeof(ranges) / sizeof(ranges[0]), &invalid_index)) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 record %u has unexpected VA 0x%lx\n",
                    invalid_index, (unsigned long)records[invalid_index].address);
        return FPKG_PATCH_FAILURE;
    }
    uint8_t snapshot[ALIAS_1423_DISPATCH_LEN];
    if (alias_1423_read_and_check_stock(snapshot, sizeof(snapshot)) != 0 ||
        alias_1423_upload_worker(profile, PLAN_SIZE) != 0)
        return FPKG_PATCH_FAILURE;

    /* From here on A53 page tables are mutated: any failure needs a reboot. */
    klog_printf("kstuff-ng: fpkg: alias-1423 race R-X L2[0x1C9] -> 0x%llx and L2[0x1CC] -> 0x%llx\n",
                (unsigned long long)ALIAS_1423_EXEC_DESC,
                (unsigned long long)ALIAS_1423_L2_DISP_DESC);
    if (alias_1423_install_aliases() != 0 ||
        alias_1423_install_gate() != 0)
        return FPKG_PATCH_REBOOT_REQUIRED;

    const uint64_t nonce = sceKernelReadTsc() ^
                           ((uint64_t)profile->firmware << 24) ^
                           0x1423A5A55A5A1423ULL;
    struct fpkg_bootstrap_worker_result reply;
    klog_printf("kstuff-ng: fpkg: alias-1423 invoke worker via %x/%x\n",
                (unsigned)ALIAS_1423_EXEC_VA, 0x28U);
    if (a53_transport_alias_invoke_worker_1423(
            records, count, snapshot, sizeof(snapshot), nonce, &reply) != 0) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 worker invocation failed\n");
        return FPKG_PATCH_REBOOT_REQUIRED;
    }
    klog_printf("kstuff-ng: fpkg: alias-1423 worker nonce=%llx marker=0x%08x "
                "status=%u index=%u verified=%u publications=%u\n",
                (unsigned long long)reply.nonce, reply.marker,
                reply.status, reply.index, reply.verified,
                reply.publications);
    if (reply.nonce != nonce || reply.marker != 0xC0DE0001U ||
        reply.status != 0U || reply.index != FPKG_BOOTSTRAP_COUNT ||
        reply.verified != FPKG_BOOTSTRAP_COUNT ||
        reply.publications != 4U) {
        klog_printf("kstuff-ng: fpkg: [!] alias-1423 worker result invalid\n");
        return FPKG_PATCH_REBOOT_REQUIRED;
    }
    return FPKG_PATCH_SUCCESS;
}

static int msgbuf_install(void *context,
                           const struct fpkg_bootstrap_record *records,
                           uint32_t count) {
    const struct fpkg_msgbuf_address_profile *profile = context;
    if (!profile || !records ||
        count != FPKG_BOOTSTRAP_RECORD_COUNT)
        return -1;
    /* 14.20 measured: the far-write publish is accepted but never reaches the
     * A53 (stock GET_BACKTRACE on every lane after the hook publication), the
     * same closed aperture as 14.23 — 14.20/14.22 take the alias-L2 bootstrap. */
    if (profile->firmware == 0x14200000U ||
        profile->firmware == 0x14220000U ||
        profile->firmware == 0x14230000U ||
        profile->firmware == 0x14400000U ||
        profile->firmware == 0x14420000U)
        return alias_install_1423(profile, records, count);
    const size_t blob_size = (uintptr_t)fpkg_msgbuf_blob_common_end -
                            (uintptr_t)fpkg_msgbuf_blob_common_start;
    const uint64_t worker_pa = profile->worker_va + 0x87f00000ULL;
    const uint64_t dispatch_pa = profile->dispatch_entry_va + 0x87f00018ULL;
    const uint64_t publish_pa = dispatch_pa - 0x10U;
    const uint32_t upload_size = MSGBUF_WORKER_UPLOAD_SIZE;
    const uint32_t request_bytes = sizeof(struct fpkg_bootstrap_deci_plan) +
        MSGBUF_NEW_TABLE_SNAPSHOT_SIZE;
    uint8_t *blob = NULL;
    uint8_t *deci_payload = NULL;
    int result = FPKG_PATCH_FAILURE;
    if (!fpkg_bootstrap_profile_valid(
            profile->worker_va, worker_pa, profile->handler_va,
            dispatch_pa, upload_size, 1) ||
        blob_size != upload_size)
        return -1;
    const struct fpkg_bootstrap_address_range ranges[] = {
        {0x04e00000ULL, 0x04f00000ULL},
        {0x06400000ULL, 0x06500000ULL},
    };
    uint32_t invalid_index;
    if (!fpkg_bootstrap_validate_records(records, count, ranges,
            sizeof(ranges) / sizeof(ranges[0]), &invalid_index)) {
        klog_printf("kstuff-ng: fpkg: [!] MSGBUF record %u has an unexpected IO-regime VA 0x%lx\n",
               invalid_index,
               (unsigned long)records[invalid_index].address);
        return -1;
    }
    /* The transport's initial IODUMP is complete. Wait once before the
     * first GET_MSGBUF table snapshot. */
    if (a53_transport_msgbuf_wait_quiet() != 0) {
        klog_printf("kstuff-ng: fpkg: [!] MDSR did not stabilize before GET_MSGBUF\n");
        return FPKG_PATCH_FAILURE;
    }
    load_stamp("a53 log ring quiet");
    deci_payload = malloc(request_bytes);
    if (!deci_payload ||
        read_dispatch_window(profile, publish_pa,
            deci_payload + sizeof(struct fpkg_bootstrap_deci_plan)) != 0)
        goto out;
    blob = malloc(upload_size);
    if (!blob)
        goto out;
    const uint64_t nonce = sceKernelReadTsc() ^
        ((uint64_t)profile->firmware << 24) ^ profile->stub_pa;
    fpkg_bootstrap_stage_deci_plan(
        (struct fpkg_bootstrap_deci_plan *)deci_payload, nonce, records);
    memcpy(blob, fpkg_msgbuf_blob_common_start, blob_size);
    const struct fpkg_bootstrap_worker_config worker_config = {
        .request_bytes = request_bytes,
        .response_va = profile->response_va,
        .restore_words = MSGBUF_NEW_TABLE_SNAPSHOT_SIZE / 8,
        .restore_va = publish_pa - 0x87f00000ULL -
                      MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX,
    };
    memcpy(blob + FPKG_BOOTSTRAP_WORKER_CONFIG_OFF,
           &worker_config, sizeof(worker_config));

    /* Preserve the original table in the DECI plan; publish only a
     * stack copy of the three changed dispatch fields. */
    uint8_t hook_source[MSGBUF_NEW_TABLE_PUBLISH_SIZE];
    memcpy(hook_source, deci_payload + sizeof(struct fpkg_bootstrap_deci_plan) +
           MSGBUF_NEW_TABLE_SNAPSHOT_PREFIX, sizeof(hook_source));
    memcpy(hook_source + 0x10U, &profile->worker_va,
           sizeof(profile->worker_va));

    /* A second full publication is safe only when both completed
     * GET_BACKTRACE requests demonstrably ran the stock handler. */
    const unsigned max_cycles = FPKG_BOOTSTRAP_MAX_CYCLES;
    result = FPKG_PATCH_REBOOT_REQUIRED;
    for (unsigned cycle = 1; cycle <= max_cycles; ++cycle) {
        if (cycle > 1) {
            sleep(FPKG_BOOTSTRAP_RETRY_DELAY_SECONDS);
            if (a53_transport_msgbuf_wait_quiet() != 0) {
                klog_printf("kstuff-ng: fpkg: [!] MDSR did not stabilize before GET_BACKTRACE retry cycle %u\n",
                            cycle);
                goto out;
            }
        }
        /* Re-upload through lane0 on each confirmed-stock retry. */
        const int sent = a53_transport_msgbuf_far_write(
            profile->firmware, worker_pa, blob, upload_size,
            upload_size);
        if (sent != 0) {
            if (sent == -2 && cycle == 1)
                result = FPKG_PATCH_FAILURE;
            klog_printf("kstuff-ng: fpkg: [!] GET_MSGBUF worker upload lane0 failed: rc=%d; %s\n",
                        sent, result == FPKG_PATCH_FAILURE ?
                        "upload preflight failed" :
                        "reboot before another attempt");
            goto out;
        }
        klog_printf("kstuff-ng: fpkg: Writing GET_BACKTRACE handler via lane0: "
                    "table 0x%x B, pointer 8 B, worker VA 0x%llx\n",
                    MSGBUF_NEW_TABLE_PUBLISH_SIZE,
                    (unsigned long long)profile->worker_va);
        if (a53_transport_msgbuf_publish_data(profile->firmware,
                publish_pa, hook_source, sizeof(hook_source)) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE table write failed; reboot before retry\n");
            goto out;
        }
        struct fpkg_bootstrap_worker_result reply;
        enum a53_core_lane executed_lane = A53_CORE_LANE1;
        const int invoked = a53_transport_msgbuf_invoke_backtrace(
            profile->firmware, deci_payload, request_bytes, nonce, &reply,
            &executed_lane);
        if (invoked == 1) {
            if (cycle < max_cycles) {
                klog_printf("kstuff-ng: fpkg: GET_BACKTRACE stock on both lanes; retrying worker and hook in 2 s (cycle %u/%u)\n",
                            cycle + 1, max_cycles);
                continue;
            }
            klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE stock on both lanes after %u cycle(s); reboot required\n",
                        cycle);
            goto out;
        }
        if (invoked != 0)
            goto out;
        const struct fpkg_bootstrap_result outcome =
            fpkg_bootstrap_result_from_worker(&reply);
        const int completed = outcome.restored;
        if (!fpkg_bootstrap_result_valid(&outcome, count,
                FPKG_BOOTSTRAP_MSGBUF_TABLE)) {
            const char *fault = reply.status == 2 ? "invalid record VA" :
                                reply.status == 7 ? "stage-1 VA translation" :
                                reply.status == 10 ? "stage-3 write translation" :
                                                     NULL;
            klog_printf("kstuff-ng: fpkg: Worker check failed: status %u, "
                        "verified %u/%u, hook complete %d\n",
                        reply.status, reply.verified, count, completed);
            notify("Worker check failed: status %u, "
                   "verified %u/%u, hook complete %d",
                   reply.status, reply.verified, count, completed);
            klog_printf("kstuff-ng: fpkg: [!] MSGBUF stopped: status=%u record=%u verified=%u completed=%d\n",
                        reply.status, reply.index, reply.verified, completed);
            if (fault)
                klog_printf("kstuff-ng: fpkg: [!] MSGBUF worker fault: %s\n", fault);
            if (reply.index < count) {
                const struct fpkg_bootstrap_record *record = &records[reply.index];
                klog_printf("kstuff-ng: fpkg: [!] MSGBUF record VA=0x%lx stock=0x%08x replacement=0x%08x\n",
                            (unsigned long)record->address, record->expected,
                            record->replacement);
            }
            goto out;
        }
        const unsigned attempt = (cycle - 1U) * 2U +
            (executed_lane == A53_CORE_LANE1 ? 1U : 2U);
        if (attempt > 1U)
            klog_printf("kstuff-ng: fpkg: Worker check passed: %u/%u records, table restored; GET_BACKTRACE attempt %u (cycle %u/%u, lane%d)\n",
                        reply.verified, count,
                        attempt, cycle, max_cycles, executed_lane);
        else
            klog_printf("kstuff-ng: fpkg: Worker check passed: %u/%u records, table restored\n",
                        reply.verified, count);
        fpkg_bootstrap_record_success(cycle, executed_lane);
        result = FPKG_PATCH_SUCCESS;
        break;
    }
out:
    free(deci_payload);
    free(blob);
    return result;
}

int fpkg_msgbuf_enable(struct fpkg_patch_transport *transport,
                       uint32_t firmware, enum fpkg_target_type target) {
    if (!transport ||
        (target != FPKG_TARGET_RETAIL && target != FPKG_TARGET_TESTKIT &&
         target != FPKG_TARGET_DEVKIT))
        return -1;
    const struct fpkg_msgbuf_address_profile *profile =
        fpkg_msgbuf_address_profile_for(firmware, target);
    if (!profile)
        return -1;
    transport->context = (void *)profile;
    transport->install_bootstrap = msgbuf_install;
    transport->bootstrap_write_backend = 0;
    return 0;
}
