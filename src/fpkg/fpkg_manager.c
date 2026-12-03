#include "fpkg_manager.h"

#include "a53_transport.h"
#include <ps5/klog.h>
#include "fpkg_patch.h"
#include "fpkg_msgbuf_backend.h"
#include "fpkg_write_backend.h"
#include "libkernel_getpid.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "utils.h"
#include "../../include/fpkg-control.h"
#include "../../include/fpkg-resume.h"
#include "../../include/fpkg-firmware-profile.h"

#define SYSTEM_STATE_FLAG_NAME  "SceSystemStateMgrInfo"
#define EVENT_FLAG_WAITMODE_OR  2U
#define EVENT_FLAG_ALL_BITS     UINT64_MAX
#define POWER_POLL_INTERVAL_US  100000U
#define FPKG_GROUPED_WRITE_LIMIT 5U
#define FPKG_RESUME_EVENT_ENTRY_LIMIT 1024U
#define FPKG_SLEEP_SECURITY_FLAG 0x04U

enum {
    SYSTEM_STATE_WORKING = 1000U,
};

typedef intptr_t kernel_event_flag_t;

int sceKernelOpenEventFlag(kernel_event_flag_t *event_flag, const char *name);
int sceKernelPollEventFlag(kernel_event_flag_t event_flag, uint64_t bit_pattern,
                           unsigned int wait_mode, uint64_t *result_pattern);
int sceKernelCloseEventFlag(kernel_event_flag_t event_flag);
int sceKernelCreateEventFlag(kernel_event_flag_t *flag, const char *name,
                             unsigned attr, uint64_t initial, const void *opt);
int sceKernelSetEventFlag(kernel_event_flag_t flag, uint64_t bits);
int sceKernelClearEventFlag(kernel_event_flag_t flag, uint64_t mask);

void *fpkg_kekcall_target;
extern uint64_t fpkg_kekcall(uint64_t, uint64_t, uint64_t, uint64_t,
                            uint64_t, uint64_t, uint64_t);

__asm__(".text\n"
        ".global fpkg_kekcall\n"
        "fpkg_kekcall:\n"
        "mov 8(%rsp), %rax\n"
        "jmp *fpkg_kekcall_target(%rip)\n");

static pthread_mutex_t g_fpkg_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_patch_installed;
static int g_fpkg_reboot_required;
static pthread_t g_power_monitor_thread;
static int g_power_monitor_started;
static kernel_event_flag_t g_resume_gate = -1;

struct fpkg_resume_mount {
    uint64_t phase3_slot;
    uint64_t phase4_slot;
    uint64_t original;
    uint64_t shadow;
    uint64_t worker_context;
};

/* A verified patch can survive a rejected PREPARE. Authorizing native sleep
 * or losing system-state visibility invalidates that proof. */
enum fpkg_patch_reuse {
    FPKG_PATCH_REUSE_NONE,
    FPKG_PATCH_REUSE_VERIFIED,
    FPKG_PATCH_REUSE_REJECTED,
};

struct power_monitor_state {
    kernel_event_flag_t event_flag;
    int validation_required;
    int gate_closed;
    int resume_requested;
    int await_resume_request;
    uint64_t completion_bits;
    struct fpkg_resume_mount resume_mounts[KSTUFF_FPKG_RESUME_MAX_CONTEXTS];
    unsigned resume_mount_count;
    int early_resume_armed;
    int early_resume_failed;
    enum fpkg_patch_reuse patch_reuse;
    int security_flag_restore_pending;
};

static struct power_monitor_state g_power_monitor = {
    .event_flag = -1,
};

static int fpkg_manager_suspend(void);

static int install_stage_failed(const char *stage, int result)
{
    klog_printf("kstuff-ng: fpkg: [!] FPKG installation stage failed: %s (result=%d)\n",
           stage, result);
    return result;
}

static int resolve_fpkg_kekcall_target(void)
{
    if(!fpkg_kekcall_target)
    {
        /* getpid is an eager GLOB_DAT import and was already used by the A53
         * transport.  Reading its resolved address avoids _dynlib_dlsym,
         * whose copyin may sleep while the payload runs under the caller's
         * non-sleeping lock.  Do not inspect the stub bytes: libkernel text
         * is execute-only and a data read raises SYSTEM_XO_VIOLATION. */
        fpkg_kekcall_target = libkernel_getpid_trampoline();
        if(!fpkg_kekcall_target)
            return -1;
    }
    return 0;
}

static int publish_ready(int ready)
{
    if(resolve_fpkg_kekcall_target())
        return -1;
    uint64_t ready_flags = ready ? KSTUFF_FPKG_READY_ENABLE : 0;
    return fpkg_kekcall(KSTUFF_FPKG_CONTROL_MAGIC,
                       KSTUFF_FPKG_CONTROL_PATCH_READY,
                       KSTUFF_FPKG_PROTOCOL_VERSION,
                       0,
                       ready_flags,
                       KSTUFF_FPKG_CONTROL_READY_TOKEN,
                       KSTUFF_FPKG_CONTROL_KEKCALL) == 0
         ? 0 : -1;
}

static int query_plaintext_fpkg_count(uint64_t *count)
{
    uint64_t result;

    if(!count)
        return -1;
    if(resolve_fpkg_kekcall_target())
        return -1;
    result = fpkg_kekcall(KSTUFF_FPKG_CONTROL_MAGIC,
                         KSTUFF_FPKG_CONTROL_QUERY_ACTIVE,
                         KSTUFF_FPKG_PROTOCOL_VERSION,
                         0, 0,
                         KSTUFF_FPKG_CONTROL_READY_TOKEN,
                         KSTUFF_FPKG_CONTROL_KEKCALL);
    if(result == UINT64_MAX)
        return -1;
    *count = result;
    return 0;
}

static int read_early_kernel(uint64_t address, void *out, size_t size)
{
    if(address < UINT64_C(0xffff800000000000) ||
       address > UINT64_MAX - size || size > 64)
        return -1;
    return kernel_copyout((intptr_t)address, out, size);
}

static int read_early_u64(uint64_t address, uint64_t *out)
{
    return (address & 7) ? -1 : read_early_kernel(address, out, sizeof(*out));
}

static void clear_resume_shadow_state(struct power_monitor_state *monitor)
{
    memset(monitor->resume_mounts, 0, sizeof(monitor->resume_mounts));
    monitor->resume_mount_count = 0;
    monitor->early_resume_armed = 0;
}

/* Native encrypted FPKG mounts use the same callback. Only synthetic FD/FC
 * handle pairs need a shadow; leave the other callback arguments untouched. */
static int plaintext_resume_context(const struct fpkg_firmware_profile *profile,
                                     uint64_t context)
{
    uint64_t pfs = 0;
    uint32_t handles[2] = {0};
    if((context >> 48) != 0xffff || (context & 7) ||
       read_early_u64(context + 0x20, &pfs) || (pfs >> 48) != 0xffff ||
       profile->pfs_cmac_offset != profile->pfs_xts_offset + sizeof(handles[0]) ||
       read_early_kernel(pfs + profile->pfs_xts_offset, handles, sizeof(handles)))
        return -1;
    int synthetic_xts = handles[0] == UINT32_MAX - 2U;
    int synthetic_cmac = handles[1] == UINT32_MAX - 3U;
    return synthetic_xts == synthetic_cmac ? synthetic_xts : -1;
}

static int collect_resume_args(const struct fpkg_firmware_profile *profile,
                                const char *phase_name, uint64_t static_callback,
                                struct power_monitor_state *monitor, int phase4)
{
    uint64_t list = 0;
    uint64_t head = (uint64_t)KERNEL_ADDRESS_DATA_BASE +
                    (profile->event_head - profile->data_base);
    uint64_t callback = (uint64_t)KERNEL_ADDRESS_TEXT_BASE +
                        (static_callback - profile->text_base);
    if(read_early_u64(head, &list))
        return -1;
    for(unsigned l = 0; list && l < 256; ++l)
    {
        uint64_t name_address, next, entry;
        char name[64] = {0};
        if(read_early_u64(list, &name_address) ||
           read_early_u64(list + 0x30, &next) ||
           read_early_u64(list + 0x40, &entry) ||
           read_early_kernel(name_address, name, sizeof(name) - 1))
            return -1;
        if(strcmp(name, phase_name))
        {
            list = next;
            continue;
        }
        for(unsigned e = 0; entry && e < FPKG_RESUME_EVENT_ENTRY_LIMIT; ++e)
        {
            /* Read the next link, callback and argument in one snapshot. */
            uint64_t record[8];
            if((entry & 7) || read_early_kernel(entry, record, sizeof(record)))
                return -1;
            if(record[6] == callback)
            {
                uint64_t arg = record[7];
                int plaintext = plaintext_resume_context(profile, arg);
                if(plaintext < 0)
                    return -1;
                if(plaintext)
                {
                    unsigned i = 0;
                    while(i < monitor->resume_mount_count &&
                          monitor->resume_mounts[i].original != arg)
                        ++i;
                    if(phase4)
                    {
                        if(i == monitor->resume_mount_count ||
                           monitor->resume_mounts[i].phase4_slot)
                            return -1;
                        monitor->resume_mounts[i].phase4_slot = entry + 0x38;
                    }
                    else
                    {
                        if(i != monitor->resume_mount_count ||
                           i == KSTUFF_FPKG_RESUME_MAX_CONTEXTS)
                            return -1;
                        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
                        mount->phase3_slot = entry + 0x38;
                        mount->original = arg;
                        monitor->resume_mount_count++;
                    }
                }
            }
            entry = record[0];
        }
        return entry ? -1 : 0;
    }
    return -1;
}

static uint64_t query_resume_shadow_context(unsigned index)
{
    return fpkg_kekcall(KSTUFF_FPKG_CONTROL_MAGIC,
                       KSTUFF_FPKG_CONTROL_SHADOW_CONTEXT,
                       KSTUFF_FPKG_PROTOCOL_VERSION, 0, index,
                       KSTUFF_FPKG_CONTROL_READY_TOKEN,
                       KSTUFF_FPKG_CONTROL_KEKCALL);
}

/* A batch publication failure rolls back every candidate slot, including a
 * write which may have completed only partly. After wake, require our shadow
 * to still own each live slot before restoring its original argument. */
static int restore_resume_args(struct power_monitor_state *monitor, int rollback)
{
    int failed = 0;
    for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
    {
        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
        const uint64_t slots[] = {mount->phase3_slot, mount->phase4_slot};
        for(unsigned j = 0; j < 2; ++j)
        {
            uint64_t observed = 0;
            if(!slots[j])
                continue;
            if(!rollback && (read_early_u64(slots[j], &observed) ||
                             observed != mount->shadow))
            {
                failed = 1;
                continue;
            }
            if(kernel_copyin(&mount->original, (intptr_t)slots[j],
                              sizeof(mount->original)) ||
               read_early_u64(slots[j], &observed) || observed != mount->original)
                failed = 1;
        }
    }
    return failed ? -1 : 0;
}

static int arm_resume_shadow(struct power_monitor_state *monitor, uint64_t count)
{
    const struct fpkg_firmware_profile *profile = fpkg_firmware_profile_for(
        kernel_get_fw_version() >> 16);
    uint8_t copy[KSTUFF_FPKG_RESUME_CONTEXT_SIZE];
    uint8_t verify[KSTUFF_FPKG_RESUME_CONTEXT_SIZE];
    uint64_t observed = 0;
    int result = 1;
    if(!profile || !count || count > KSTUFF_FPKG_RESUME_MAX_CONTEXTS)
        return result;
    result = 2;
    if(collect_resume_args(profile, "system_resume_phase3",
                           profile->phase3_callback, monitor, 0) ||
       (profile->phase4_callback &&
        collect_resume_args(profile, "system_resume_phase4",
                             profile->phase4_callback, monitor, 1)))
        goto failed;
    if(monitor->resume_mount_count != count)
    {
        klog_printf("kstuff-ng: fpkg-resume: plaintext callback/count mismatch contexts=%u pairs=%llu\n",
                   monitor->resume_mount_count, (unsigned long long)count);
        goto failed;
    }
    result = 6;
    size_t context_size = profile->pending_offset;
    if(context_size > sizeof(copy) || context_size < 0x40)
        goto failed;
    /* The control API exposes a contiguous pool. Check both ends once, also
     * rejecting a core which does not implement the requested capacity. */
    uint64_t shadow_base = query_resume_shadow_context(0);
    uint64_t shadow_size = count * KSTUFF_FPKG_RESUME_CONTEXT_SIZE;
    if(shadow_base < UINT64_C(0xffff800000000000) || (shadow_base & 7) ||
       shadow_base > UINT64_MAX - (shadow_size - 1) ||
       (count > 1 && query_resume_shadow_context((unsigned)count - 1) !=
                     shadow_base + shadow_size - KSTUFF_FPKG_RESUME_CONTEXT_SIZE))
        goto failed;
    for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
    {
        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
        mount->shadow = shadow_base + i * KSTUFF_FPKG_RESUME_CONTEXT_SIZE;
        if((profile->phase4_callback && !mount->phase4_slot) ||
           mount->phase3_slot == mount->phase4_slot ||
           kernel_copyout((intptr_t)mount->original, copy, context_size))
            goto failed;
        uint32_t indices[2], disabled = UINT32_MAX;
        memcpy(indices, copy + 0x38, sizeof(indices));
        if(indices[0] == UINT32_MAX || indices[1] == UINT32_MAX)
            goto failed;
        memcpy(copy + 0x38, &disabled, sizeof(disabled));
        if(kernel_copyin(copy, (intptr_t)mount->shadow, context_size) ||
           kernel_copyout((intptr_t)mount->shadow, verify, context_size) ||
           memcmp(copy, verify, context_size) ||
           read_early_u64(mount->phase3_slot, &observed) || observed != mount->original ||
           (mount->phase4_slot &&
            (read_early_u64(mount->phase4_slot, &observed) || observed != mount->original)))
            goto failed;
    }
    if(query_plaintext_fpkg_count(&observed) || observed != count)
        goto failed;
    for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
    {
        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
        if(kernel_copyin(&mount->shadow, (intptr_t)mount->phase3_slot,
                          sizeof(mount->shadow)) ||
           (mount->phase4_slot && kernel_copyin(&mount->shadow,
               (intptr_t)mount->phase4_slot, sizeof(mount->shadow))) ||
           read_early_u64(mount->phase3_slot, &observed) || observed != mount->shadow ||
           (mount->phase4_slot &&
            (read_early_u64(mount->phase4_slot, &observed) || observed != mount->shadow)))
            goto rollback;
    }
    if(query_plaintext_fpkg_count(&observed) || observed != count)
        goto rollback;
    monitor->early_resume_armed = 1;
    klog_printf("kstuff-ng: fpkg-resume: shadow contexts armed mounts=%u\n",
               monitor->resume_mount_count);
    return 0;

rollback:
    if(restore_resume_args(monitor, 1))
    {
        klog_printf("kstuff-ng: fpkg-resume: callback rollback failed; reboot required\n");
        return 8;
    }
    result = 7;
failed:
    clear_resume_shadow_state(monitor);
    return result;
}

static int restore_resume_contexts(struct power_monitor_state *monitor)
{
    const struct fpkg_firmware_profile *profile = fpkg_firmware_profile_for(
        kernel_get_fw_version() >> 16);
    if(!profile || !monitor->resume_mount_count)
        return -1;
    int failed = 0;
    for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
    {
        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
        uint64_t worker = 0;
        uint8_t pending = 0, suspended = 0;
        mount->worker_context = 0;
        if(read_early_u64(mount->original + profile->worker_offset, &worker) ||
           (worker >> 48) != 0xffff || (worker & 7) ||
           read_early_kernel(mount->original + profile->pending_offset, &pending, 1) ||
           read_early_kernel(worker + 0xe5, &suspended, 1) ||
           pending > 1 || pending != (suspended & 1))
            failed = 1;
        else if(pending)
            mount->worker_context = mount->original;
    }
    if(restore_resume_args(monitor, 0))
        failed = 1;
    if(failed)
    {
        for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
            monitor->resume_mounts[i].worker_context = 0;
        return -1;
    }
    monitor->early_resume_armed = 0;
    klog_printf("kstuff-ng: fpkg-resume: original callback contexts restored mounts=%u\n",
               monitor->resume_mount_count);
    return 0;
}

static int resume_original_fpkg_workers(struct power_monitor_state *monitor)
{
    const struct fpkg_firmware_profile *profile = fpkg_firmware_profile_for(
        kernel_get_fw_version() >> 16);
    uint64_t count = 0;
    if(!monitor->resume_mount_count)
        return 0;
    if(!profile || resolve_fpkg_kekcall_target() ||
       query_plaintext_fpkg_count(&count) || count != monitor->resume_mount_count)
        return -1;
    for(unsigned i = 0; i < monitor->resume_mount_count; ++i)
    {
        struct fpkg_resume_mount *mount = &monitor->resume_mounts[i];
        uint64_t context = mount->worker_context, worker = 0;
        uint8_t pending = 1, suspended = 1;
        if(!context)
            continue;
        if(fpkg_kekcall(KSTUFF_FPKG_CONTROL_MAGIC,
                       KSTUFF_FPKG_CONTROL_RESUME_WORKER,
                       KSTUFF_FPKG_PROTOCOL_VERSION, 0, context,
                       KSTUFF_FPKG_CONTROL_READY_TOKEN,
                       KSTUFF_FPKG_CONTROL_KEKCALL) ||
           read_early_u64(context + profile->worker_offset, &worker) ||
           (worker >> 48) != 0xffff ||
           read_early_kernel(context + profile->pending_offset, &pending, 1) ||
           read_early_kernel(worker + 0xe5, &suspended, 1) ||
           pending || (suspended & 1))
            return -1;
        mount->worker_context = 0;
    }
    klog_printf("kstuff-ng: fpkg-resume: original FPKG I/O workers ready mounts=%u\n",
               monitor->resume_mount_count);
    clear_resume_shadow_state(monitor);
    return 0;
}

static int prepare_suspend_contexts(struct power_monitor_state *monitor)
{
    uint64_t count = 0;
    monitor->await_resume_request = 1;
    monitor->validation_required = 1;
    if(monitor->resume_mount_count || monitor->early_resume_armed ||
       monitor->early_resume_failed || fpkg_manager_suspend())
        return -1;
    monitor->gate_closed = 1;
    if(query_plaintext_fpkg_count(&count))
    {
        klog_printf("kstuff-ng: fpkg-resume: cannot query plaintext mounts before sleep\n");
        return -1;
    }
    if(!count)
        return 0;
    if(count > KSTUFF_FPKG_RESUME_MAX_CONTEXTS)
    {
        klog_printf("kstuff-ng: fpkg-resume: too many plaintext mounts count=%llu limit=%u\n",
                   (unsigned long long)count, KSTUFF_FPKG_RESUME_MAX_CONTEXTS);
        return -1;
    }
    int preflight = arm_resume_shadow(monitor, count);
    if(!preflight)
        return 0;
    if(preflight == 8)
        monitor->early_resume_failed = 1;
    klog_printf("kstuff-ng: fpkg-resume: early resume preflight failed step=%d count=%llu\n",
               preflight, (unsigned long long)count);
    return -1;
}

static int marker_present(const char *path, int *present)
{
    struct stat st;
    if(stat(path, &st) == 0)
    {
        *present = 1;
        return 0;
    }
    if(errno == ENOENT)
    {
        *present = 0;
        return 0;
    }
    return -1;
}

static int detect_console_target(enum fpkg_target_type *target)
{
    int devkit = 0;
    int testkit = 0;

    if(!target)
        return install_stage_failed("validate target output", -1);
    if(marker_present("/system/priv/lib/libSceDeci5Dtracep.sprx",
                      &devkit))
        return install_stage_failed("probe devkit marker", -1);
    /* Devkits may also expose the testkit marker. Match the core's priority. */
    if(devkit)
    {
        *target = FPKG_TARGET_DEVKIT;
        return 0;
    }
    if(marker_present("/system/priv/lib/libSceDeci5Ttyp.sprx",
                      &testkit))
        return install_stage_failed("probe testkit marker", -1);
    *target = testkit ? FPKG_TARGET_TESTKIT : FPKG_TARGET_RETAIL;
    return 0;
}

static int install_msgbuf(uint32_t firmware)
{
    enum fpkg_target_type target;
    struct fpkg_patch_transport transport;

    if(detect_console_target(&target))
        return install_stage_failed("detect MSGBUF console target", -1);
    const struct a53_transport_options options = {
        .persistent = 1,
        .batch = 1,
        .mixed_io = 0,
        .target = target,
    };
    if(!fpkg_patch_target_supported(firmware, target))
    {
        klog_printf("kstuff-ng: fpkg: [!] no MSGBUF FPKG profile for firmware 0x%08x target %s\n",
               firmware, fpkg_patch_target_name(target));
        return -1;
    }
    if(a53_transport_initialize(&options))
        return install_stage_failed("initialize MSGBUF A53 transport", -1);
    a53_transport_make_fpkg(&transport, 1, firmware);
    transport.quiet_mode = 1;
    if(fpkg_msgbuf_enable(&transport, firmware, target))
        return install_stage_failed("enable MSGBUF backend", -1);
    return fpkg_patch_run_target(&transport, firmware, target,
                                FPKG_PATCH_INSTALL, 1);
}

static int install_a53_write(struct fpkg_patch_transport *transport,
                             uint32_t firmware, enum fpkg_target_type target)
{
    struct timespec started, finished;

    if(fpkg_write_enable(transport, firmware, target))
        return install_stage_failed("enable A53 WRITE_MEMORY worker", -1);
    a53_transport_reset_stats();
    int timed = clock_gettime(CLOCK_MONOTONIC, &started) == 0;
    int result = fpkg_patch_run_target(transport, firmware, target,
                                      FPKG_PATCH_INSTALL, 1);
    if(timed && clock_gettime(CLOCK_MONOTONIC, &finished) == 0)
    {
        int64_t elapsed_ns =
            (int64_t)(finished.tv_sec - started.tv_sec) * 1000000000LL +
            (int64_t)(finished.tv_nsec - started.tv_nsec);
        uint64_t elapsed_us = elapsed_ns > 0 ? (uint64_t)elapsed_ns / 1000 : 0;
        uint64_t transactions = transport->transaction_count
            ? transport->transaction_count(transport->context) : 0;
        klog_printf("kstuff-ng: fpkg: A53 WRITE result=%d elapsed_us=%lu requests=%lu\n",
               result, (unsigned long)elapsed_us,
               (unsigned long)transactions);
    }
    return result;
}

static int install_sdbgp(uint32_t system_firmware)
{
    char version[160];
    struct fpkg_patch_transport transport;
    enum fpkg_target_type local_target = FPKG_TARGET_ANY;
    if(system_firmware <= 0x11400000U &&
       detect_console_target(&local_target))
        return -1;
    const int direct_write = local_target == FPKG_TARGET_RETAIL;
    const struct a53_transport_options options = {
        .persistent = 1,
        .batch = 1,
        .mixed_io = 1,
        .target = local_target,
    };

    if(a53_transport_initialize(&options))
        return install_stage_failed("initialize grouped SDBGP transport",
                                    -1);
    uint32_t firmware = system_firmware;
    enum fpkg_target_type target = local_target;
    if(!direct_write)
    {
        if(a53_transport_get_version(version, sizeof(version)))
            return install_stage_failed("read A53 firmware identity", -1);
        uint32_t a53_firmware = a53_transport_parse_release(version);
        firmware = a53_firmware ? a53_firmware : system_firmware;
        target = fpkg_patch_parse_target(version);
        if(a53_firmware && a53_firmware != system_firmware)
        {
            klog_printf("kstuff-ng: fpkg: [!] A53/system firmware mismatch: A53=0x%08x system=0x%08x\n",
                   a53_firmware, system_firmware);
            return -1;
        }
    }
    if(!fpkg_patch_target_supported(firmware, target))
    {
        klog_printf("kstuff-ng: fpkg: [!] no SDBGP FPKG profile for firmware 0x%08x target %s\n",
               firmware, fpkg_patch_target_name(target));
        return -1;
    }
    a53_transport_reset_stats();
    a53_transport_make_fpkg(&transport, 1, firmware);
    transport.quiet_mode = 1;
    if(!transport.publish_code)
        return install_stage_failed(
            "validate cross-core SDBGP publication layout", -1);
    if(firmware <= 0x11400000U)
        return install_a53_write(&transport, firmware, target);
    if(a53_transport_enable_grouped_fpkg(
            &transport, FPKG_GROUPED_WRITE_LIMIT))
        return install_stage_failed("enable grouped FPKG transport", -1);
    return fpkg_patch_run_target(&transport, firmware, target,
                                FPKG_PATCH_INSTALL, 1);
}

static int install_patch(void)
{
    uint32_t firmware = kernel_get_fw_version() & 0xffff0000U;

    if(!fpkg_patch_firmware_supported(firmware))
    {
        klog_printf("kstuff-ng: fpkg: [!] FPKG patch does not support system firmware 0x%08x\n",
               firmware);
        return -1;
    }
    if(g_fpkg_reboot_required)
        return FPKG_PATCH_REBOOT_REQUIRED;
    return firmware < 0x11600000U
           ? install_sdbgp(firmware) : install_msgbuf(firmware);
}

static int run_install_locked(void)
{
    int result;

    fpkg_critical_notifications_reset();
    a53_transport_shutdown();
    result = install_patch();
    a53_transport_shutdown();
    /* A transport may report an uncertain A53 state while returning a
     * generic failure. Never schedule another install after that. */
    if(result != FPKG_PATCH_SUCCESS && fpkg_has_critical_notification())
        result = FPKG_PATCH_REBOOT_REQUIRED;
    g_patch_installed = result == 0;
    if(result == FPKG_PATCH_REBOOT_REQUIRED)
    {
        g_fpkg_reboot_required = 1;
        if(!fpkg_has_critical_notification())
            fpkg_notify_critical("[!] CRITICAL FPKG install error: A53 state may be modified; reboot is required before another attempt");
    }
    else if(result != 0)
        install_stage_failed("complete installation", result);
    return result;
}

static unsigned system_state(uint64_t pattern)
{
    return (unsigned)(pattern & 0xffffU);
}

static int system_state_allows_fpkg(unsigned state)
{
    return state == SYSTEM_STATE_WORKING;
}

/* Zero means ready was published.  A positive result means installation
 * completed but the system left WORKING before readiness could be enabled;
 * the monitor should wait for the next stable WORKING state. */
static int restore_fpkg_ready(kernel_event_flag_t event_flag, int reuse_verified_patch)
{
    int result;
    int state_changed = 0;
    int ready_publish_failed;
    uint64_t pattern = 0;

    pthread_mutex_lock(&g_fpkg_mutex);
    if(publish_ready(0))
    {
        g_patch_installed = 0;
        notify("FPKG patch installation failed. FPKG is disabled.");
        pthread_mutex_unlock(&g_fpkg_mutex);
        return -1;
    }
    if(reuse_verified_patch && !g_fpkg_reboot_required)
    {
        result = 0;
        g_patch_installed = 1;
    }
    else
    {
        if((kernel_get_fw_version() & 0xffff0000U) >= 0x11600000U)
            klog_printf("kstuff-ng: fpkg: Installing FPKG patch. Please wait...\n");
        notify("Installing FPKG patch. Please wait...");
        result = run_install_locked();
    }
    if(g_patch_installed
    && (sceKernelPollEventFlag(event_flag, EVENT_FLAG_ALL_BITS,
                               EVENT_FLAG_WAITMODE_OR, &pattern) < 0
     || !system_state_allows_fpkg(system_state(pattern))))
    {
        /* Keep the gate closed if suspend started during the slow A53
         * transaction.  A later stable WORKING sample may safely recheck. */
        g_patch_installed = 0;
        state_changed = 1;
    }
    /* Retained mounts own synthetic key pairs. Never reset their lifetime
     * counter while publishing readiness after a sleep cycle. */
    ready_publish_failed = publish_ready(g_patch_installed);
    if(ready_publish_failed)
        g_patch_installed = 0;
    if(!reuse_verified_patch || !g_patch_installed)
    {
        if(!g_patch_installed)
            notify("FPKG patch installation failed. FPKG is disabled.");
        else
        {
            if((kernel_get_fw_version() & 0xffff0000U) >= 0x11600000U)
                klog_printf("kstuff-ng: fpkg: FPKG patch installed successfully.\n");
            notify("FPKG patch installed successfully.");
        }
    }
    pthread_mutex_unlock(&g_fpkg_mutex);
    /* A transition to sleep closes readiness; revalidate on the next stable
     * WORKING edge. Unconfirmed writes latch reboot in run_install_locked. */
    if(state_changed)
        return 1;
    if(ready_publish_failed)
        return -1;
    return result == 0 ? 0 : -1;
}

int fpkg_manager_install_initial(void)
{
    int result;

    pthread_mutex_lock(&g_fpkg_mutex);
    if((kernel_get_fw_version() & 0xffff0000U) >= 0x11600000U)
        klog_printf("kstuff-ng: fpkg: Installing FPKG patch. Please wait...\n");
    notify("Installing FPKG patch. Please wait...");
    result = run_install_locked();
    pthread_mutex_unlock(&g_fpkg_mutex);
    return result;
}

static int fpkg_manager_publish_initial_state(void)
{
    int installed;
    uint64_t pattern = 0;

    pthread_mutex_lock(&g_fpkg_mutex);
    installed = g_patch_installed;
    if(installed
    && (g_power_monitor.event_flag < 0
     || sceKernelPollEventFlag(g_power_monitor.event_flag,
                               EVENT_FLAG_ALL_BITS,
                               EVENT_FLAG_WAITMODE_OR, &pattern) < 0
     || !system_state_allows_fpkg(system_state(pattern))))
    {
        /* Recheck immediately before publication: the state may have left
         * WORKING since the flag was opened. */
        g_patch_installed = 0;
        installed = 0;
        g_power_monitor.validation_required = 1;
        a53_transport_shutdown();
    }
    const char *disabled_message = g_power_monitor.validation_required
        ? "FPKG readiness is waiting for WORKING. FPKG is disabled."
        : "FPKG patch installation failed. FPKG is disabled.";
    if(publish_ready(installed))
    {
        g_patch_installed = 0;
        g_power_monitor.gate_closed = 1;
        g_power_monitor.patch_reuse = FPKG_PATCH_REUSE_NONE;
        notify(installed
             ? "FPKG patch installed, but readiness publication failed. FPKG is disabled."
             : disabled_message);
        pthread_mutex_unlock(&g_fpkg_mutex);
        return -1;
    }
    g_power_monitor.gate_closed = !installed;
    g_power_monitor.patch_reuse = installed ? FPKG_PATCH_REUSE_VERIFIED
                                           : FPKG_PATCH_REUSE_NONE;
    if(!installed)
        notify("%s", disabled_message);
    else
    {
        if((kernel_get_fw_version() & 0xffff0000U) >= 0x11600000U)
            klog_printf("kstuff-ng: fpkg: FPKG patch installed successfully.\n");
        notify("FPKG patch installed successfully.");
    }
    pthread_mutex_unlock(&g_fpkg_mutex);
    return installed ? 0 : -1;
}

static int fpkg_manager_suspend(void)
{
    int result;

    pthread_mutex_lock(&g_fpkg_mutex);
    g_patch_installed = 0;
    result = publish_ready(0);
    a53_transport_shutdown();
    pthread_mutex_unlock(&g_fpkg_mutex);
    return result;
}

static int fpkg_manager_resume(struct power_monitor_state *monitor)
{
    int reuse = monitor->patch_reuse == FPKG_PATCH_REUSE_REJECTED &&
                !monitor->early_resume_failed && !monitor->resume_mount_count;
    monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
    klog_printf("kstuff-ng: fpkg-resume: %s\n",
                reuse ? "preparation rejected; reusing verified FPKG patch"
                      : "manager: validation begin");
    int result = restore_fpkg_ready(monitor->event_flag, reuse);
    if(!result)
        monitor->patch_reuse = FPKG_PATCH_REUSE_VERIFIED;
    klog_printf("kstuff-ng: fpkg-resume: manager: validation end rc=%d\n", result);
    return result;
}

static int open_system_state_flag(kernel_event_flag_t *event_flag,
                                  uint64_t *pattern)
{
    *event_flag = -1;
    if(sceKernelOpenEventFlag(event_flag, SYSTEM_STATE_FLAG_NAME) < 0)
        return -1;
    if(sceKernelPollEventFlag(*event_flag, EVENT_FLAG_ALL_BITS,
                              EVENT_FLAG_WAITMODE_OR, pattern) < 0)
    {
        sceKernelCloseEventFlag(*event_flag);
        *event_flag = -1;
        return -1;
    }
    return 0;
}

static void power_monitor_fail_closed(struct power_monitor_state *monitor,
                                      int reset_after_resume)
{
    if(!reset_after_resume)
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
    if(!monitor->gate_closed && fpkg_manager_suspend() == 0)
        monitor->gate_closed = 1;
    monitor->validation_required = 1;
    if(reset_after_resume)
    {
        if(g_resume_gate >= 0)
            monitor->await_resume_request =
                monitor->resume_requested != FPKG_RESUME_REQUEST &&
                monitor->resume_requested != FPKG_SUSPEND_CANCEL;
    }
}

static void complete_resume_gate_request(struct power_monitor_state *monitor,
                                          int ready)
{
    if(!monitor->resume_requested)
        return;
    if(ready && monitor->resume_requested != FPKG_SUSPEND_PREPARE)
    {
        uint64_t pattern = 0;
        if(monitor->event_flag < 0 ||
           sceKernelPollEventFlag(monitor->event_flag, EVENT_FLAG_ALL_BITS,
                                   EVENT_FLAG_WAITMODE_OR, &pattern) < 0 ||
           !system_state_allows_fpkg(system_state(pattern)))
        {
            ready = 0;
            monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
            monitor->gate_closed = fpkg_manager_suspend() == 0;
            monitor->validation_required = 1;
            monitor->await_resume_request = 1;
        }
    }
    uint64_t result = ready ? FPKG_RESUME_READY : FPKG_RESUME_FAILED;
    int first_attempt = !monitor->completion_bits;
    monitor->completion_bits = FPKG_RESUME_ACK | result | FPKG_RESUME_IDLE;
    if(sceKernelSetEventFlag(g_resume_gate, monitor->completion_bits))
    {
        if(first_attempt)
            klog_printf("kstuff-ng: fpkg-resume: completion publication failed; retaining response\n");
        return;
    }
    klog_printf("kstuff-ng: fpkg-resume: request=0x%x %s\n",
               monitor->resume_requested, ready ? "confirmed" : "denied");
    monitor->resume_requested = 0;
    monitor->completion_bits = 0;
}

static int restore_sleep_security_flag(struct power_monitor_state *monitor)
{
    if(!monitor->security_flag_restore_pending)
        return 0;
    uint32_t flags = 0;
    if(kernel_get_secflags(&flags) ||
       ((flags & FPKG_SLEEP_SECURITY_FLAG) == 0 &&
        kernel_set_secflags(flags | FPKG_SLEEP_SECURITY_FLAG)))
    {
        klog_printf("kstuff-ng: fpkg-resume: [!] security_flags bit 0x04 restore failed; reboot required\n");
        return -1;
    }
    monitor->security_flag_restore_pending = 0;
    klog_printf("kstuff-ng: fpkg-resume: security_flags bit 0x04 restored\n");
    return 0;
}

static int clear_sleep_security_flag(struct power_monitor_state *monitor)
{
    uint32_t flags = 0;
    if(!KERNEL_ADDRESS_SECURITY_FLAGS || kernel_get_secflags(&flags))
    {
        klog_printf("kstuff-ng: fpkg-resume: [!] security_flags unavailable; denying suspend\n");
        return -1;
    }
    if((flags & FPKG_SLEEP_SECURITY_FLAG) == 0)
        return 0;
    monitor->security_flag_restore_pending = 1;
    if(kernel_set_secflags(flags & ~FPKG_SLEEP_SECURITY_FLAG))
    {
        klog_printf("kstuff-ng: fpkg-resume: [!] security_flags bit 0x04 clear failed; denying suspend\n");
        (void)restore_sleep_security_flag(monitor);
        return -1;
    }
    klog_printf("kstuff-ng: fpkg-resume: security_flags bit 0x04 cleared for suspend\n");
    return 0;
}

static void poll_power_gate_request(struct power_monitor_state *monitor,
                                    int working)
{
    if(g_resume_gate < 0)
        return;
    if(monitor->completion_bits)
    {
        complete_resume_gate_request(monitor,
            (monitor->completion_bits & FPKG_RESUME_READY) != 0);
        return;
    }
    uint64_t request = 0;
    int rc = sceKernelPollEventFlag(g_resume_gate, FPKG_POWER_REQUESTS,
                                    EVENT_FLAG_WAITMODE_OR, &request);
    request &= FPKG_POWER_REQUESTS;
    if(rc != 0 || !request || (request == FPKG_RESUME_REQUEST && !working))
        return;
    if(sceKernelClearEventFlag(g_resume_gate,
                               ~(FPKG_POWER_REQUESTS | FPKG_RESUME_IDLE)))
    {
        (void)sceKernelSetEventFlag(g_resume_gate,
            FPKG_RESUME_ACK | FPKG_RESUME_FAILED);
        return;
    }
    monitor->resume_requested = (int)request;
    if(request == FPKG_SUSPEND_PREPARE)
    {
        if(monitor->security_flag_restore_pending)
        {
            klog_printf("kstuff-ng: fpkg-resume: [!] previous security_flags restore pending; denying suspend\n");
            complete_resume_gate_request(monitor, 0);
            return;
        }
        enum fpkg_patch_reuse previous = monitor->patch_reuse;
        /* Invalidate before ACK: even a lost successful ACK may have allowed
         * native suspend. Only a clean rejection preserves the old patch. */
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
        int result = prepare_suspend_contexts(monitor);
        if(!result)
            result = clear_sleep_security_flag(monitor);
        if(result && previous != FPKG_PATCH_REUSE_NONE &&
           !monitor->early_resume_failed && !monitor->resume_mount_count)
            monitor->patch_reuse = FPKG_PATCH_REUSE_REJECTED;
        complete_resume_gate_request(monitor, result == 0);
        return;
    }
    if(request != FPKG_RESUME_REQUEST && request != FPKG_SUSPEND_CANCEL)
    {
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
        complete_resume_gate_request(monitor, 0);
        return;
    }
    if(restore_sleep_security_flag(monitor))
    {
        complete_resume_gate_request(monitor, 0);
        return;
    }
    if(request == FPKG_SUSPEND_CANCEL)
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
    monitor->await_resume_request = 0;
    uint64_t count = 0;
    if(query_plaintext_fpkg_count(&count))
    {
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
        monitor->await_resume_request = 1;
        complete_resume_gate_request(monitor, 0);
        return;
    }
    if(!count)
    {
        /* The mount owns the callback entries. Once its key-pair lifetime
         * ends, saved entry addresses may already have been freed. */
        clear_resume_shadow_state(monitor);
        if(request == FPKG_SUSPEND_CANCEL)
        {
            monitor->validation_required = 1;
            return;
        }
        klog_printf("kstuff-ng: fpkg-resume: no retained FPKG mounts\n");
        complete_resume_gate_request(monitor, 1);
        return;
    }
    if(monitor->resume_mount_count && count != monitor->resume_mount_count)
    {
        klog_printf("kstuff-ng: fpkg-resume: retained mounts changed expected=%u pairs=%llu\n",
                   monitor->resume_mount_count, (unsigned long long)count);
        monitor->early_resume_failed = 1;
    }
    if(monitor->early_resume_failed ||
       (monitor->early_resume_armed && restore_resume_contexts(monitor)))
    {
        monitor->early_resume_failed = 1;
        monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
        klog_printf("kstuff-ng: fpkg-resume: early callback context unavailable; denying app resume\n");
        monitor->await_resume_request = 1;
        complete_resume_gate_request(monitor, 0);
        return;
    }
    monitor->validation_required = 1;
    klog_printf("kstuff-ng: fpkg-resume: %s\n",
                request == FPKG_SUSPEND_CANCEL
                    ? "native suspend failed; restoring FPKG readiness"
                    : "fresh ShellCore request; holding app resume");
}

static void *power_monitor_main(void *arg)
{
    struct power_monitor_state *monitor = arg;
    unsigned previous_state = ~0U;

    for(;;)
    {
        uint64_t pattern = 0;

        if(monitor->event_flag < 0)
        {
            if(open_system_state_flag(&monitor->event_flag, &pattern))
            {
                power_monitor_fail_closed(monitor, 0);
                poll_power_gate_request(monitor, 0);
                usleep(POWER_POLL_INTERVAL_US);
                continue;
            }
        }
        else if(sceKernelPollEventFlag(monitor->event_flag,
                                       EVENT_FLAG_ALL_BITS,
                                       EVENT_FLAG_WAITMODE_OR,
                                       &pattern) < 0)
        {
            power_monitor_fail_closed(monitor, 0);
            sceKernelCloseEventFlag(monitor->event_flag);
            monitor->event_flag = -1;
            poll_power_gate_request(monitor, 0);
            usleep(POWER_POLL_INTERVAL_US);
            continue;
        }

        unsigned state = system_state(pattern);
        int working = system_state_allows_fpkg(state);
        if(state != previous_state)
        {
            klog_printf("kstuff-ng: fpkg-resume: manager: state=%u pattern=0x%llx\n",
                       state, (unsigned long long)pattern);
            previous_state = state;
        }
        /* WORKING is published inside OnResume. Do not start an A53
         * transaction there: it can occupy this sole request consumer before
         * ShellCore reaches the gate. Consume app-resume requests only in
         * WORKING; synchronous preparation must also work before suspend. */
        poll_power_gate_request(monitor, working);
        if(!working)
        {
            power_monitor_fail_closed(monitor, 1);
        }
        else if(!monitor->security_flag_restore_pending &&
                monitor->validation_required && !monitor->await_resume_request)
        {
            /* Recheck WORKING immediately before touching the A53 transport.
             * The request is already serialized after OnResume. */
            int rc = sceKernelPollEventFlag(monitor->event_flag,
                                            EVENT_FLAG_ALL_BITS,
                                            EVENT_FLAG_WAITMODE_OR, &pattern);
            if(rc != 0)
                power_monitor_fail_closed(monitor, 0);
            else if(system_state_allows_fpkg(system_state(pattern)))
            {
                int result = fpkg_manager_resume(monitor);
                if(result == 0 && resume_original_fpkg_workers(monitor))
                {
                    klog_printf("kstuff-ng: fpkg-resume: original FPKG worker restore failed\n");
                    (void)fpkg_manager_suspend();
                    monitor->early_resume_failed = 1;
                    monitor->patch_reuse = FPKG_PATCH_REUSE_NONE;
                    result = -1;
                }
                if(result == 0)
                {
                    monitor->validation_required = 0;
                    monitor->gate_closed = 0;
                    complete_resume_gate_request(monitor, 1);
                }
                else if(result < 0)
                {
                    /* An unconfirmed A53 mutation or publication must not be
                     * retried. The gate remains closed until a later
                     * sleep/resume cycle. */
                    monitor->validation_required = 0;
                    monitor->gate_closed = 1;
                    complete_resume_gate_request(monitor, 0);
                }
            }
        }
        usleep(POWER_POLL_INTERVAL_US);
    }
    return NULL;
}

int fpkg_manager_firmware_supported(void)
{
    uint32_t firmware = kernel_get_fw_version() & 0xffff0000U;
    const struct fpkg_firmware_profile *profile =
        fpkg_firmware_profile_for(firmware >> 16);
    if(!profile || !fpkg_patch_firmware_supported(firmware))
        return 0;
    if(!profile->shell_site)
    {
        enum fpkg_target_type target;
        return !detect_console_target(&target) && target != FPKG_TARGET_RETAIL;
    }
    return 1;
}

void fpkg_manager_run_power_monitor(void)
{
    /* If pthread_create failed, the caller remains the gate consumer. */
    (void)power_monitor_main(&g_power_monitor);
}

int fpkg_manager_prepare_resume_gate(void)
{
    uint32_t firmware = kernel_get_fw_version() >> 16;
    const struct fpkg_firmware_profile *profile =
        fpkg_firmware_profile_for(firmware);
    if(!profile)
        return 0;
    enum fpkg_target_type target;
    if(detect_console_target(&target))
        return -1;
    if(target != FPKG_TARGET_RETAIL &&
       target != FPKG_TARGET_TESTKIT &&
       target != FPKG_TARGET_DEVKIT)
        return 0;
    if(target == FPKG_TARGET_RETAIL && !profile->shell_site)
        return 0;
    if(!fpkg_patch_target_supported(firmware << 16, target))
        return 0;
    if(g_resume_gate >= 0)
        return 0;
    if(resolve_fpkg_kekcall_target())
        return -1;
    klog_printf("kstuff-ng: fpkg-resume: resident probe enter fw=%04x getpid=%p gate=%p\n",
               firmware, (void *)&getpid, fpkg_kekcall_target);
    uint64_t probe_result = fpkg_kekcall(0, 0, 0, 0, 0, 0,
                                        UINT64_C(0xffffffff00000027));
    klog_printf("kstuff-ng: fpkg-resume: resident probe return=%#llx\n",
               (unsigned long long)probe_result);
    if(probe_result == 0)
    {
        klog_printf("kstuff-ng: fpkg-resume: kstuff already resident; refusing to replace live core memory\n");
        return -1;
    }
    /* OPENABLE | MULTI | FIFO, so the injected ShellCore wrapper can open it. */
    if(sceKernelCreateEventFlag(&g_resume_gate, FPKG_RESUME_EVENT_NAME,
                                0x121U, FPKG_RESUME_IDLE, NULL) < 0)
    {
        g_resume_gate = -1;
        klog_printf("kstuff-ng: fpkg-resume: cannot create gate; startup stopped\n");
        return -1;
    }
    klog_printf("kstuff-ng: fpkg-resume: gate prepared; timeout_us=%u\n",
               (unsigned)FPKG_RESUME_TIMEOUT_US);
    return 0;
}

int fpkg_manager_start_power_monitor(void)
{
    uint64_t pattern = 0;

    if(g_power_monitor_started)
        return 0;
    g_power_monitor.validation_required = 0;
    g_power_monitor.gate_closed = 0;
    g_power_monitor.await_resume_request = 0;
    g_power_monitor.completion_bits = 0;
    clear_resume_shadow_state(&g_power_monitor);
    g_power_monitor.early_resume_failed = 0;
    g_power_monitor.patch_reuse = FPKG_PATCH_REUSE_NONE;
    if(open_system_state_flag(&g_power_monitor.event_flag, &pattern))
    {
        power_monitor_fail_closed(&g_power_monitor, 0);
    }
    else
    {
        /* A non-WORKING baseline must keep plaintext mounts disabled until
         * the monitor observes a stable return to WORKING. */
        if(!system_state_allows_fpkg(system_state(pattern)))
            power_monitor_fail_closed(&g_power_monitor, 1);
    }
    (void)fpkg_manager_publish_initial_state();
    if(pthread_create(&g_power_monitor_thread, NULL, power_monitor_main,
                      &g_power_monitor) != 0)
    {
        if(g_power_monitor.event_flag >= 0)
        {
            sceKernelCloseEventFlag(g_power_monitor.event_flag);
            g_power_monitor.event_flag = -1;
        }
        power_monitor_fail_closed(&g_power_monitor, 0);
        notify("FPKG power monitor failed.  FPKG is disabled.");
        return -1;
    }
    (void)pthread_detach(g_power_monitor_thread);
    g_power_monitor_started = 1;
    return 0;
}
