#include "fpkg_write_backend.h"

#include "a53_transport.h"
#include "fpkg_bootstrap_common.h"
#include "fpkg_write_layout.h"
#include <ps5/klog.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define A53_PA_BIAS 0x87f00000ULL

extern uint64_t sceKernelReadTsc(void);
extern const uint8_t fpkg_write_blob_start[], fpkg_write_blob_end[];

struct write_firmware {
    uint32_t firmware;
    enum fpkg_target_type target;
    uint64_t worker_pa, backtrace_pointer_pa, worker_va, backtrace_va;
    uint64_t response_helper_va;
};

#define WRITE_PROFILE(fw, target, worker_pa, pointer_pa, worker_va, backtrace_va, response_va) \
    {fw, target, worker_pa, pointer_pa, worker_va, backtrace_va, response_va}
static const struct write_firmware g_profiles[] = {
#include "fpkg_write_profiles.inc"
};
#undef WRITE_PROFILE

_Static_assert(FPKG_WRITE_COUNT == FPKG_BOOTSTRAP_RECORD_COUNT,
               "WRITE_MEMORY record count");
_Static_assert(sizeof(struct fpkg_bootstrap_record) == 16,
               "WRITE_MEMORY record ABI");
static int write_install(void *context,
                         const struct fpkg_bootstrap_record *records,
                         uint32_t count) {
    const struct write_firmware *profile = context;
    uint8_t *worker = NULL;
    int result = FPKG_PATCH_FAILURE;
    if (!profile || !records || count != FPKG_WRITE_COUNT ||
        (uintptr_t)fpkg_write_blob_end - (uintptr_t)fpkg_write_blob_start !=
            FPKG_WRITE_BLOB_SIZE ||
        !fpkg_bootstrap_profile_valid(
            profile->worker_va, profile->worker_pa, profile->backtrace_va,
            profile->backtrace_pointer_pa, FPKG_WRITE_BLOB_SIZE, 1))
        return FPKG_PATCH_FAILURE;
    const uint64_t response_helper = profile->response_helper_va;
    if (!response_helper)
        return FPKG_PATCH_FAILURE;
    const struct fpkg_bootstrap_address_range ranges[] = {
        {0x01000000ULL, 0x10000000ULL},
    };
    uint32_t invalid_index;
    if (!fpkg_bootstrap_validate_records(records, count, ranges,
            sizeof(ranges) / sizeof(ranges[0]), &invalid_index)) {
        klog_printf("kstuff-ng: fpkg: [!] A53 worker record %u has invalid VA 0x%lx\n",
                    invalid_index, (unsigned long)records[invalid_index].address);
        return FPKG_PATCH_FAILURE;
    }
    worker = malloc(FPKG_WRITE_BLOB_SIZE);
    if (!worker)
        return FPKG_PATCH_FAILURE;
    struct fpkg_bootstrap_deci_plan plan;
    fpkg_bootstrap_stage_deci_plan(&plan,
        sceKernelReadTsc() ^ ((uint64_t)profile->firmware << 24) ^
            profile->worker_pa, records);
    memcpy(worker, fpkg_write_blob_start, FPKG_WRITE_BLOB_SIZE);
    const struct fpkg_bootstrap_worker_config worker_config = {
        .request_bytes = sizeof(plan),
        .restore_words = 1,
        .response_va = response_helper,
        .restore_va = profile->backtrace_pointer_pa - A53_PA_BIAS,
        .restore_source = profile->worker_pa +
                      FPKG_BOOTSTRAP_WORKER_CONFIG_OFF +
                      offsetof(struct fpkg_bootstrap_worker_config,
                               restore_value),
        .restore_value = profile->backtrace_va,
    };
    memcpy(worker + FPKG_BOOTSTRAP_WORKER_CONFIG_OFF,
           &worker_config, sizeof(worker_config));

    /* The worker occupies a pinned, unused executable page tail. */
    result = FPKG_PATCH_REBOOT_REQUIRED;
    const unsigned max_cycles = FPKG_BOOTSTRAP_MAX_CYCLES;
    for (unsigned cycle = 1; cycle <= max_cycles; ++cycle) {
        if (cycle > 1)
            sleep(FPKG_BOOTSTRAP_RETRY_DELAY_SECONDS);
        /* Upload through lane0 and publish the handler through lane1. Only
         * two confirmed stock responses permit repeating these writes. */
        if (a53_transport_write_memory_on_core(
                A53_CORE_LANE0, profile->worker_pa, worker,
                FPKG_WRITE_BLOB_SIZE) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] A53 worker WRITE_MEMORY lane0 failed; reboot required\n");
            goto out;
        }
        if (a53_transport_write_memory_on_core(
                A53_CORE_LANE1, profile->backtrace_pointer_pa,
                &profile->worker_va, sizeof(profile->worker_va)) != 0) {
            klog_printf("kstuff-ng: fpkg: [!] A53 GET_BACKTRACE WRITE_MEMORY lane1 failed; reboot required\n");
            goto out;
        }
        struct fpkg_bootstrap_worker_result reply = {0};
        enum a53_core_lane executed_lane = A53_CORE_LANE1;
        const int invoke_result = a53_transport_write_worker_invoke(
            &plan, sizeof(plan), &reply, &executed_lane);
        if (invoke_result == 1) {
            if (cycle < max_cycles) {
                klog_printf("kstuff-ng: fpkg: GET_BACKTRACE stock on both lanes; retrying worker and hook in 2 s (cycle %u/%u)\n",
                            cycle + 1, max_cycles);
                continue;
            }
            klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE stock on both lanes after %u cycles; reboot required\n",
                        max_cycles);
            goto out;
        }
        if (invoke_result != 0 || reply.nonce != plan.nonce ||
            reply.marker != FPKG_WRITE_MARKER) {
            klog_printf("kstuff-ng: fpkg: [!] GET_BACKTRACE worker unconfirmed: "
                        "transport=%d marker=0x%08x nonce_match=%u "
                        "status=%u record=%u verified=%u "
                        "publications=%u; reboot required\n",
                        invoke_result, reply.marker,
                        (unsigned)(reply.nonce == plan.nonce), reply.status,
                        reply.index, reply.verified, reply.publications);
            goto out;
        }
        const struct fpkg_bootstrap_result outcome =
            fpkg_bootstrap_result_from_worker(&reply);
        if (!fpkg_bootstrap_result_valid(&outcome, count,
                                         FPKG_BOOTSTRAP_WRITE_TABLE)) {
            klog_printf("kstuff-ng: fpkg: [!] A53 worker stopped: status=%u record=%u publications=%u\n",
                        reply.status, reply.index, reply.publications);
            goto out;
        }
        const unsigned attempt = (cycle - 1U) * 2U +
            (executed_lane == A53_CORE_LANE1 ? 1U : 2U);
        if (attempt > 1U)
            klog_printf("kstuff-ng: fpkg: GET_BACKTRACE worker confirmed on attempt %u (cycle %u/%u, lane%d)\n",
                        attempt, cycle, max_cycles, executed_lane);
        result = FPKG_PATCH_SUCCESS;
        break;
    }
out:
    free(worker);
    return result;
}

int fpkg_write_enable(struct fpkg_patch_transport *transport, uint32_t firmware,
                     enum fpkg_target_type target) {
    if (!transport ||
        (target != FPKG_TARGET_RETAIL && target != FPKG_TARGET_TESTKIT &&
         target != FPKG_TARGET_DEVKIT) || firmware > 0x11400000U)
        return -1;
    const struct write_firmware *profile = fpkg_bootstrap_find_profile(
        g_profiles, sizeof(g_profiles) / sizeof(g_profiles[0]),
        sizeof(g_profiles[0]), offsetof(struct write_firmware, firmware),
        offsetof(struct write_firmware, target), firmware, target);
    if (!profile)
        return -1;
    transport->context = (void *)profile;
    transport->install_bootstrap = write_install;
    transport->bootstrap_write_backend = 1;
    return 0;
}
