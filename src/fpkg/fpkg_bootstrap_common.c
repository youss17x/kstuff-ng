#include "fpkg_bootstrap_common.h"
#include "fpkg_write_layout.h"

#include <string.h>

#define A53_PA_BIAS 0x87f00000ULL

_Static_assert(FPKG_BOOTSTRAP_COUNT == FPKG_BOOTSTRAP_RECORD_COUNT,
               "bootstrap record count");
_Static_assert(sizeof(struct fpkg_bootstrap_record) == 16,
               "bootstrap record ABI");
_Static_assert(sizeof(struct fpkg_bootstrap_deci_plan) ==
                   FPKG_BOOTSTRAP_DECI_RESTORE_OFF &&
               sizeof(struct fpkg_bootstrap_deci_result) ==
                   FPKG_BOOTSTRAP_DECI_RESULT_SIZE,
               "DECI worker ABI");

void fpkg_bootstrap_stage_deci_plan(struct fpkg_bootstrap_deci_plan *plan,
                                    uint64_t nonce,
                                    const struct fpkg_bootstrap_record *records) {
    plan->nonce = nonce;
    plan->magic = FPKG_BOOTSTRAP_DECI_MAGIC;
    plan->count = FPKG_BOOTSTRAP_COUNT;
    memcpy(plan->records, records, sizeof(plan->records));
}

int fpkg_bootstrap_decode_deci_result(
        const struct fpkg_bootstrap_deci_result *deci, uint64_t nonce,
        struct fpkg_bootstrap_worker_result *result) {
    if (!deci || !result || deci->nonce != nonce ||
        (deci->marker != FPKG_BOOTSTRAP_RESULT_MARKER &&
         deci->marker != FPKG_BOOTSTRAP_RESULT_RESTORED))
        return -1;
    memset(result, 0, sizeof(*result));
    result->nonce = deci->nonce;
    result->marker = deci->marker;
    result->status = deci->counters & 0xffU;
    result->index = (deci->counters >> 8) & 0xffU;
    result->verified = (deci->counters >> 16) & 0xffU;
    result->publications = (deci->counters >> 24) & 0xffU;
    return 0;
}
_Static_assert(sizeof(struct fpkg_bootstrap_worker_config) == 0x38 &&
               offsetof(struct fpkg_bootstrap_worker_config, restore_value) ==
                   0x30 &&
               sizeof(struct fpkg_bootstrap_worker_result) == 0x20,
               "shared worker ABI");

struct fpkg_bootstrap_result fpkg_bootstrap_result_from_worker(
        const struct fpkg_bootstrap_worker_result *reply) {
    struct fpkg_bootstrap_result result = {0};
    if (!reply)
        return result;
    result.status = reply->status;
    result.index = reply->index;
    result.verified = reply->verified;
    result.publications = reply->publications;
    result.restored =
        reply->marker == FPKG_BOOTSTRAP_RESULT_RESTORED;
    return result;
}

int fpkg_bootstrap_validate_records(
        const struct fpkg_bootstrap_record *records, uint32_t count,
        const struct fpkg_bootstrap_address_range *ranges, size_t range_count,
        uint32_t *invalid_index) {
    if (invalid_index)
        *invalid_index = 0;
    if (!records || !ranges || !range_count || count != FPKG_BOOTSTRAP_COUNT)
        return 0;
    for (uint32_t i = 0; i < count; i++) {
        const uint64_t address = records[i].address;
        int allowed = 0;
        for (size_t j = 0; j < range_count; j++) {
            if (address >= ranges[j].begin && address < ranges[j].end) {
                allowed = 1;
                break;
            }
        }
        if ((address & 3U) != 0 || address > UINT32_MAX || !allowed) {
            if (invalid_index)
                *invalid_index = i;
            return 0;
        }
    }
    return 1;
}

int fpkg_bootstrap_result_valid(const struct fpkg_bootstrap_result *result,
                                uint32_t count,
                                enum fpkg_bootstrap_result_mode mode) {
    if (!result || count != FPKG_BOOTSTRAP_COUNT || result->index != count)
        return 0;
    switch (mode) {
    case FPKG_BOOTSTRAP_WRITE_TABLE:
        return result->restored == 1 && result->verified == count &&
            result->status == 0 &&
            result->publications == FPKG_WRITE_PUBLICATIONS;
    case FPKG_BOOTSTRAP_MSGBUF_TABLE:
        return result->status == 0 && result->verified == count &&
               result->restored == 1 && result->publications == 4;
    }
    return 0;
}

const void *fpkg_bootstrap_find_profile(const void *profiles, size_t count,
                                       size_t stride, size_t firmware_offset,
                                       size_t target_offset, uint32_t firmware,
                                       enum fpkg_target_type target) {
    if (!profiles || firmware_offset > stride ||
        sizeof(uint32_t) > stride - firmware_offset ||
        target_offset > stride ||
        sizeof(enum fpkg_target_type) > stride - target_offset ||
        count > SIZE_MAX / stride)
        return NULL;
    const uint8_t *cursor = profiles;
    for (size_t i = 0; i < count; i++, cursor += stride) {
        uint32_t entry_firmware;
        enum fpkg_target_type entry_target;
        memcpy(&entry_firmware, cursor + firmware_offset,
               sizeof(entry_firmware));
        memcpy(&entry_target, cursor + target_offset,
               sizeof(entry_target));
        if (entry_firmware == firmware && entry_target == target)
            return cursor;
    }
    return NULL;
}

int fpkg_bootstrap_profile_valid(uint64_t worker_va, uint64_t worker_pa,
                                uint64_t stock_handler_va, uint64_t hook_pa,
                                uint32_t upload_size, int table_hook) {
    if (worker_va < 0x100000ULL || worker_va >= 0x200000ULL ||
        worker_pa != worker_va + A53_PA_BIAS ||
        stock_handler_va < 0x100000ULL ||
        stock_handler_va >= 0x200000ULL ||
        hook_pa < A53_PA_BIAS + 0x100000ULL ||
        hook_pa >= A53_PA_BIAS + 0x200000ULL ||
        (hook_pa & (table_hook ? 7U : 3U)) != 0 ||
        !upload_size || upload_size > 0x1000U ||
        (worker_va & 0xfffU) + upload_size > 0x1000U)
        return 0;
    return 1;
}
