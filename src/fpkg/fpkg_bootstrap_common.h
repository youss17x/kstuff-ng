#ifndef FPKG_BOOTSTRAP_COMMON_H
#define FPKG_BOOTSTRAP_COMMON_H

#include "fpkg_patch.h"
#include "fpkg_bootstrap_layout.h"
#include <stddef.h>
#include <stdint.h>

struct fpkg_bootstrap_address_range {
    uint64_t begin, end; /* Half-open IO-regime VA range. */
};

enum fpkg_bootstrap_result_mode {
    FPKG_BOOTSTRAP_WRITE_TABLE,
    FPKG_BOOTSTRAP_MSGBUF_TABLE,
};

struct fpkg_bootstrap_result {
    uint32_t status, index, verified;
    uint32_t restored, publications;
};

struct fpkg_bootstrap_deci_plan {
    uint64_t nonce;
    uint32_t magic, count;
    struct fpkg_bootstrap_record records[FPKG_BOOTSTRAP_COUNT];
};

struct fpkg_bootstrap_deci_result {
    uint64_t nonce;
    uint32_t marker;
    uint32_t counters; /* status, index, verified, publications: 8 bits each */
};

struct fpkg_bootstrap_worker_result;

void fpkg_bootstrap_stage_deci_plan(struct fpkg_bootstrap_deci_plan *plan,
                                    uint64_t nonce,
                                    const struct fpkg_bootstrap_record *records);
int fpkg_bootstrap_decode_deci_result(
    const struct fpkg_bootstrap_deci_result *deci, uint64_t nonce,
    struct fpkg_bootstrap_worker_result *result);

struct fpkg_bootstrap_worker_config {
    uint64_t request_bytes;
    uint32_t reserved;
    uint32_t restore_words;
    uint64_t response_va;
    uint64_t restore_va;
    uint64_t restore_source;
    uint64_t reserved2;
    uint64_t restore_value;
};

struct fpkg_bootstrap_worker_result {
    uint64_t nonce;
    uint32_t marker, status, index, verified, publications;
};

struct fpkg_bootstrap_result fpkg_bootstrap_result_from_worker(
    const struct fpkg_bootstrap_worker_result *reply);

int fpkg_bootstrap_validate_records(
    const struct fpkg_bootstrap_record *records, uint32_t count,
    const struct fpkg_bootstrap_address_range *ranges, size_t range_count,
    uint32_t *invalid_index);

/* Preserve backend-specific success conditions after normalizing the reply. */
int fpkg_bootstrap_result_valid(const struct fpkg_bootstrap_result *result,
                               uint32_t count,
                               enum fpkg_bootstrap_result_mode mode);

/* Match exact firmware/target fields in backend-specific profile arrays. */
const void *fpkg_bootstrap_find_profile(const void *profiles, size_t count,
                                       size_t stride, size_t firmware_offset,
                                       size_t target_offset, uint32_t firmware,
                                       enum fpkg_target_type target);

int fpkg_bootstrap_profile_valid(uint64_t worker_va, uint64_t worker_pa,
                                uint64_t stock_handler_va, uint64_t hook_pa,
                                uint32_t upload_size, int table_hook);

#endif
