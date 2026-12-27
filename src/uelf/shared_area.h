#pragma once

#include <stdint.h>

#ifndef KSTUFF_OBS
#define KSTUFF_OBS 0
#endif
#ifndef KSTUFF_FSELF_P3_DENY
#define KSTUFF_FSELF_P3_DENY 0
#endif
#ifndef KSTUFF_KLOGK
#define KSTUFF_KLOGK 0
#endif

#if KSTUFF_KLOGK
/*
 * kern.msgbuf on PS5 is Sony's "nanobug:PRIVLOG" text ring, not msgbufp: the
 * sysctl (14.22 handler 0xffffffff806ba270 -> 0xffffffff809c02f0) copies this
 * 128 KiB ring under its spin mutex and returns [pos, end) + [0, pos) once it
 * has wrapped.  Kernel printf and syscall 601 append through 0xffffffff809bfda0.
 * kdata offsets are the same on 14.00 and 14.22 (checked in the 14.00 dump).
 */
/* kdata offsets, identical in the 14.22 code and the 14.00 .data dump. */
enum {
    /* struct mtx "nanobug:PRIVLOG" (spin): lo_name, lo_flags, lo_data, witness, owner word at +0x18. */
    KLOGK_PL_MTX = 0x2d21cd0,
    /* u64 total bytes ever appended (= wrap * size + pos), then u64 record index (bytes, += 20 per append). */
    KLOGK_PL_TOTAL = 0x2d21d10,
    /* char text[0x20000]: what kern.msgbuf returns. */
    KLOGK_PL_TEXT = 0x2d29d30,
    /* uint8_t rec[0x4000]: one 20-byte record per append, indexed mod 0x4000. */
    KLOGK_PL_REC = 0x2d49d30,
    /* u64 wrap count, u32 enabled, u32 pos (0..0x20000 inclusive). */
    KLOGK_PL_META = 0x2d5dd70,
    /* uint32_t bitmap[0x200]: bit i set iff rec[i] starts a record. */
    KLOGK_PL_BITMAP = 0x2d7ddd0,
    KLOGK_PL_TEXT_SIZE = 0x20000,
    KLOGK_PL_REC_SIZE = 0x4000,
    KLOGK_PL_BITMAP_SIZE = KLOGK_PL_REC_SIZE / 8,
    KLOGK_PL_REC_LEN = 20,
    KLOGK_MTX_WORD = 0x18,
};
#define KLOGK_MTX_UNOWNED 4ull
/* "nanobug:" "PRIVLOG\0" */
#define KLOGK_PL_NAME0 0x3a6775626f6e616eull
#define KLOGK_PL_NAME1 0x00474f4c56495250ull

/* Refusal bits (kstuff_klogk.refused); the userland proof in core_main uses bits 0-11 for the same facts. */
enum {
    KLOGK_REFUSE_TRANSLATE = 1 << 12,   /* a page of the mutex/meta/text/rec/bitmap did not translate into DMEM */
    KLOGK_REFUSE_POS = 1 << 13,         /* pos > 0x20000 */
    KLOGK_REFUSE_TOTAL = 1 << 14,       /* total != wrap * 0x20000 + pos */
    KLOGK_REFUSE_RECIDX = 1 << 15,      /* record index not a multiple of 20 */
    KLOGK_REFUSE_RECORD = 1 << 16,      /* last record: not b0 12 00, bitmap bit clear, or old_total + len != total */
};

struct kstuff_klogk_bucket
{
    uint64_t tokens;
    uint64_t tsc;
};

/* 4 KiB pages spanned by each region (none is page aligned). */
enum { KLOGK_TEXT_PAGES = KLOGK_PL_TEXT_SIZE / 4096 + 1, KLOGK_REC_PAGES = KLOGK_PL_REC_SIZE / 4096 + 1,
       KLOGK_BITMAP_PAGES = 2 };

struct kstuff_klogk
{
    /* kdata base, published by kstuff after proving the PRIVLOG layout; 0 keeps UELF lines off. */
    uint64_t kdata;
    /* 0 unresolved, 1 ready, 2 refused (see `refused`). */
    uint64_t state;
    uint64_t refused;
    /* DMEM offsets of the mutex owner word, total/recidx, meta, and of each page of text, rec and bitmap. */
    uint64_t lock_pa;
    uint64_t total_pa;
    uint64_t meta_pa;
    uint64_t text_pa[KLOGK_TEXT_PAGES];
    uint64_t rec_pa[KLOGK_REC_PAGES];
    uint64_t bitmap_pa[KLOGK_BITMAP_PAGES];
    /* Line numbers handed out, dropped lines included: a gap in "kstuff-k: #n" is a drop. */
    uint64_t seq;
    uint64_t lines;
    /* Drops: msg_lock still held after the bounded try; rate limit; refused or changed header. */
    uint64_t busy;
    uint64_t rate;
    uint64_t bad;
    /* Token buckets per class (KLOGK_ROUTINE, KLOGK_URGENT, KLOGK_BULK). */
    struct kstuff_klogk_bucket buckets[3];
    /* Last pass-through (td ^ site) and how many times in a row it repeated. */
    uint64_t bulk_last;
    uint64_t bulk_repeats;
};
#endif

/* Non-canonical owner planted in a free sx lock word: the next acquirer's owner-state read faults with #GP. Tag differs from the 0xdeb7 crypt poison. */
#define KSTUFF_GP_PROBE_POISON 0xdeb6c0ffee000000ull

/* Filled by UELF on the first lock-owner fault and polled by kstuff's main thread, which klogs it. */
struct kstuff_gp_probe
{
    uint64_t lock;
    uint64_t seq;
    uint64_t rip;
    uint64_t reg;
    uint64_t rbx;
    uint64_t rbp;
    uint64_t rsp;
    uint64_t thread;
    uint64_t ret[6];
    /* FPKG syscalls holding SblPfs:sx armed (one per scope, see kstuff_fpkg_scope.p2_armed); the lock is re-poisoned while nonzero. */
    uint64_t armed;
    /* DMEM offset of lock+0x18, cached at arm time so re-poisoning needs no page walk. */
    uint64_t lock_word_pa;
    /* Hijacked return slots not yet consumed by their #GP. */
    uint64_t p2_pending;
    uint64_t p2_hijacks;
    uint64_t p2_emulated;
    /* Bitmask of the last failed P2 emulation (see fpkg.c), relayed to klog. */
    uint64_t p2_last_failure;
    /* "kms" sx guarding the A53 key-index bitmap at +0x88; published by kstuff only after a name and bitmap check, 0 disables the index hooks. */
    uint64_t idx_lock;
    /* DMEM offsets of idx_lock+0x18 and of bitmap qword 3 (indices 0xc0..0xff, qword 4 follows on the same page). */
    uint64_t idx_lock_word_pa;
    uint64_t idx_bitmap_pa;
    /* Bit 0/1/2: indices 0xfe/0xff/0x100 currently taken out of the allocator by kstuff. */
    uint64_t idx_reserved;
    uint64_t idx_gp_hits;
    uint64_t idx_emulated;
    /* Reserved indices a native put had freed and kstuff took back. */
    uint64_t idx_rereserved;
    /* Bitmask of the last index-hook failure (see fpkg.c), relayed to klog. */
    uint64_t idx_last_failure;
    /* Same as armed, for "kms". */
    uint64_t idx_armed;
    /* Lifetime counters: scope arms/disarms that changed a lock bit, and P2 syscall exit hooks that fired. */
    uint64_t arm_calls;
    uint64_t disarm_calls;
    uint64_t exit_hooks;
    /* Poison #GPs per lock, and how many came from threads without that lock armed in their scope. */
    uint64_t sbl_gp_hits;
    uint64_t sbl_foreign;
    uint64_t idx_foreign;
    /* Poisoned or HELD words a waiter had flagged, rewritten to "free with waiters" so the next owner wakes them. */
    uint64_t heals;
    /* TSC of the last poison restore per lock (SblPfs, kms); re-poisoning waits briefly so the faulting spinner can take the free word. */
    uint64_t restore_tsc[2];
    /* cleanup_a53io_pkg_keys handshake: DMEM offset of the poisoned a53io ctx mutex word (0 when none), its ctx and the unmounting thread. */
    uint64_t cleanup_word_pa;
    uint64_t cleanup_ctx;
    uint64_t cleanup_td;
    uint64_t cleanup_planted;
    uint64_t cleanup_emulated;
    uint64_t cleanup_last_failure;
};

/* Planted over verifyImage's sx_xlock return slot; its `ret` then raises #GP. Tag differs from the 0xdeb6 lock and 0xdeb7 crypt poisons. */
#define KSTUFF_FPKG_P2_TAG 0xdeb5c0ffee000000ull
/* Planted over sceSblPfsClearKey's sx_xlock return slot; the low bit keeps it apart from verifyImage's tag so each resumes at its own real return. */
#define KSTUFF_FPKG_P2_CLEAR_TAG (KSTUFF_FPKG_P2_TAG | 1)
/* Planted over verifySuperBlock's sx_xlock return slot for GAME_MOUNT. */
#define KSTUFF_FPKG_P2_SUPER_TAG (KSTUFF_FPKG_P2_TAG | 2)
/* Planted over sceSblPfsClearKey's own return slot for a fake-key pair; the real return is in kstuff_fpkg_scope.p2_clear_return. */
#define KSTUFF_FPKG_P2_CLEAR_RET_TAG (KSTUFF_FPKG_P2_TAG | 3)
/* Planted in the free "kms" index-allocator sx while an FPKG nmount is in flight. */
#define KSTUFF_IDX_LOCK_POISON 0xdeb4c0ffee000000ull
/* get_xts_index/get_cmac_index return-slot tag; the low nibble names the getter so the real return survives lost bookkeeping. */
#define KSTUFF_FPKG_P2_IDX_TAG 0xdeb3c0ffee000000ull
/* Owner value while UELF itself holds "kms" to edit the bitmap; acquirers keep faulting until it is released, so it is never restored by the #GP handler. */
#define KSTUFF_IDX_LOCK_HELD 0xdeb2c0ffee000000ull
/* Owner planted in the a53io ctx mutex at ClearKey time; cleanup_a53io_pkg_keys faults on it right after its failing index puts. */
#define KSTUFF_CLEANUP_MTX_POISON 0xdeb1c0ffee000000ull

/* Outcomes of hijacked sceSblPfsClearKey lock returns, relayed to klog. */
struct kstuff_fpkg_p2_clear_stats
{
    /* Synthetic FD/FC pair: forced to return 0 at the DR-era resume. */
    uint64_t emulated;
    /* Any other pair: stock ClearKey ran unchanged. */
    uint64_t stock;
};

/* "auth sm sx" owner word while free and hooked: every authmgr acquirer's owner-state read faults into UELF. */
#define KSTUFF_FSELF_P3_FREE 0xdeb0c0ffee000000ull
/* Non-canonical owner planted in "application lock" during SYS_execve on 14.22-14.42. */
#define KSTUFF_ASLR_LOCK_POISON 0xdeadc0ffee000000ull
/* Planted over the exec_self_imgact return slot of the application-lock helper. */
#define KSTUFF_ASLR_RET_TAG 0xdeacc0ffee000000ull

enum { SHARED_ASLR_NOTF_SLOTS = 8 };

struct kstuff_aslr_notf_slot
{
    uint64_t td;
    uint64_t ret_slot;
};

/* No-TF ASLR disable (0x400000) via "application lock" during SYS_execve on 14.22-14.42. */
struct kstuff_aslr_notf
{
    /* Published last; nonzero enables the hook. */
    uint64_t lock;
    uint64_t word_pa;
    uint64_t guard;
    uint64_t vop_fn;
    uint64_t vop_str;
    uint64_t armed;
    uint64_t pending;
    uint64_t restore_tsc;
    uint64_t arm_calls;
    uint64_t disarm_calls;
    uint64_t gp_hits;
    uint64_t hijacks;
    uint64_t applied;
    struct kstuff_aslr_notf_slot slots[SHARED_ASLR_NOTF_SLOTS];
};
/* Owner word while UELF holds "auth sm sx" for one authmgr call; contenders are parked on the shadow sx. */
#define KSTUFF_FSELF_P3_HELD 0xdeafc0ffee000000ull
/* Planted as a parked contender's sx_xlock owner value ([rbp-0x50] and r15): taking the shadow sx then faults at td_locks++, and writes this owner. */
#define KSTUFF_FSELF_P3_WOKEN 0xdeaec0ffee000000ull

enum { SHARED_FSELF_P3_CTX_SLOTS = 64 };

enum { SHARED_FSELF_P3_TRACE_SLOTS = 128, SHARED_FSELF_P3_HDR_BACKUP = 0x6a0 };

/* "auth sm sx" HELD, or shadow sleepers without a holder, for longer than this is reported as stuck. */
#define KSTUFF_FSELF_P3_STUCK_MS 1000

/* One authmgr call on an FSELF-relevant path, written by UELF and drained to klog by kstuff's relay. */
struct kstuff_fself_p3_event
{
    /* rdtsc >> 16. */
    uint32_t tsc;
    uint8_t site;
    uint8_t outcome;
    uint16_t count;
    uint32_t id;
    uint32_t value;
};

/* A SAMU context created by a swapped FSELF verifyHeader; id is the SAMU context id stored at ctx+0x1c. */
struct kstuff_fself_p3_ctx
{
    uint64_t ctx;
    uint64_t id;
};

/* struct sx as sx_xlock/sx_xunlock use it: lock_object (name, flags, recursion count, witness), then the owner word. */
struct kstuff_fself_p3_sx
{
    uint64_t name;
    uint32_t flags;
    uint32_t recurse;
    uint64_t witness;
    uint64_t word;
};

/* No-TF FSELF hooks on "auth sm sx"; addresses are published by kstuff, counters relayed to klog. */
struct kstuff_fself_p3
{
    uint64_t mailbox_handle;
    uint64_t guard;
    /* Kernel VA of `shadow`: contenders of a HELD "auth sm sx" sleep on its sleepqueue. */
    uint64_t shadow_va;
    /* Owner value whose td_state (+0x400) is fake_state, i.e. never TDS_RUNNING, so sx_xlock sleeps instead of spinning. */
    uint64_t fake_owner;
    /* Published last; nonzero enables the hook. */
    uint64_t lock;
    /* DMEM offset of lock+0x18, cached on first use. */
    uint64_t word_pa;
    /* Thread UELF holds the lock for, 0 when FREE. */
    uint64_t holder;
    uint64_t acquired;
    uint64_t spins;
    uint64_t handovers;
    uint64_t handover_ret;
    uint64_t passthrough;
    uint64_t returns;
    uint64_t verify_swapped;
    uint64_t loadable_emulated;
    uint64_t segment_emulated;
    uint64_t block_emulated;
    uint64_t multi_emulated;
    uint64_t finalized;
    uint64_t live_ctx;
    uint64_t last_failure;
    uint64_t heals;
    uint64_t rearms;
    /* Contenders moved onto the shadow sx, parked contenders that took it (woken), and of those the ones sent back to retry their sx_xlock call. */
    uint64_t sleeps;
    uint64_t wakes;
    uint64_t restarts;
    /* Releases that woke shadow sleepers through the caller's own sx_xunlock call. */
    uint64_t handoffs;
    /* FSELF id matched at a different context pointer than verifyHeader's; load/decrypt requests SAMU ran; FSELF requests failed in place; copies started. */
    uint64_t ctx_alias;
    uint64_t native_loads;
    uint64_t denied;
    uint64_t copy_tries;
    /* KSTUFF_FSELF_P3_NOXO: FSELF headers IsPS5Title would send down the XO route, and of those the PAIDs added to / already on the XO fallback list. */
    uint64_t xo_eligible;
    uint64_t xo_listed;
    uint64_t xo_present;
    /* Watchdog.  rdtsc and site of the current HELD acquisition (0 when FREE); TSC ticks per ms, calibrated by kstuff (0 disables it). */
    uint64_t holder_tsc;
    uint64_t holder_site;
    uint64_t tsc_per_ms;
    /* Calibration handshake: kstuff sets cal_req = 1 and enters UELF, whose first entry stamps cal_tsc and clears cal_req. */
    uint64_t cal_req;
    uint64_t cal_tsc;
    /* Longest completed hold and its site. */
    uint64_t max_hold_ticks;
    uint64_t max_hold_site;
    /* Holds a UELF entry saw HELD for longer than KSTUFF_FSELF_P3_STUCK_MS (each hold counts once); the last one's thread, site and age, kept growing while it lasts. */
    uint64_t stuck_holds;
    uint64_t stuck_td;
    uint64_t stuck_site;
    uint64_t stuck_age_ms;
    uint64_t stuck_reported;
    /* Last whole-second age a kstuff-k watchdog line went out for (1, 2, 4 ... s), per kind. */
    uint64_t stuck_logged_s;
    uint64_t strand_logged_s;
    /* Shadow sleepers flagged while the real lock is not HELD (nobody will wake them): first-seen tsc, strands older than the limit, last words seen. */
    uint64_t strand_since;
    uint64_t strand_reported;
    uint64_t strands;
    uint64_t strand_shadow;
    uint64_t strand_word;
    /* td_locks++ faults of parked contenders that took the shadow with rbx no longer the shadow (Giant re-take). */
    uint64_t woken_giant;
    struct kstuff_fself_p3_sx shadow;
    /* Zeroed (TDS_INACTIVE); fake_owner + 0x400 points at its 16-aligned part. */
    uint32_t fake_state[8];
    struct kstuff_fself_p3_ctx ctxs[SHARED_FSELF_P3_CTX_SLOTS];
    /* FSELF header bytes under the mini-syscore swap; only one verifyHeader is in flight because UELF holds "auth sm sx" across it. */
    uint8_t hdr_backup[SHARED_FSELF_P3_HDR_BACKUP];
    /* Events written so far; slot = seq % SHARED_FSELF_P3_TRACE_SLOTS. */
    uint64_t trace_seq;
    struct kstuff_fself_p3_event trace[SHARED_FSELF_P3_TRACE_SLOTS];
};

enum {
    SHARED_FAKE_KEY_SLOTS = 63,
    SHARED_FPKG_PLAINTEXT_LATCH_SLOTS = 8,
    SHARED_FPKG_SCOPE_SLOTS = 8,
#if KSTUFF_OBS
    SHARED_SUD_SLOTS = 128,
    SHARED_SUD_HASH_BUCKETS = 256,
#else
    SHARED_SUD_SLOTS = 256,
    SHARED_SUD_HASH_BUCKETS = 512,
#endif
    SHARED_LOG_WORD_CAP = 16,
    SHARED_LOG_MSG_CAP = 488,
    SHARED_IOCTL_COM_TRACK_CAP = 128,
};

#if KSTUFF_OBS
enum { SHARED_AREA_SIZE = 32768 };
#else
enum { SHARED_AREA_SIZE = 32768 };
#endif
_Static_assert(SHARED_AREA_SIZE <= 32768 && (SHARED_AREA_SIZE & 4095) == 0,
               "SHARED_AREA_SIZE must be page-aligned and fit in the comparison_table slack");

struct kstuff_fpkg_plaintext_latch
{
    uint64_t td;
    uint64_t state;
};

struct kstuff_fpkg_scope
{
    uint64_t td;
    uint64_t state;
    /* Stack slot holding a P2 tag for this thread, 0 when none is outstanding; the hooked calls are sequential per thread, so one slot covers all three. */
    uint64_t p2_slot;
    /* Locks this thread's current FPKG syscall armed (FPKG_P2_LOCK_*), so every disarm path drops each count at most once. */
    uint64_t p2_armed;
    /* Real return address behind KSTUFF_FPKG_P2_CLEAR_RET_TAG and the fake pair (XTS << 32 | CMAC) to release there. */
    uint64_t p2_clear_return;
    uint64_t p2_clear_pair;
};

/*
 * verifyImage command 0x101 normally asks sm_pfs to read these two regions
 * through its file-image handle.  PLAINTEXT_NOAUTH snapshots them explicitly
 * before nmount so the mailbox trap never has to call VFS while the debug
 * exception is active.
 */
struct kstuff_fpkg_plaintext_staging
{
    uint64_t td;
    uint64_t ready;
    uint64_t bytes_written;
    uint64_t reserved;
    uint8_t fih[0x1000];
    uint8_t superblock[0x5a0];
};

struct kstuff_metrics
{
    uint64_t handle_entries;
    uint64_t handle_from_userspace_entries;
    uint64_t handle_doreti_iret_entries;
    uint64_t debug_reg_decrypt_events;
    uint64_t debug_reg_decrypt_rax;
    uint64_t debug_reg_decrypt_rcx;
    uint64_t debug_reg_decrypt_rdx;
    uint64_t debug_reg_decrypt_rbx;
    uint64_t debug_reg_decrypt_rbp;
    uint64_t debug_reg_decrypt_rsi;
    uint64_t debug_reg_decrypt_rdi;
    uint64_t debug_reg_decrypt_r8;
    uint64_t debug_reg_decrypt_r9;
    uint64_t debug_reg_decrypt_r10;
    uint64_t debug_reg_decrypt_r11;
    uint64_t debug_reg_decrypt_r12;
    uint64_t debug_reg_decrypt_r13;
    uint64_t debug_reg_decrypt_r14;
    uint64_t debug_reg_decrypt_r15;
    uint64_t debug_reg_decrypt_rsi_only_events;
    uint64_t debug_reg_decrypt_rsi_multi_events;
    uint64_t debug_reg_decrypt_non_rsi_single_events;
    uint64_t debug_reg_decrypt_non_rsi_multi_events;
    uint64_t debug_unhandled_traps;
    uint64_t mailbox_traps;
    uint64_t mailbox_fself;
    uint64_t mailbox_fpkg;
    uint64_t mailbox_npdrm;
    uint64_t mailbox_unhandled;
    uint64_t fself_traps;
    uint64_t fpkg_traps;
    uint64_t syscall_fix_traps;
    uint64_t syscall_kekcall_dispatches;
    uint64_t syscall_fself_dispatches;
    uint64_t syscall_fpkg_dispatches;
    uint64_t syscall_ioctl_dispatches;
    uint64_t syscall_fix_dispatches;
    uint64_t ioctl_prefilter_allowed;
    uint64_t ioctl_prefilter_skipped;
    uint64_t ioctl_prefilter_copy_in_fail_open;

    uint64_t handle_cycles_total;
    uint64_t handle_cycles_max;
    uint64_t handle_syscall_cycles_total;
    uint64_t handle_syscall_cycles_max;
    uint64_t generic_decrypt_cycles_total;
    uint64_t generic_decrypt_cycles_max;
    uint64_t fpkg_crypto_request_cycles_total;
    uint64_t fpkg_crypto_request_cycles_max;
    uint64_t npdrm_mailbox_cycles_total;
    uint64_t npdrm_mailbox_cycles_max;
    uint64_t xts_cycles_total;
    uint64_t xts_cycles_max;
    uint64_t virt2phys_cycles_total;
    uint64_t virt2phys_cycles_max;
    uint64_t copy_from_cycles_total;
    uint64_t copy_from_cycles_max;
    uint64_t copy_to_cycles_total;
    uint64_t copy_to_cycles_max;
    uint64_t syscall_execve_armed;
    uint64_t syscall_execve_trap;
    uint64_t syscall_execve_emulated;
    uint64_t syscall_dynlib_load_prx_armed;
    uint64_t syscall_dynlib_load_prx_trap;
    uint64_t syscall_dynlib_load_prx_emulated;
    uint64_t syscall_get_self_auth_info_armed;
    uint64_t syscall_get_self_auth_info_trap;
    uint64_t syscall_get_self_auth_info_emulated;
    uint64_t syscall_get_sdk_compiled_version_armed;
    uint64_t syscall_get_sdk_compiled_version_trap;
    uint64_t syscall_get_sdk_compiled_version_emulated;
    uint64_t syscall_get_fpkg_sdk_compiled_version_armed;
    uint64_t syscall_get_fpkg_sdk_compiled_version_trap;
    uint64_t syscall_get_fpkg_sdk_compiled_version_emulated;
    uint64_t npdrm_ioctl_dispatched;
    uint64_t npdrm_ioctl_emulated;
    uint64_t npdrm_ioctl_not_debug;
    uint64_t npdrm_ioctl_user_fault;
    uint64_t npdrm_ioctl_decrypt_fail;
    uint64_t reserved_syscall_metrics[1];
    uint64_t syscall_nmount_armed;
    uint64_t syscall_nmount_trap;
    uint64_t syscall_nmount_emulated;
    uint64_t syscall_unmount_armed;
    uint64_t syscall_unmount_trap;
    uint64_t syscall_unmount_emulated;
    uint64_t syscall_ioctl_armed;
    uint64_t syscall_ioctl_trap;
    uint64_t syscall_ioctl_emulated;
    uint64_t syscall_mprotect_armed;
    uint64_t syscall_mprotect_trap;
    uint64_t syscall_mprotect_emulated;
    uint64_t syscall_mdbg_call_armed;
    uint64_t syscall_mdbg_call_trap;
    uint64_t syscall_mdbg_call_emulated;

    uint64_t fself_header_cache_hits;
    uint64_t fself_header_cache_misses;
    uint64_t fself_context_cache_hits;
    uint64_t fself_context_cache_misses;
    uint64_t fself_header_parse_fself;
    uint64_t fself_header_parse_not_fself;
    uint64_t fself_header_parse_failures;
    uint64_t fself_authinfo_loads;
    uint64_t fself_authinfo_found;
    uint64_t fself_mailbox_verify_header;
    uint64_t fself_mailbox_verify_header_emulated;
    uint64_t fself_mailbox_load_self_segment;
    uint64_t fself_mailbox_load_self_segment_emulated;
    uint64_t fself_mailbox_decrypt_self_block;
    uint64_t fself_mailbox_decrypt_self_block_emulated;
    uint64_t fself_mailbox_decrypt_multiple_self_blocks;
    uint64_t fself_mailbox_decrypt_multiple_self_blocks_emulated;
    uint64_t fself_trap_is_loadable2;
    uint64_t fself_trap_is_loadable2_emulated;
    uint64_t fself_trap_watchpoint;
    uint64_t fself_trap_watchpoint_emulated;
    uint64_t fself_trap_epilogue;
    uint64_t fself_trap_epilogue_emulated;
    uint64_t fself_mailbox_cycles_total;
    uint64_t fself_mailbox_cycles_max;
    uint64_t fself_trap_cycles_total;
    uint64_t fself_trap_cycles_max;

    uint64_t fake_key_has_hits;
    uint64_t fake_key_has_misses;
    uint64_t fake_key_get_hits;
    uint64_t fake_key_get_misses;
    uint64_t fake_key_registers;
    uint64_t fake_key_unregisters;

    uint64_t pfs_derive_calls;
    uint64_t pfs_derive_successes;
    uint64_t pfs_derive_failures;
    uint64_t hmac_cache_hits;
    uint64_t hmac_cache_misses;
    uint64_t xts_cache_hits;
    uint64_t xts_cache_misses;
    uint64_t fpu_enters;
    uint64_t fpu_nested_enters;
    uint64_t fpu_enter_failures;

    uint64_t crypto_requests_total;
    uint64_t crypto_requests_emulated;
    uint64_t crypto_requests_fallback;
    uint64_t crypto_requests_failed;
    uint64_t crypto_messages_total;
    uint64_t crypto_messages_xts;
    uint64_t crypto_messages_hmac;
    uint64_t crypto_messages_other;
    uint64_t crypto_emulated_messages;
    uint64_t hmac_requests;
    uint64_t hmac_bytes;
    uint64_t xts_requests;
    uint64_t xts_sectors;
    uint64_t xts_run_messages_total;

    uint64_t xts_full_direct_runs;
    uint64_t xts_full_direct_sectors;
    uint64_t xts_full_fallback_sectors;

    uint64_t verify_superblock_mailbox;
    uint64_t verify_superblock_emulated;
    uint64_t clear_key_mailbox;
    uint64_t clear_key_emulated;

    uint64_t npdrm_mailbox_total;
    uint64_t npdrm_mailbox_emulated;
    uint64_t npdrm_cmd5;
    uint64_t npdrm_cmd6;
    uint64_t npdrm_debug_rif_matches;
    uint64_t npdrm_reject_bad_lr;
    uint64_t npdrm_reject_copy_in_fail;
    uint64_t reserved_npdrm_metric;
    uint64_t npdrm_reject_bad_rif_type;
    uint64_t npdrm_reject_fpu_fail;
    uint64_t npdrm_reject_bad_hash;
    uint64_t npdrm_reject_bad_secret;
    uint64_t npdrm_reject_copy_out_fail;

    uint64_t virt2phys_calls;
    uint64_t virt2phys_failures;
    uint64_t copy_from_calls;
    uint64_t copy_from_bytes;
    uint64_t copy_from_failures;
    uint64_t copy_to_calls;
    uint64_t copy_to_bytes;
    uint64_t copy_to_failures;

    uint64_t fpkg_reject_xts_non_fake;
    uint64_t fpkg_reject_hmac_non_fake;
    uint64_t fpkg_reject_hmac_bad_shape;
    uint64_t fpkg_reject_other_message;
    uint64_t fpkg_request_no_emulation;
    uint64_t fpkg_request_fpu_enter_fail;

    uint64_t shared_area_snapshots;
    uint64_t log_word_writes;
    uint64_t log_msg_writes;
    uint64_t log_msg_bytes;

    /* Keep new metrics appended so existing field offsets remain stable. */
    uint64_t uelf_main_entries;
    uint64_t uelf_main_trap_read_failures;
    uint64_t uelf_main_just_return_read_failures;
    uint64_t uelf_main_trap_write_failures;
    uint64_t uelf_main_cycles_total;
    uint64_t uelf_main_cycles_max;

    uint64_t run_gadget_calls;
    uint64_t run_gadget_failures;
    uint64_t run_gadget_cycles_total;
    uint64_t run_gadget_cycles_max;

    uint64_t scalar_copy_from_calls;
    uint64_t scalar_copy_from_cycles_total;
    uint64_t scalar_copy_from_cycles_max;
    uint64_t scalar_copy_to_calls;
    uint64_t scalar_copy_to_cycles_total;
    uint64_t scalar_copy_to_cycles_max;

    uint64_t crypto_message_snapshot_reads;
    uint64_t crypto_message_snapshot_failures;
    uint64_t crypto_message_snapshot_cycles_total;
    uint64_t crypto_message_snapshot_cycles_max;

    uint64_t trap_mapping_hits;
    uint64_t trap_mapping_misses;
    uint64_t trap_mapping_fallbacks;
    uint64_t just_return_mapping_hits;
    uint64_t just_return_mapping_misses;
    uint64_t just_return_mapping_fallbacks;
    uint64_t pcpu_mapping_hits;
    uint64_t pcpu_mapping_misses;
    uint64_t pcpu_mapping_fallbacks;
    uint64_t tss_mapping_hits;
    uint64_t tss_mapping_misses;
    uint64_t tss_mapping_fallbacks;
    uint64_t wrmsr_args_mapping_hits;
    uint64_t wrmsr_args_mapping_misses;
    uint64_t wrmsr_args_mapping_fallbacks;

    /* R09: operation counts and transitions eliminated by the DR chain. */
    uint64_t dbg_read_calls;
    uint64_t dbg_write_calls;
    uint64_t dbg_write_chain_calls;
    uint64_t dbg_write_elided_gadgets;
    uint64_t cr0_read_calls;
    uint64_t cr0_write_calls;
    uint64_t msr_read_calls;
    uint64_t msr_write_calls;
    uint64_t cr0_read_clear_calls;
    uint64_t reserved_cr0_read_clear_slot;
    uint64_t cr0_clear_elided_transitions;
    uint64_t cr0_ts_already_clear;
    uint64_t fpu_exit_failures;

    /* Hardware DR snapshots avoided when PCB_DBREGS is clear. */
    uint64_t dbg_snapshot_reads;
    uint64_t dbg_snapshot_skips;

    /* CR0 chain which avoids the secondary XSAVE/FXSAVE fault. */
    uint64_t cr0_chain_read_clear_calls;
    uint64_t cr0_deferred_restore_arms;
    uint64_t cr0_chain_failures;
    uint64_t cr0_restore_calls;
    uint64_t reserved_cr0_restore_slot;
    uint64_t cr0_fast_enter_arms;
    uint64_t cr0_fast_enter_failures;
    uint64_t fpu_exits;

    /* End-to-end and CR0-only FPU transition timings (TSC cycles). */
    uint64_t fpu_enter_cycles_total;
    uint64_t fpu_enter_cycles_max;
    uint64_t fpu_exit_cycles_total;
    uint64_t fpu_exit_cycles_max;
    uint64_t cr0_read_clear_cycles_total;
    uint64_t cr0_read_clear_cycles_max;
    uint64_t cr0_restore_cycles_total;
    uint64_t cr0_restore_cycles_max;

    /* Fixed per-CPU KELF hook mappings and their complete arm cost. */
    uint64_t cr0_enter_hook_mapping_hits;
    uint64_t cr0_enter_hook_mapping_misses;
    uint64_t cr0_enter_hook_mapping_fallbacks;
    uint64_t cr0_exit_hook_mapping_hits;
    uint64_t cr0_exit_hook_mapping_misses;
    uint64_t cr0_exit_hook_mapping_fallbacks;
    uint64_t cr0_fast_enter_arm_cycles_total;
    uint64_t cr0_fast_enter_arm_cycles_max;
    uint64_t cr0_deferred_arm_cycles_total;
    uint64_t cr0_deferred_arm_cycles_max;

    /* Runtime-selected architectural FPU state save path. */
    uint64_t fpu_xcr0_initializations;
    uint64_t fpu_xsave_calls;
    uint64_t fpu_xsavec_calls;
    uint64_t fpu_xsave_cycles_total;
    uint64_t fpu_xsave_cycles_max;
    uint64_t fpu_xrstor_cycles_total;
    uint64_t fpu_xrstor_cycles_max;

    /* Profile-selected per-mount PLAINTEXT_NOAUTH G6 marker. */
    uint64_t fpkg_plaintext_g6_traps;
    uint64_t fpkg_plaintext_profile_matches;
    uint64_t fpkg_plaintext_g6_applied;
    uint64_t fpkg_plaintext_g6_bad_initial_indices;
    uint64_t fpkg_plaintext_g6_copy_failures;

    /* Last exactly matched verifyImage request and ShellCore hook state. */
    uint64_t fpkg_verify_last_lr;
    uint64_t fpkg_verify_expected_lr;
    uint64_t fpkg_verify_last_req0;
    uint64_t fpkg_verify_last_req3;
    uint64_t fpkg_verify_last_fih_pa;
    uint64_t fpkg_verify_last_sblock_pa;
    uint64_t fpkg_verify_last_icv_pa;
    uint64_t fpkg_verify_last_malformed;
    uint64_t fpkg_verify_last_latch_td;
    uint64_t fpkg_plaintext_hook_stage;
    uint64_t fpkg_plaintext_hook_value;

    /* Synthetic cleanup call-site handling. */
    uint64_t fpkg_plaintext_cleanup_put_emulated;
};

struct kstuff_word_log_entry
{
    uint64_t seq;
    uint64_t word;
};

struct kstuff_word_log
{
    uint64_t next_seq;
    struct kstuff_word_log_entry entries[SHARED_LOG_WORD_CAP];
};

struct kstuff_ioctl_com_entry
{
    uint64_t com;
    uint32_t total_hits;
    uint32_t emulated_hits;
    uint32_t cmd5_hits;
    uint32_t cmd6_hits;
};

struct kstuff_ioctl_com_table
{
    uint64_t write_lock;
    uint64_t overflows;
    struct kstuff_ioctl_com_entry entries[SHARED_IOCTL_COM_TRACK_CAP];
};

struct kstuff_msg_log
{
    uint64_t write_lock;
    uint64_t next_seq;
    char bytes[SHARED_LOG_MSG_CAP];
};

struct kstuff_snapshot
{
    uint64_t bitmask;
    uint64_t ready_mask;
    struct kstuff_metrics metrics;
    struct kstuff_word_log word_log;
    struct kstuff_ioctl_com_table ioctl_com_table;
    struct kstuff_msg_log msg_log;
    /* Exact lifetime gauge; kept outside metrics so concurrent retain/release
     * cannot leave a mirrored diagnostic value stale. */
    uint64_t fpkg_plaintext_key_pairs_outstanding;
};

struct kstuff_fake_key_gens
{
    uint32_t seq;
    uint32_t slot[SHARED_FAKE_KEY_SLOTS];
};

struct shared_area_layout
{
    uint64_t bitmask;
    uint64_t ready_mask;
    /* Reuses the former pad so layout offsets stay aligned. */
    struct kstuff_fpkg_p2_clear_stats p2_clear;
    uint8_t key_data[SHARED_FAKE_KEY_SLOTS][32];
    /* A53 patch readiness is shared by every per-CPU uelf image. */
    uint64_t fpkg_a53_patch_ready;
    struct kstuff_fpkg_plaintext_latch
        fpkg_plaintext_latches[SHARED_FPKG_PLAINTEXT_LATCH_SLOTS];
    /* Only ShellCore's four public game-package wrappers create these
     * per-thread scopes. nmount/unmount remain completely stock elsewhere. */
    struct kstuff_fpkg_scope fpkg_scopes[SHARED_FPKG_SCOPE_SLOTS];
    struct kstuff_fpkg_plaintext_staging fpkg_plaintext_staging;
    /* Synthetic FE/FF indices identify retained FD/FC handles.  They survive
     * cleanup_a53io_pkg_keys and end at the matching sceSblPfsClearKey pair
     * tree-miss in a later unmount syscall. */
    /* XTS and CMAC are created and destroyed as one synthetic pair.  Keep a
     * single lifetime counter so an interrupted path cannot leave the two
     * halves permanently out of sync. */
    uint64_t fpkg_plaintext_key_pairs_outstanding;
    uint64_t fpkg_plaintext_key_pairs_reserved;
    /* Kernel-only pool of shadow contexts; no UELF alias is needed. */
    uint64_t fpkg_resume_shadow_kernel;
    struct kstuff_gp_probe gp_probe;
    struct kstuff_fself_p3 fself_p3;
    struct kstuff_aslr_notf aslr_notf;
    struct kstuff_fake_key_gens fake_key_gens;
#if KSTUFF_KLOGK
    struct kstuff_klogk klogk;
#endif
    uint64_t sud_lock;
    /* Active SUD slots occupy [0, sud_active_count).  The sequence protects
     * lock-free hash lookups. */
    uint64_t sud_active_count;
    uint64_t sud_lookup_seq;
    /* Dedicated all-hooked sysentvec installed per-process when opting into SUD. */
    uint64_t sud_sysentvec;
    struct kstuff_sud_slot {
        uint64_t td;
        uint64_t proc;
        uint64_t allow_start;
        uint64_t allow_end;
        uint64_t selector;
        uint64_t handler;
        uint32_t active;
        uint32_t pid;
    } sud_slots[SHARED_SUD_SLOTS];
    /* Open-addressed hash table mapping td -> (slot_idx + 1), 0 = empty.
     * Protected by sud_lock for writers and sud_lookup_seq for lock-free readers. */
    uint16_t sud_hash[SHARED_SUD_HASH_BUCKETS];
#if KSTUFF_OBS
    struct kstuff_metrics metrics;
    struct kstuff_word_log word_log;
    struct kstuff_ioctl_com_table ioctl_com_table;
    struct kstuff_msg_log msg_log;
#endif
};

extern struct shared_area_layout shared_area;

#if KSTUFF_OBS
#define METRIC_INC(field) __atomic_fetch_add(&shared_area.metrics.field, 1, __ATOMIC_RELAXED)
#define METRIC_ADD(field, value) __atomic_fetch_add(&shared_area.metrics.field, (uint64_t)(value), __ATOMIC_RELAXED)
#define METRIC_MAX(field, value) do { \
    uint64_t _metric_max_value = (uint64_t)(value); \
    uint64_t _metric_max_old = __atomic_load_n(&shared_area.metrics.field, __ATOMIC_RELAXED); \
    while(_metric_max_value > _metric_max_old \
       && !__atomic_compare_exchange_n(&shared_area.metrics.field, &_metric_max_old, _metric_max_value, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {} \
} while(0)
#else
#define METRIC_INC(field) do { } while(0)
#define METRIC_ADD(field, value) do { } while(0)
#define METRIC_MAX(field, value) do { } while(0)
#endif

_Static_assert(sizeof(struct kstuff_metrics) == 2312, "unexpected metrics size");
_Static_assert(sizeof(struct kstuff_word_log) == 264, "unexpected word log size");
_Static_assert(sizeof(struct kstuff_ioctl_com_entry) == 24, "unexpected ioctl com entry size");
_Static_assert(sizeof(struct kstuff_ioctl_com_table) == 3088, "unexpected ioctl com table size");
_Static_assert(sizeof(struct kstuff_msg_log) == 504, "unexpected message log size");
_Static_assert(sizeof(struct kstuff_snapshot) == 6192, "unexpected snapshot size");
_Static_assert(sizeof(struct kstuff_fake_key_gens) == 256, "unexpected fake_key_gens size");
#define KSTUFF_GP_PROBE_SIZE (sizeof(struct kstuff_gp_probe) + SHARED_FPKG_SCOPE_SLOTS * 4 * sizeof(uint64_t))
#define KSTUFF_FSELF_P3_SIZE sizeof(struct kstuff_fself_p3)
#define KSTUFF_ASLR_NOTF_SIZE sizeof(struct kstuff_aslr_notf)
#define KSTUFF_FAKE_KEY_GENS_SIZE sizeof(struct kstuff_fake_key_gens)
#define KSTUFF_SUD_SIZE (4 * sizeof(uint64_t) + sizeof(struct kstuff_sud_slot) * SHARED_SUD_SLOTS + sizeof(uint16_t) * SHARED_SUD_HASH_BUCKETS)
#if KSTUFF_KLOGK
#define KSTUFF_KLOGK_SIZE sizeof(struct kstuff_klogk)
#else
#define KSTUFF_KLOGK_SIZE 0
#endif
#if KSTUFF_OBS
_Static_assert(sizeof(struct shared_area_layout) == 14072 + KSTUFF_GP_PROBE_SIZE + KSTUFF_FSELF_P3_SIZE + KSTUFF_ASLR_NOTF_SIZE + KSTUFF_FAKE_KEY_GENS_SIZE + KSTUFF_KLOGK_SIZE + KSTUFF_SUD_SIZE, "unexpected shared_area size");
#else
_Static_assert(sizeof(struct shared_area_layout) == 7904 + KSTUFF_GP_PROBE_SIZE + KSTUFF_FSELF_P3_SIZE + KSTUFF_ASLR_NOTF_SIZE + KSTUFF_FAKE_KEY_GENS_SIZE + KSTUFF_KLOGK_SIZE + KSTUFF_SUD_SIZE, "unexpected non-OBS shared_area size");
#endif
_Static_assert(sizeof(struct shared_area_layout) <= SHARED_AREA_SIZE, "shared_area must fit in configured mapping");
