#include <sys/types.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/sysent.h>
#include "sud.h"
#include "shared_area.h"
#include "structs.h"
#include "traps.h"
#include "utils.h"

extern char syscall_after[];
extern char doreti_iret[];
extern char copyout[];
extern char p_sysent[];
extern char sysentvec[];

enum {
    SUD_USER_VA_LIMIT            = 0x0000800000000000ull,
    SUD_USER_VA_MIN              = 0x10000ull,
    SUD_EJUSTRETURN              = -2,
    SUD_PS5_R10_SENTINEL         = 0x515ca11ull,
    SUD_PROC_DYNLIB_OFF          = 0x3e8,
    SUD_DYNLIB_SYSCALL_START_OFF = 0xf0,
    SUD_DYNLIB_SYSCALL_END_OFF   = 0xf8,
    SUD_RFLAGS_CLEAR_MASK        = 0x500ull, /* PSL_T (0x100) | PSL_D (0x400) */
};

/* On FW 14.00-14.42, the dynlib_allow flag moved inside p_dynlib, while the
 * allowed syscall VA range [p_dynlib+0xf0, p_dynlib+0xf8) remained unchanged
 * (verified on 13.60, 14.40, and 14.42).  Widen that range to [0, ~0ull)
 * after validating it holds a plausible user VA range or is already open. */
static inline int sud_uses_dynlib_range(uint64_t fw)
{
    switch(fw)
    {
    case 0x1400: case 0x1410:
    case 0x1420: case 0x1422: case 0x1423:
    case 0x1440: case 0x1442:
        return 1;
    default:
        return 0;
    }
}

/* Kernel images assign proc+0x3e8 and check this field when deciding whether
 * to accept a syscall outside the usual entry point.  The field moved twice;
 * keep the supported firmware list explicit so unknown layouts fail closed. */
static inline uint64_t sud_dynlib_allow_offset(uint64_t fw)
{
    switch(fw)
    {
    case 0x100: case 0x101: case 0x102: case 0x105:
    case 0x110: case 0x111: case 0x112: case 0x113: case 0x114:
    case 0x200: case 0x220: case 0x225: case 0x226: case 0x230:
    case 0x250: case 0x270:
    case 0x300: case 0x310: case 0x320: case 0x321:
    case 0x400: case 0x402: case 0x403: case 0x450: case 0x451:
    case 0x500: case 0x502: case 0x510: case 0x550:
    case 0x600: case 0x602: case 0x650:
    case 0x700: case 0x701:
        return 0x124;
    case 0x720: case 0x740: case 0x760: case 0x761:
        return 0x12c;
    case 0x800: case 0x820: case 0x840: case 0x860:
    case 0x900: case 0x905: case 0x920:
    case 0x940: case 0x960:
    case 0x1000: case 0x1001: case 0x1020: case 0x1040: case 0x1060:
    case 0x1100: case 0x1120: case 0x1140: case 0x1160:
    case 0x1200: case 0x1202: case 0x1220: case 0x1240:
    case 0x1260: case 0x1270:
    case 0x1300: case 0x1320: case 0x1340: case 0x1342:
    case 0x1360:
        return 0x14c;
    default:
        return 0;
    }
}

static inline void sud_lock(void)
{
    while(__atomic_exchange_n(&shared_area.sud_lock, 1, __ATOMIC_ACQUIRE))
        __asm__ volatile("pause");
}

static inline void sud_unlock(void)
{
    __atomic_store_n(&shared_area.sud_lock, 0, __ATOMIC_RELEASE);
}

static inline size_t sud_count_locked(void)
{
    return __atomic_load_n(&shared_area.sud_active_count, __ATOMIC_RELAXED);
}

static inline void sud_lookup_update_begin(void)
{
    __atomic_fetch_add(&shared_area.sud_lookup_seq, 1, __ATOMIC_SEQ_CST);
}

static inline void sud_lookup_update_end(void)
{
    __atomic_fetch_add(&shared_area.sud_lookup_seq, 1, __ATOMIC_SEQ_CST);
}

static inline void sud_publish_count_locked(size_t count)
{
    __atomic_store_n(&shared_area.sud_active_count, count, __ATOMIC_RELAXED);
}

static inline void sud_slot_store_locked(size_t idx,
                                         const struct kstuff_sud_slot *src)
{
    struct kstuff_sud_slot *dst = &shared_area.sud_slots[idx];
    __atomic_store_n(&dst->td, src->td, __ATOMIC_RELAXED);
    __atomic_store_n(&dst->proc, src->proc, __ATOMIC_RELAXED);
    __atomic_store_n(&dst->allow_start, src->allow_start, __ATOMIC_RELAXED);
    __atomic_store_n(&dst->allow_end, src->allow_end, __ATOMIC_RELAXED);
    __atomic_store_n(&dst->selector, src->selector, __ATOMIC_RELAXED);
    __atomic_store_n(&dst->handler, src->handler, __ATOMIC_RELAXED);
    __atomic_store_n(&dst->active, src->active, __ATOMIC_RELAXED);
    __atomic_store_n(&dst->pid, src->pid, __ATOMIC_RELAXED);
}

static inline void sud_slot_clear_fields_locked(size_t idx)
{
    static const struct kstuff_sud_slot zero = {0};
    sud_slot_store_locked(idx, &zero);
}

static inline void sud_slot_load_relaxed(size_t idx,
                                         struct kstuff_sud_slot *out)
{
    const struct kstuff_sud_slot *src = &shared_area.sud_slots[idx];
    out->td = __atomic_load_n(&src->td, __ATOMIC_RELAXED);
    out->proc = __atomic_load_n(&src->proc, __ATOMIC_RELAXED);
    out->allow_start = __atomic_load_n(&src->allow_start, __ATOMIC_RELAXED);
    out->allow_end = __atomic_load_n(&src->allow_end, __ATOMIC_RELAXED);
    out->selector = __atomic_load_n(&src->selector, __ATOMIC_RELAXED);
    out->handler = __atomic_load_n(&src->handler, __ATOMIC_RELAXED);
    out->active = __atomic_load_n(&src->active, __ATOMIC_RELAXED);
    out->pid = __atomic_load_n(&src->pid, __ATOMIC_RELAXED);
}

/* PCB_FULL_IRET stays at pcb_flags (pcb + 0x100, or pcb + 0xc8 on <= 2.70)
 * on every firmware.  10.00+ moved only PCB_DBREGS to pcb + 0x110, which is
 * why get_current_pcb_flags_ptr_checked() adds 0x10 there; fast_syscall_common
 * and cpu_switch still test PCB_FULL_IRET at the original offset. */
static inline int sud_get_full_iret_flags_ptr_checked(uint64_t* p_flags)
{
    uint64_t pcb;
    if(get_current_pcb_checked(&pcb))
        return 1;
    *p_flags = pcb + pcb_flags - (FWVER <= 0x270 ? 0x38 : 0);
    return 0;
}

static inline int is_valid_user_addr(uint64_t addr)
{
    return addr >= SUD_USER_VA_MIN && addr < SUD_USER_VA_LIMIT;
}

static inline uint64_t sud_resolve_td(uint64_t fallback_td)
{
    uint64_t cur_td = 0;
    if(!copy_current_thread_from_pcpu_cached(&cur_td) && cur_td)
        return cur_td;
    return fallback_td;
}

static inline uint64_t sud_resolve_proc(uint64_t td)
{
    uint64_t proc = 0;
    if(td && !kpeek64_checked(td + td_proc, &proc))
        return proc;
    return 0;
}

static inline int sud_resolve_pid(uint64_t proc, uint32_t *pid_out)
{
    uint32_t pid = 0;
    if(!proc || copy_u32_from_kernel(&pid, proc + p_pid))
        return 0;
    *pid_out = pid;
    return 1;
}

static inline uint32_t sud_hash_td(uint64_t td)
{
    uint64_t h = td ^ (td >> 16);
    h *= 0x9e3779b97f4a7c15ull;
    return (uint32_t)(h >> 55) & (SHARED_SUD_HASH_BUCKETS - 1);
}

static inline void sud_hash_insert_locked(uint64_t td, size_t idx)
{
    uint32_t b = sud_hash_td(td);
    for(uint32_t probe = 0; probe < SHARED_SUD_HASH_BUCKETS; probe++)
    {
        uint32_t pos = (b + probe) & (SHARED_SUD_HASH_BUCKETS - 1);
        if(__atomic_load_n(&shared_area.sud_hash[pos], __ATOMIC_RELAXED) == 0)
        {
            __atomic_store_n(&shared_area.sud_hash[pos], (uint16_t)(idx + 1),
                             __ATOMIC_RELAXED);
            return;
        }
    }
}

static inline void sud_hash_rebuild_locked(size_t count)
{
    for(size_t b = 0; b < SHARED_SUD_HASH_BUCKETS; b++)
        __atomic_store_n(&shared_area.sud_hash[b], 0, __ATOMIC_RELAXED);
    for(size_t i = 0; i < count; i++)
        sud_hash_insert_locked(shared_area.sud_slots[i].td, i);
}

static inline void sud_clear_slot_locked(size_t i)
{
    size_t last = sud_count_locked() - 1;
    sud_lookup_update_begin();
    if(i != last)
    {
        struct kstuff_sud_slot moved = shared_area.sud_slots[last];
        sud_slot_store_locked(i, &moved);
    }
    sud_slot_clear_fields_locked(last);
    sud_hash_rebuild_locked(last);
    sud_publish_count_locked(last);
    sud_lookup_update_end();
}

/* Remove every slot owned by td or by (proc, pid) in one pass, with one hash
 * rebuild.  Caller holds sud_lock(). */
static void sud_remove_matching_locked(uint64_t td, uint64_t proc,
                                       int have_pid, uint32_t pid)
{
    size_t count = sud_count_locked();
#define SUD_SLOT_MATCHES(i) \
    ((td && shared_area.sud_slots[i].td == td) \
     || (proc && shared_area.sud_slots[i].proc == proc \
         && (!have_pid || shared_area.sud_slots[i].pid == pid)))
    size_t i = 0;
    while(i < count && !SUD_SLOT_MATCHES(i))
        i++;
    if(i == count)
        return;
    sud_lookup_update_begin();
    size_t write_idx = i;
    for(i++; i < count; i++)
    {
        if(SUD_SLOT_MATCHES(i))
            continue;
        struct kstuff_sud_slot kept = shared_area.sud_slots[i];
        sud_slot_store_locked(write_idx, &kept);
        write_idx++;
    }
#undef SUD_SLOT_MATCHES
    for(i = write_idx; i < count; i++)
        sud_slot_clear_fields_locked(i);
    sud_hash_rebuild_locked(write_idx);
    sud_publish_count_locked(write_idx);
    sud_lookup_update_end();
}

int sud_query_thread(uint64_t td, int *active_out)
{
    *active_out = 0;
    if(__atomic_load_n(&shared_area.sud_active_count, __ATOMIC_RELAXED) == 0)
        return 0;

    td = sud_resolve_td(td);
    uint64_t proc = sud_resolve_proc(td);
    uint32_t pid = 0;
    if(!proc || !sud_resolve_pid(proc, &pid))
        return EFAULT;
    uint64_t current_sv = 0;
    if(kpeek64_checked(proc + (uint64_t)p_sysent, &current_sv))
        return EFAULT;

    sud_lock();
    for(size_t i = 0; i < sud_count_locked(); i++)
    {
        if(shared_area.sud_slots[i].active && shared_area.sud_slots[i].td == td)
        {
            if(current_sv == shared_area.sud_sysentvec
            && shared_area.sud_slots[i].proc == proc
            && shared_area.sud_slots[i].pid == pid)
                *active_out = 1;
            else
                sud_clear_slot_locked(i);
            break;
        }
    }
    sud_unlock();
    return 0;
}

int sud_set_dispatch(uint64_t td, uint64_t mode, uint64_t allow_start,
                     uint64_t allow_len, uint64_t selector, uint64_t handler)
{
    td = sud_resolve_td(td);
    if(mode == KSTUFF_SUD_MODE_OFF)
    {
        sud_clear_thread(td);
        return 0;
    }
    if(mode != KSTUFF_SUD_MODE_ON)
        return EINVAL;
    if(!is_valid_user_addr(handler))
        return EINVAL;
    if(allow_start >= SUD_USER_VA_LIMIT || allow_len > SUD_USER_VA_LIMIT - allow_start)
        return EINVAL;
    if(selector && !is_valid_user_addr(selector))
        return EINVAL;

    int use_range = sud_uses_dynlib_range(FWVER);
    uint64_t allow_off = use_range ? 0 : sud_dynlib_allow_offset(FWVER);
    if(!use_range && !allow_off)
        return EOPNOTSUPP;

    uint64_t proc = sud_resolve_proc(td);
    uint32_t pid = 0;
    if(!proc || !sud_resolve_pid(proc, &pid))
        return EFAULT;

    uint64_t p_dynlib = 0;
    if(kpeek64_checked(proc + SUD_PROC_DYNLIB_OFF, &p_dynlib) || !p_dynlib)
        return EFAULT;

    uint64_t sud_sv = __atomic_load_n(&shared_area.sud_sysentvec, __ATOMIC_RELAXED);
    if(!sud_sv)
        return EOPNOTSUPP;

    uint64_t allow_end = allow_start + allow_len;
    int err = ENOMEM;

    sud_lock();
    /* Serialize registration and the process-wide pointer change.  In
     * particular, another thread must not observe a published sysentvec
     * before its SUD slot is ready. */
    uint64_t cur_sv = 0;
    uint32_t native_before = 0;
    uint64_t range_start_before = 0;
    uint64_t range_end_before = 0;
    int range_already_open = 0;
    if(kpeek64_checked(proc + (uint64_t)p_sysent, &cur_sv))
    {
        err = EFAULT;
        goto out;
    }
    if(use_range)
    {
        if(kpeek64_checked(p_dynlib + SUD_DYNLIB_SYSCALL_START_OFF, &range_start_before)
        || kpeek64_checked(p_dynlib + SUD_DYNLIB_SYSCALL_END_OFF, &range_end_before))
        {
            err = EFAULT;
            goto out;
        }
    }
    else if(copy_u32_from_kernel(&native_before, p_dynlib + allow_off))
    {
        err = EFAULT;
        goto out;
    }
    if(cur_sv != sud_sv && cur_sv != (uint64_t)sysentvec)
    {
        err = EPERM;
        goto out;
    }
    if(use_range)
    {
        range_already_open = (range_start_before == 0 && range_end_before == ~0ull);
        int range_valid = (range_start_before >= 0x100000ull
                        && range_end_before > range_start_before
                        && range_end_before < SUD_USER_VA_LIMIT);
        if(!range_already_open && !range_valid)
        {
            err = EOPNOTSUPP;
            goto out;
        }
    }
    else if(native_before != 0 && native_before != 1)
    {
        err = EOPNOTSUPP;
        goto out;
    }
    /* execve() kills sibling threads without SYS_thr_exit and keeps the same
     * (proc, pid) but resets p_sysent.  Drop every slot of the previous image
     * so a recycled struct thread pointer cannot reach its old handler. */
    if(cur_sv != sud_sv)
        sud_remove_matching_locked(0, proc, 1, pid);

    size_t match_idx = SHARED_SUD_SLOTS;
    for(size_t i = 0; i < sud_count_locked(); i++)
    {
        if(shared_area.sud_slots[i].td == td)
        {
            /* An exec or a reused thread address can leave an old slot
             * behind.  Reuse it only for the same live process image. */
            if(shared_area.sud_slots[i].proc == proc
            && shared_area.sud_slots[i].pid == pid && cur_sv == sud_sv)
                match_idx = i;
            else
            {
                sud_clear_slot_locked(i);
            }
            break;
        }
    }

    /* If the table is full, sweep stale slots whose thread/proc pointer was
     * freed or recycled by UMA after a signal kill or forced close (PS button). */
    if(match_idx == SHARED_SUD_SLOTS
    && sud_count_locked() == SHARED_SUD_SLOTS)
    {
        for(size_t i = 0; i < sud_count_locked(); i++)
        {
            uint64_t live_proc = 0;
            uint64_t live_sv = 0;
            uint32_t live_pid = 0;
            if(kpeek64_checked(shared_area.sud_slots[i].td + td_proc, &live_proc)
            || live_proc != shared_area.sud_slots[i].proc
            || !sud_resolve_pid(live_proc, &live_pid)
            || live_pid != shared_area.sud_slots[i].pid
            || kpeek64_checked(live_proc + (uint64_t)p_sysent, &live_sv)
            || live_sv != sud_sv)
            {
                sud_clear_slot_locked(i);
                break;
            }
        }
    }

    size_t idx = (match_idx < SHARED_SUD_SLOTS)
        ? match_idx : sud_count_locked();
    if(idx < SHARED_SUD_SLOTS)
    {
        int was_active = (match_idx < SHARED_SUD_SLOTS);
        struct kstuff_sud_slot old_slot = was_active
            ? shared_area.sud_slots[idx] : (struct kstuff_sud_slot){0};
        struct kstuff_sud_slot new_slot = {
            .td = td,
            .proc = proc,
            .allow_start = allow_start,
            .allow_end = allow_end,
            .selector = selector,
            .handler = handler,
            .active = 1,
            .pid = pid,
        };
        sud_lookup_update_begin();
        sud_slot_store_locked(idx, &new_slot);
        if(!was_active)
        {
            sud_hash_insert_locked(td, idx);
            sud_publish_count_locked(idx + 1);
        }
        sud_lookup_update_end();

        /* Keep the slot live while the process-wide fields are changing.
         * If either write fails, restore the original state before dropping
         * the slot.  If rollback itself fails, retain the slot so the
         * process cannot have an all-hooked table without a handler. */
        int write_failed = 0;
        if(cur_sv != sud_sv
        && copy_u64_to_kernel(proc + (uint64_t)p_sysent, sud_sv))
            write_failed = 1;
        if(!write_failed)
        {
            if(use_range)
            {
                if(!range_already_open
                && (copy_u64_to_kernel(p_dynlib + SUD_DYNLIB_SYSCALL_START_OFF, 0)
                 || copy_u64_to_kernel(p_dynlib + SUD_DYNLIB_SYSCALL_END_OFF, ~0ull)))
                    write_failed = 1;
            }
            else if(copy_u32_to_kernel(p_dynlib + allow_off, 1))
                write_failed = 1;
        }
        if(write_failed)
        {
            int restored = !copy_u64_to_kernel(proc + (uint64_t)p_sysent, cur_sv);
            if(use_range)
            {
                if(!range_already_open)
                {
                    restored &= !copy_u64_to_kernel(p_dynlib + SUD_DYNLIB_SYSCALL_START_OFF,
                                                    range_start_before);
                    restored &= !copy_u64_to_kernel(p_dynlib + SUD_DYNLIB_SYSCALL_END_OFF,
                                                    range_end_before);
                }
            }
            else
                restored &= !copy_u32_to_kernel(p_dynlib + allow_off,
                                                native_before);
            if(restored)
            {
                if(was_active)
                {
                    sud_lookup_update_begin();
                    sud_slot_store_locked(idx, &old_slot);
                    sud_lookup_update_end();
                }
                else
                    sud_clear_slot_locked(idx);
            }
            err = EFAULT;
        }
        else
            err = 0;
    }
out:
    sud_unlock();
    return err;
}

void sud_clear_thread(uint64_t td)
{
    if(!td || __atomic_load_n(&shared_area.sud_active_count, __ATOMIC_RELAXED) == 0)
        return;

    sud_lock();
    for(size_t i = 0; i < sud_count_locked(); i++)
    {
        if(shared_area.sud_slots[i].td == td)
        {
            sud_clear_slot_locked(i);
            break;
        }
    }
    sud_unlock();
}

void sud_clear_proc(uint64_t td)
{
    if(!td || __atomic_load_n(&shared_area.sud_active_count, __ATOMIC_RELAXED) == 0)
        return;

    uint64_t proc = sud_resolve_proc(td);
    uint32_t pid = 0;
    int have_pid = sud_resolve_pid(proc, &pid);
    sud_lock();
    sud_remove_matching_locked(td, proc, have_pid, pid);
    sud_unlock();
}

/* A registered foreign syscall must never fall through to a native PS5
 * syscall when its selector or user stack is inaccessible. */
static inline int sud_reject_syscall(uint64_t* regs)
{
    regs[RAX] = EFAULT;
    regs[RSP] += sizeof(uint64_t);
    regs[RIP] = (uint64_t)syscall_after;
    return 1;
}

int try_dispatch_syscall_user(uint64_t* regs)
{
    size_t active = __atomic_load_n(&shared_area.sud_active_count,
                                    __ATOMIC_ACQUIRE);
    if(active == 0)
        return 0;

    /* The syscall trap already supplies the current thread in RDI. */
    uint64_t td = regs[RDI];

    struct kstuff_sud_slot slot;
    int found = 0;
    int resolved = 0;
    for(int attempt = 0; attempt < 8; attempt++)
    {
        uint64_t seq1 = __atomic_load_n(&shared_area.sud_lookup_seq,
                                        __ATOMIC_ACQUIRE);
        if(seq1 & 1)
        {
            __asm__ volatile("pause");
            continue;
        }
        size_t count = __atomic_load_n(&shared_area.sud_active_count,
                                       __ATOMIC_RELAXED);
        if(count == 0)
            return 0;

        found = 0;
        uint32_t b = sud_hash_td(td);
        for(uint32_t probe = 0; probe < SHARED_SUD_HASH_BUCKETS; probe++)
        {
            uint16_t entry = __atomic_load_n(
                &shared_area.sud_hash[(b + probe) & (SHARED_SUD_HASH_BUCKETS - 1)],
                __ATOMIC_RELAXED);
            if(entry == 0)
                break;
            size_t idx = (size_t)(entry - 1);
            if(idx < count && idx < SHARED_SUD_SLOTS)
            {
                struct kstuff_sud_slot cand;
                sud_slot_load_relaxed(idx, &cand);
                if(cand.td == td && cand.active)
                {
                    slot = cand;
                    found = 1;
                    break;
                }
            }
        }

        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint64_t seq2 = __atomic_load_n(&shared_area.sud_lookup_seq,
                                        __ATOMIC_SEQ_CST);
        if(seq1 == seq2)
        {
            resolved = 1;
            break;
        }
    }

    if(!resolved)
    {
        found = 0;
        sud_lock();
        for(size_t i = 0; i < sud_count_locked(); i++)
        {
            if(shared_area.sud_slots[i].td == td)
            {
                slot = shared_area.sud_slots[i];
                found = 1;
                break;
            }
        }
        sud_unlock();
    }

    if(!found)
        return 0;

    /* Only a registered thread needs kernel process reads.  Errors in an
     * unrelated process must not turn its ordinary syscalls into EFAULT. */
    uint64_t cur_proc = sud_resolve_proc(td);
    uint32_t cur_pid = 0;
    if(!cur_proc || !sud_resolve_pid(cur_proc, &cur_pid))
        return sud_reject_syscall(regs);
    if(slot.proc != cur_proc || slot.pid != cur_pid)
    {
        /* The td address was recycled after the registered thread exited. */
        sud_clear_thread(td);
        return 0;
    }

    uint64_t current_sv = 0;
    if(kpeek64_checked(cur_proc + (uint64_t)p_sysent, &current_sv))
        return sud_reject_syscall(regs);
    if(current_sv != shared_area.sud_sysentvec)
    {
        /* A successful exec installed the new image's native sysentvec. */
        sud_clear_thread(td);
        return 0;
    }

    uint64_t frame = 0;
    if(kpeek64_checked(td + td_frame, &frame))
        return sud_reject_syscall(regs);

    uint64_t tf_rip = 0;
    if(copy_u64_from_kernel(&tf_rip, frame + iret_rip))
        return sud_reject_syscall(regs);

    if(tf_rip >= slot.allow_start && tf_rip < slot.allow_end)
        return 0;

    /* Never intercept SYS_sigreturn (417 / 0x1a1) from the kernel-mapped
     * userland sigcode trampoline (top of user VA, outside libkernel).
     * On FW <= 13.60 sigcode sits below 0x800000000; on FW >= 14.00
     * (14.23/14.40/14.42) the shared page / sigcode starts at 0x800000000
     * (e.g. sigreturn syscall RIP = 0x800000013, just below libkernel). */
    uint64_t tf_rax = 0;
    if(!copy_u64_from_kernel(&tf_rax, frame + iret_rax)
    && (uint32_t)tf_rax == 417
    && tf_rip >= 0x7e0000000ull && tf_rip < 0x800010000ull)
        return 0;

    if(slot.selector)
    {
        uint8_t sel = 0;
        if(copy_from_user_checked(&sel, slot.selector, sizeof(sel)))
            return sud_reject_syscall(regs);
        if(sel == 0)
            return 0;
    }

    struct {
        uint64_t saved_rip;
        struct kstuff_sud_context ctx;
    } user_frame;
    _Static_assert(sizeof(user_frame) == sizeof(uint64_t) + sizeof(struct kstuff_sud_context),
                   "unexpected SUD user frame layout");

    if(copy_from_kernel(&user_frame.ctx, frame, 15 * sizeof(uint64_t)))
        return sud_reject_syscall(regs);
    if(copy_u64_from_kernel(&user_frame.ctx.rflags, frame + iret_eflags)
    || copy_u64_from_kernel(&user_frame.ctx.rsp, frame + iret_rsp))
        return sud_reject_syscall(regs);
    user_frame.ctx.rip = tf_rip;
    user_frame.saved_rip = tf_rip;

    /* PS5 fast_syscall moves userland R10 (4th syscall arg) into tf_rcx and
     * writes the 0x515ca11 sentinel into tf_r10; restore standard x86-64 ABI. */
    if(user_frame.ctx.r10 == SUD_PS5_R10_SENTINEL)
        user_frame.ctx.r10 = user_frame.ctx.rcx;

    if(!is_valid_user_addr(user_frame.ctx.rsp))
        return sud_reject_syscall(regs);

    uint64_t ctx_addr = (user_frame.ctx.rsp - 128 - sizeof(user_frame.ctx)) & ~0xfull;
    uint64_t entry_rsp = ctx_addr - sizeof(uint64_t);
    if(entry_rsp < SUD_USER_VA_MIN || entry_rsp >= user_frame.ctx.rsp)
        return sud_reject_syscall(regs);

    uint64_t p_pcb_flags = 0;
    uint32_t pcb_flags_val = 0;
    if(sud_get_full_iret_flags_ptr_checked(&p_pcb_flags)
    || copy_u32_from_kernel(&pcb_flags_val, p_pcb_flags))
        return sud_reject_syscall(regs);

    uint64_t entry_rflags = user_frame.ctx.rflags & ~SUD_RFLAGS_CLEAR_MASK;

    /* Fast path: write directly when every destination PTE has P | R/W | U/S.
     * Slow path: route through kernel copyout() so untouched demand-paged stack
     * pages and COW mappings fault in properly while read-only/unmapped pages
     * still fail with EFAULT. */
    if(copy_to_user_checked(entry_rsp, &user_frame, sizeof(user_frame)))
    {
        struct sud_copyout_frame {
            uint64_t ret_doreti;
            uint64_t trap;
            uint64_t pad0;
            uint64_t pad1;
            uint64_t frame;
            uint64_t p_pcb_flags;
            uint64_t orig_rflags;
            uint64_t ctx_addr;
            uint64_t entry_rsp;
            uint64_t handler;
            uint64_t orig_rdi;
            uint64_t orig_rsp;
            uint64_t orig_rip;
            uint64_t saved_rip;
            struct kstuff_sud_context ctx;
        } cf = {
            .ret_doreti = (uint64_t)doreti_iret,
            .trap = MKTRAP(TRAP_KEKCALL, 5),
            .pad0 = 0,
            .pad1 = 0,
            .frame = frame,
            .p_pcb_flags = p_pcb_flags,
            .orig_rflags = user_frame.ctx.rflags,
            .ctx_addr = ctx_addr,
            .entry_rsp = entry_rsp,
            .handler = slot.handler,
            .orig_rdi = user_frame.ctx.rdi,
            .orig_rsp = user_frame.ctx.rsp,
            .orig_rip = user_frame.ctx.rip,
            .saved_rip = tf_rip,
            .ctx = user_frame.ctx,
        };
        if(push_stack_checked(regs, &cf, sizeof(cf)))
            return sud_reject_syscall(regs);
        regs[RDI] = regs[RSP] + __builtin_offsetof(struct sud_copyout_frame, saved_rip);
        regs[RSI] = entry_rsp;
        regs[RDX] = sizeof(user_frame);
        regs[RIP] = (uint64_t)copyout;
        return 1;
    }

    if(copy_u32_to_kernel(p_pcb_flags, pcb_flags_val | PCB_FULL_IRET))
        return sud_reject_syscall(regs);
    if(copy_u64_to_kernel(frame + iret_rdi, ctx_addr)
    || copy_u64_to_kernel(frame + iret_rsp, entry_rsp)
    || copy_u64_to_kernel(frame + iret_rip, slot.handler)
    || copy_u64_to_kernel(frame + iret_eflags, entry_rflags))
    {
        (void)copy_u64_to_kernel(frame + iret_rdi, user_frame.ctx.rdi);
        (void)copy_u64_to_kernel(frame + iret_rsp, user_frame.ctx.rsp);
        (void)copy_u64_to_kernel(frame + iret_rip, user_frame.ctx.rip);
        (void)copy_u64_to_kernel(frame + iret_eflags, user_frame.ctx.rflags);
        (void)copy_u32_to_kernel(p_pcb_flags, pcb_flags_val);
        return sud_reject_syscall(regs);
    }

    regs[RAX] = (uint64_t)(int64_t)SUD_EJUSTRETURN;
    regs[RSP] += sizeof(uint64_t);
    regs[RIP] = (uint64_t)syscall_after;
    return 1;
}

void sud_handle_copyout_trap(uint64_t* regs)
{
    struct sud_copyout_tail {
        uint64_t trap;
        uint64_t pad0;
        uint64_t pad1;
        uint64_t frame;
        uint64_t p_pcb_flags;
        uint64_t orig_rflags;
        uint64_t ctx_addr;
        uint64_t entry_rsp;
        uint64_t handler;
        uint64_t orig_rdi;
        uint64_t orig_rsp;
        uint64_t orig_rip;
        uint64_t saved_rip;
        struct kstuff_sud_context ctx;
    } tail;
    if(pop_stack_checked(regs, &tail, sizeof(tail)))
        return;

    if((uint32_t)regs[RAX])
    {
        (void)sud_reject_syscall(regs);
        return;
    }

    uint32_t pcb_flags_val = 0;
    if(copy_u32_from_kernel(&pcb_flags_val, tail.p_pcb_flags)
    || copy_u32_to_kernel(tail.p_pcb_flags, pcb_flags_val | PCB_FULL_IRET))
    {
        (void)sud_reject_syscall(regs);
        return;
    }
    uint64_t entry_rflags = tail.orig_rflags & ~SUD_RFLAGS_CLEAR_MASK;
    if(copy_u64_to_kernel(tail.frame + iret_rdi, tail.ctx_addr)
    || copy_u64_to_kernel(tail.frame + iret_rsp, tail.entry_rsp)
    || copy_u64_to_kernel(tail.frame + iret_rip, tail.handler)
    || copy_u64_to_kernel(tail.frame + iret_eflags, entry_rflags))
    {
        (void)copy_u64_to_kernel(tail.frame + iret_rdi, tail.orig_rdi);
        (void)copy_u64_to_kernel(tail.frame + iret_rsp, tail.orig_rsp);
        (void)copy_u64_to_kernel(tail.frame + iret_rip, tail.orig_rip);
        (void)copy_u64_to_kernel(tail.frame + iret_eflags, tail.orig_rflags);
        (void)copy_u32_to_kernel(tail.p_pcb_flags, pcb_flags_val);
        (void)sud_reject_syscall(regs);
        return;
    }

    regs[RAX] = (uint64_t)(int64_t)SUD_EJUSTRETURN;
    regs[RSP] += sizeof(uint64_t);
    regs[RIP] = (uint64_t)syscall_after;
}

/* sud_ps5_sv_table marks SY_THR_ABSENT entries < 0x200 as SY_THR_STATIC so
 * foreign syscalls on those numbers reach SUD.  A call that SUD did not
 * redirect must still behave as on stock: syscall_thread_enter returns ENOSYS
 * without calling nosys/lkmnosys/lkmressys (which would raise SIGSYS). */
int sud_return_enosys_if_absent(uint64_t* regs, uint64_t proc_sysent,
                                uint64_t stock_sysent)
{
    uint64_t sud_sv = __atomic_load_n(&shared_area.sud_sysentvec, __ATOMIC_RELAXED);
    if(!sud_sv || proc_sysent != sud_sv)
        return 0;
    uint32_t thrcnt = 0;
    if(copy_u32_from_kernel(&thrcnt, stock_sysent
                            + __builtin_offsetof(struct sysent, sy_thrcnt))
    || !(thrcnt & SY_THR_ABSENT))
        return 0;
    regs[RAX] = ENOSYS;
    regs[RSP] += sizeof(uint64_t);
    regs[RIP] = (uint64_t)syscall_after;
    return 1;
}
