#include <stdint.h>
#include <string.h>
#include <stddef.h>
#include <stdarg.h>
#include <errno.h>
#include <sys/sysent.h>
#include <sys/syscall.h>
#include "utils.h"
#include "log.h"
#include "traps.h"
#include "kekcall.h"
#include "mailbox.h"
#include "fself.h"
#include "fpkg.h"
#include "syscall_fixes.h"
#include "npdrm.h"
#include "shared_area.h"
#include "fpkg_resume_worker.h"
#include "sud.h"

int have_error_code;
int intno;

extern char syscall_before[];
extern char syscall_after[];
extern char p_sysent[];
extern char sysentvec[];
extern char sysentvec_ps4[];
extern struct sysent sysents[];
extern struct sysent sysents_ps4[];
extern char doreti_iret[];
extern char ist4[];
extern char int1_handler[];
extern char int3_handler[];
extern char int13_handler[];
#ifndef FREEBSD
extern char sceSblServiceMailbox[];
extern char sceSblServiceCryptAsync_deref_singleton[];
extern char sceSblAuthMgrSmIsLoadable2[];
extern char loadSelfSegment_watchpoint[];
extern char loadSelfSegment_epilogue[];
extern char decryptSelfBlock_epilogue[];
extern char decryptMultipleSelfBlocks_epilogue[];
extern char mprotect_fix_start[];
#endif

#ifndef FREEBSD
static void widen_mprotect_max_prot(uint64_t* regs)
{
    if(!uelf_is_no_tf())
        return;

    uint64_t td = regs[RDI];
    uint64_t proc;
    uint64_t uap[3];

    // sy_call(td, uap) receives unpacked syscall arguments in rsi for direct
    // mprotect, indirect syscall/__syscall, and KEKCALL_REMOTE_SYSCALL alike.
    if(copy_u64_from_kernel(&proc, td + td_proc) || !proc
    || copy_from_kernel(uap, regs[RSI], sizeof(uap)))
        return;

    uint64_t addr = uap[0];
    uint64_t len = uap[1];
    uint64_t prot = uap[2];

    if(!len || addr + len < addr)
        return;

    // PROT_NONE can never exceed max_protection, so the kernel's check cannot
    // fail; skip the walk instead of ORing READ into every covered entry.
    if((prot & 7) == 0)
        return;

    // The 14.x kernel rejects adding exec (or write) when the vmem entry's
    // max_protection does not allow it, so widen max_protection first and let
    // the stock mprotect update the page tables.
    uint64_t vmspace, entry;
    if(copy_u64_from_kernel(&vmspace, proc + 0x200) || !vmspace
    || copy_u64_from_kernel(&entry, vmspace + 0x1d0) || !entry)
        return;

    // READ is always included (| 1): the core helper widens for kstuff's own RX
    // remote calls, and an exec-only request still needs READ on PS5 text pages.
    const uint16_t want = (uint16_t)((prot & 7) | 1);
    // Lock-free walk of a live map: bound both the descent and the forward walk
    // so a tree transiently cyclic under a concurrent splay rotation (Wine/HEN
    // remapping) costs at most a few thousand page walks, not ~200k, in-trap.
    int found = 0;
    for(int depth = 0; entry && depth < 4096; depth++)
    {
        uint64_t start, end;
        if(copy_u64_from_kernel(&start, entry + 0x20)
        || copy_u64_from_kernel(&end, entry + 0x28))
            return;
        if(addr < start)
        {
            if(copy_u64_from_kernel(&entry, entry + 0x10))
                return;
        }
        else if(addr >= end)
        {
            if(copy_u64_from_kernel(&entry, entry + 0x18))
                return;
        }
        else
        {
            found = 1;
            break;
        }
    }
    if(!found)
        return;

    // vm_map entries are linked in address order.
    // The walk follows entry+0x08 through a live, lock-free map, so re-validate
    // each node before writing max_protection: a torn/stale `next` caught mid
    // splay-rotation can land on a mapped-but-unrelated kernel allocation, and
    // a blind 2-byte write there corrupts it -> later panic. Only widen a node
    // that is internally consistent (start < end), genuinely overlaps the
    // target range (start < addr+len && end > addr), and advances the walk
    // forward (start strictly increasing); anything else stops the walk. Every
    // node of a well-formed address-ordered chain passes, so the RX-widen
    // behavior is unchanged.
    uint64_t prev_start = 0;
    int walked = 0;
    for(int count = 0; entry && count < 4096; count++)
    {
        uint64_t start, end, next;
        uint16_t max_prot;
        if(copy_u64_from_kernel(&start, entry + 0x20)
        || copy_u64_from_kernel(&end, entry + 0x28))
            return;
        if(start >= addr + len)
            break;
        if(start >= end || end <= addr || (walked && start <= prev_start))
            break;
        if(copy_u64_from_kernel(&next, entry + 0x08)
        || copy_u16_from_kernel(&max_prot, entry + 0x66))
            return;
        if(max_prot && (max_prot & want) != want
        && copy_u16_to_kernel(entry + 0x66, (uint16_t)(max_prot | want)))
            return;
        prev_start = start;
        walked = 1;
        entry = next;
    }
}
#endif

void handle_syscall(uint64_t* regs, int allow_kekcall)
{
    METRIC_TIME_START(start_cycles);
    const uint64_t sysent = regs[RAX];
    observe_syscall_armed(KSTUFF_SYSCALL_NONE);
#define RETURN_HANDLE_SYSCALL() do { METRIC_TIME(handle_syscall_cycles_total, handle_syscall_cycles_max, start_cycles); return; } while(0)
#define IS_FPKG(which) (sysent == (uint64_t)&sysents[SYS_##which])
#ifdef FREEBSD
#define IS_PS4(which) 0
#else
#define IS_PS4(which) (sysent == (uint64_t)&sysents_ps4[SYS_##which])
#endif
#define IS(which) (IS_FPKG(which) || IS_PS4(which))
    if(allow_kekcall && IS_FPKG(getppid))
    {
        _Static_assert(RAX == 6, "kekcall argument prefix must end at RAX");
        uint64_t args[RAX + 1];
        uint64_t frame;
        if(kpeek64_checked(regs[RDI] + td_frame, &frame)
        || copy_from_kernel(args, frame, sizeof(args)))
            RETURN_HANDLE_SYSCALL();
        uint32_t nr = args[RAX] >> 32;
        if(nr != KSTUFF_KEKCALL_SET_SUD && try_dispatch_syscall_user(regs))
            RETURN_HANDLE_SYSCALL();
        METRIC_INC(syscall_kekcall_dispatches);
        if(try_schedule_fpkg_resume_worker(regs, args, nr))
            RETURN_HANDLE_SYSCALL();
        int err = handle_kekcall(regs, args, nr);
        if(err == KEKCALL_ASYNC)
            RETURN_HANDLE_SYSCALL();
        if(err != ENOSYS)
        {
            if(!err && copy_u64_to_kernel(regs[RDI] + td_retval, args[RAX]))
                err = EFAULT;
            regs[RAX] = err;
            regs[RSP] += sizeof(uint64_t);
            regs[RIP] = (uint64_t)syscall_after;
            RETURN_HANDLE_SYSCALL();
        }
    }
    else if(allow_kekcall && try_dispatch_syscall_user(regs))
        RETURN_HANDLE_SYSCALL();
    /* A failed execve keeps the old image and its SUD registration.  A
     * successful exec selects a fresh sysentvec; sud.c checks that pointer
     * before using or recycling an old thread slot. */
    if(IS(exit))
        sud_clear_proc(regs[RDI]);
    else if(IS(thr_exit))
        sud_clear_thread(regs[RDI]);
#ifndef FREEBSD
    if(IS_FPKG(ioctl) || IS_PS4(ioctl))
    {
        METRIC_INC(syscall_ioctl_dispatches);
        handle_ioctl_syscall(regs);
        RETURN_HANDLE_SYSCALL();
    }
    if(uelf_is_no_tf())
    {
        if(IS(mprotect))
        {
            METRIC_INC(syscall_fix_dispatches);
            observe_syscall_armed(KSTUFF_SYSCALL_MPROTECT);
            widen_mprotect_max_prot(regs);
            RETURN_HANDLE_SYSCALL();
        }
    }
    else if(IS(mprotect) || IS_FPKG(mdbg_call))
    {
        METRIC_INC(syscall_fix_dispatches);
        observe_syscall_armed(IS(mprotect) ? KSTUFF_SYSCALL_MPROTECT : KSTUFF_SYSCALL_MDBG_CALL);
        handle_syscall_fix(regs);
        RETURN_HANDLE_SYSCALL();
    }
    if(IS(nmount))
    {
        int is_fpkg = 0;
        if(!current_fpkg_syscall_scope(1, &is_fpkg))
            RETURN_HANDLE_SYSCALL();
        METRIC_INC(syscall_fpkg_dispatches);
        observe_syscall_armed(KSTUFF_SYSCALL_NMOUNT);
        handle_fpkg_syscall(regs, 1, is_fpkg);
        RETURN_HANDLE_SYSCALL();
    }
    if(IS(unmount))
    {
        int is_fpkg = 0;
        if(!current_fpkg_syscall_scope(0, &is_fpkg))
            RETURN_HANDLE_SYSCALL();
        METRIC_INC(syscall_fpkg_dispatches);
        observe_syscall_armed(KSTUFF_SYSCALL_UNMOUNT);
        handle_fpkg_syscall(regs, 0, is_fpkg);
        RETURN_HANDLE_SYSCALL();
    }
    if(IS(execve))
    {
        METRIC_INC(syscall_fself_dispatches);
        observe_syscall_armed(KSTUFF_SYSCALL_EXECVE);
        if(uelf_is_no_tf())
            handle_aslr_notf_execve(regs);
        else
            handle_fself_syscall(regs);
        RETURN_HANDLE_SYSCALL();
    }
    if(IS(dynlib_load_prx))
    {
        if(!uelf_is_no_tf())
        {
            METRIC_INC(syscall_fself_dispatches);
            observe_syscall_armed(KSTUFF_SYSCALL_DYNLIB_LOAD_PRX);
            handle_fself_syscall(regs);
        }
        RETURN_HANDLE_SYSCALL();
    }
    if(IS(get_self_auth_info))
    {
        if(!uelf_is_no_tf())
        {
            METRIC_INC(syscall_fself_dispatches);
            observe_syscall_armed(KSTUFF_SYSCALL_GET_SELF_AUTH_INFO);
            handle_fself_syscall(regs);
        }
        RETURN_HANDLE_SYSCALL();
    }
    if(IS(get_sdk_compiled_version))
    {
        if(!uelf_is_no_tf())
        {
            METRIC_INC(syscall_fself_dispatches);
            observe_syscall_armed(KSTUFF_SYSCALL_GET_SDK_COMPILED_VERSION);
            handle_fself_syscall(regs);
        }
        RETURN_HANDLE_SYSCALL();
    }
    if(IS_FPKG(get_fpkg_sdk_compiled_version))
    {
        if(!uelf_is_no_tf())
        {
            METRIC_INC(syscall_fself_dispatches);
            observe_syscall_armed(KSTUFF_SYSCALL_GET_FPKG_SDK_COMPILED_VERSION);
            handle_fself_syscall(regs);
        }
        RETURN_HANDLE_SYSCALL();
    }
#endif
#undef IS
#undef IS_PS4
#undef IS_FPKG
#undef RETURN_HANDLE_SYSCALL
    METRIC_TIME(handle_syscall_cycles_total, handle_syscall_cycles_max, start_cycles);
}

static inline int handle_generic_decrypt_trap(uint64_t* regs)
{
    METRIC_TIME_START(start_cycles);
    const uint64_t poisoned_hi = 0xdeb7;
    const uint64_t restore_hi = 0xffffull << 48;
#define IS_POISONED(which) ((regs[which] >> 48) == poisoned_hi)
#define FIX_POISONED(which, field) do { regs[which] |= restore_hi; METRIC_INC(debug_reg_decrypt_events); METRIC_INC(field); } while(0)
#define RETURN_GENERIC_DECRYPT(value) do { METRIC_TIME(generic_decrypt_cycles_total, generic_decrypt_cycles_max, start_cycles); return (value); } while(0)
    /*
     * Telemetry shows that almost every generic decrypt fixup is RSI-only.
     * The only other registers that show up with non-trivial frequency are
     * RAX, RDX, RDI and R10, so keep them in the hot tail and push the rest
     * into a colder fallback path to reduce work on the dominant case.
     */
    if(__builtin_expect(IS_POISONED(RSI), 1))
    {
        int hot_other_poisoned =
            IS_POISONED(RAX) | IS_POISONED(RDX) | IS_POISONED(RDI) | IS_POISONED(R10);
        FIX_POISONED(RSI, debug_reg_decrypt_rsi);
        if(__builtin_expect(!hot_other_poisoned, 1))
        {
            int cold_other_poisoned =
                IS_POISONED(RCX) | IS_POISONED(RBX) | IS_POISONED(RBP) |
                IS_POISONED(R8)  | IS_POISONED(R9)  | IS_POISONED(R11) |
                IS_POISONED(R12) | IS_POISONED(R13) | IS_POISONED(R14) |
                IS_POISONED(R15);
            if(__builtin_expect(!cold_other_poisoned, 1))
            {
                METRIC_INC(debug_reg_decrypt_rsi_only_events);
                RETURN_GENERIC_DECRYPT(1);
            }
            METRIC_INC(debug_reg_decrypt_rsi_multi_events);
            if(IS_POISONED(RCX)) FIX_POISONED(RCX, debug_reg_decrypt_rcx);
            if(IS_POISONED(RBX)) FIX_POISONED(RBX, debug_reg_decrypt_rbx);
            if(IS_POISONED(RBP)) FIX_POISONED(RBP, debug_reg_decrypt_rbp);
            if(IS_POISONED(R8)) FIX_POISONED(R8, debug_reg_decrypt_r8);
            if(IS_POISONED(R9)) FIX_POISONED(R9, debug_reg_decrypt_r9);
            if(IS_POISONED(R11)) FIX_POISONED(R11, debug_reg_decrypt_r11);
            if(IS_POISONED(R12)) FIX_POISONED(R12, debug_reg_decrypt_r12);
            if(IS_POISONED(R13)) FIX_POISONED(R13, debug_reg_decrypt_r13);
            if(IS_POISONED(R14)) FIX_POISONED(R14, debug_reg_decrypt_r14);
            if(IS_POISONED(R15)) FIX_POISONED(R15, debug_reg_decrypt_r15);
            RETURN_GENERIC_DECRYPT(1);
        }
        METRIC_INC(debug_reg_decrypt_rsi_multi_events);
        if(IS_POISONED(RAX)) FIX_POISONED(RAX, debug_reg_decrypt_rax);
        if(IS_POISONED(RDX)) FIX_POISONED(RDX, debug_reg_decrypt_rdx);
        if(IS_POISONED(RDI)) FIX_POISONED(RDI, debug_reg_decrypt_rdi);
        if(IS_POISONED(R10)) FIX_POISONED(R10, debug_reg_decrypt_r10);
        if(__builtin_expect(
            IS_POISONED(RCX) | IS_POISONED(RBX) | IS_POISONED(RBP) |
            IS_POISONED(R8)  | IS_POISONED(R9)  | IS_POISONED(R11) |
            IS_POISONED(R12) | IS_POISONED(R13) | IS_POISONED(R14) |
            IS_POISONED(R15), 0))
        {
            if(IS_POISONED(RCX)) FIX_POISONED(RCX, debug_reg_decrypt_rcx);
            if(IS_POISONED(RBX)) FIX_POISONED(RBX, debug_reg_decrypt_rbx);
            if(IS_POISONED(RBP)) FIX_POISONED(RBP, debug_reg_decrypt_rbp);
            if(IS_POISONED(R8)) FIX_POISONED(R8, debug_reg_decrypt_r8);
            if(IS_POISONED(R9)) FIX_POISONED(R9, debug_reg_decrypt_r9);
            if(IS_POISONED(R11)) FIX_POISONED(R11, debug_reg_decrypt_r11);
            if(IS_POISONED(R12)) FIX_POISONED(R12, debug_reg_decrypt_r12);
            if(IS_POISONED(R13)) FIX_POISONED(R13, debug_reg_decrypt_r13);
            if(IS_POISONED(R14)) FIX_POISONED(R14, debug_reg_decrypt_r14);
            if(IS_POISONED(R15)) FIX_POISONED(R15, debug_reg_decrypt_r15);
        }
        RETURN_GENERIC_DECRYPT(1);
    }
    else
    {
        int hot_fixed = 0;
        int cold_fixed = 0;
        if(IS_POISONED(RAX)) { FIX_POISONED(RAX, debug_reg_decrypt_rax); hot_fixed++; }
        if(IS_POISONED(RDX)) { FIX_POISONED(RDX, debug_reg_decrypt_rdx); hot_fixed++; }
        if(IS_POISONED(RDI)) { FIX_POISONED(RDI, debug_reg_decrypt_rdi); hot_fixed++; }
        if(IS_POISONED(R10)) { FIX_POISONED(R10, debug_reg_decrypt_r10); hot_fixed++; }
        if(__builtin_expect(
            IS_POISONED(RCX) | IS_POISONED(RBX) | IS_POISONED(RBP) |
            IS_POISONED(R8)  | IS_POISONED(R9)  | IS_POISONED(R11) |
            IS_POISONED(R12) | IS_POISONED(R13) | IS_POISONED(R14) |
            IS_POISONED(R15), 0))
        {
            if(IS_POISONED(RCX)) { FIX_POISONED(RCX, debug_reg_decrypt_rcx); cold_fixed++; }
            if(IS_POISONED(RBX)) { FIX_POISONED(RBX, debug_reg_decrypt_rbx); cold_fixed++; }
            if(IS_POISONED(RBP)) { FIX_POISONED(RBP, debug_reg_decrypt_rbp); cold_fixed++; }
            if(IS_POISONED(R8)) { FIX_POISONED(R8, debug_reg_decrypt_r8); cold_fixed++; }
            if(IS_POISONED(R9)) { FIX_POISONED(R9, debug_reg_decrypt_r9); cold_fixed++; }
            if(IS_POISONED(R11)) { FIX_POISONED(R11, debug_reg_decrypt_r11); cold_fixed++; }
            if(IS_POISONED(R12)) { FIX_POISONED(R12, debug_reg_decrypt_r12); cold_fixed++; }
            if(IS_POISONED(R13)) { FIX_POISONED(R13, debug_reg_decrypt_r13); cold_fixed++; }
            if(IS_POISONED(R14)) { FIX_POISONED(R14, debug_reg_decrypt_r14); cold_fixed++; }
            if(IS_POISONED(R15)) { FIX_POISONED(R15, debug_reg_decrypt_r15); cold_fixed++; }
        }
        if(hot_fixed | cold_fixed)
        {
            if(hot_fixed + cold_fixed == 1)
                METRIC_INC(debug_reg_decrypt_non_rsi_single_events);
            else
                METRIC_INC(debug_reg_decrypt_non_rsi_multi_events);
            RETURN_GENERIC_DECRYPT(1);
        }
    }
#undef FIX_POISONED
#undef IS_POISONED
    METRIC_INC(debug_unhandled_traps);
    log_msg("uelf: unhandled debug trap\n");
    log_word(regs[RIP]);
    log_word(16);
    RETURN_GENERIC_DECRYPT(1);
}

#ifndef FREEBSD
static inline int is_fself_trap_rip(uint64_t rip)
{
    return rip == (uint64_t)sceSblAuthMgrSmIsLoadable2
        || rip == (uint64_t)loadSelfSegment_watchpoint
        || rip == (uint64_t)loadSelfSegment_epilogue
        || rip == (uint64_t)decryptSelfBlock_epilogue
        || rip == (uint64_t)decryptMultipleSelfBlocks_epilogue;
}

// Any thread that read the poisoned owner faults here, so match on the value rather than a one-shot flag.
static int try_handle_gp_probe(uint64_t* regs)
{
    if(try_handle_fself_p3_gp(regs))
        return 1;
    int reg = -1;
    for(int i = 0; i <= R15; i++)
        if(regs[i] == KSTUFF_GP_PROBE_POISON
        || regs[i] == KSTUFF_IDX_LOCK_POISON || regs[i] == KSTUFF_IDX_LOCK_HELD
        || regs[i] == KSTUFF_CLEANUP_MTX_POISON)
            reg = i;
    if(reg >= 0 && regs[reg] == KSTUFF_CLEANUP_MTX_POISON)
        return fpkg_p2_handle_cleanup_gp(regs, reg);
    if(reg >= 0 && regs[reg] != KSTUFF_GP_PROBE_POISON)
        return fpkg_p2_handle_idx_lock_gp(regs, reg);
    if(reg < 0 || !shared_area.gp_probe.lock)
        return 0;
    uint64_t phys, limit;
    if(!virt2phys(shared_area.gp_probe.lock + 0x18, &phys, &limit))
        return 0;
    uint64_t td;
    if(copy_current_thread_from_pcpu_cached(&td))
        return 0;
    fpkg_p2_handle_sbl_gp(regs, td, phys);
    // The spin loop reads the owner's state; pointing it at ourselves keeps it valid and the next re-read sees the free word.
    regs[reg] = td;
    if(__atomic_load_n(&shared_area.gp_probe.seq, __ATOMIC_ACQUIRE))
        return 1;
    shared_area.gp_probe.rip = regs[RIP];
    shared_area.gp_probe.reg = reg;
    shared_area.gp_probe.rbx = regs[RBX];
    shared_area.gp_probe.rbp = regs[RBP];
    shared_area.gp_probe.rsp = regs[RSP];
    shared_area.gp_probe.thread = td;
    uint64_t frame = regs[RBP];
    for(int i = 0; i < 6 && frame; i++)
    {
        if(kpeek64_checked(frame + 8, &shared_area.gp_probe.ret[i])
        || kpeek64_checked(frame, &frame))
            break;
    }
    __atomic_store_n(&shared_area.gp_probe.seq, 1, __ATOMIC_RELEASE);
    return 1;
}

static inline int handle_kernel_trap_fast(uint64_t* regs, uint64_t rip)
{
    if(uelf_is_no_tf())
    {
        if(try_handle_aslr_notf_return(regs))
            return 1;
        if(try_handle_fpkg_p2_return(regs))
            return 1;
        if(try_handle_aslr_notf_gp(regs))
            return 1;
        if(try_handle_gp_probe(regs))
            return 1;
    }
    if(rip == (uint64_t)sceSblServiceMailbox)
        return try_handle_mailbox_trap(regs);
    if(is_fpkg_trap_rip(rip))
    {
        if(try_handle_fpkg_trap(regs))
        {
            METRIC_INC(fpkg_traps);
            observe_current_syscall_trap();
            return 1;
        }
    }
    if(is_fself_trap_rip(rip))
    {
        int fself_result = try_handle_fself_trap(regs);
        if(fself_result & FSELF_HANDLE_HANDLED)
        {
            METRIC_INC(fself_traps);
            observe_current_syscall_trap();
            if(fself_result & FSELF_HANDLE_EMULATED)
                observe_current_syscall_emulated();
            return 1;
        }
    }
    if(rip == (uint64_t)mprotect_fix_start || rip == (uint64_t)aslr_fix_start)
    {
        if(try_handle_syscall_fix_trap(regs))
        {
            METRIC_INC(syscall_fix_traps);
            observe_current_syscall_trap();
            observe_current_syscall_emulated();
            return 1;
        }
    }
    return handle_generic_decrypt_trap(regs);
}
#endif

void handle(uint64_t* regs)
{
    METRIC_TIME_START(start_cycles);
#define RETURN_HANDLE() do { METRIC_TIME(handle_cycles_total, handle_cycles_max, start_cycles); return; } while(0)
    METRIC_INC(handle_entries);
    const int initial_from_user = !!(regs[CS] & 3);
    const int initial_from_copyio = !!(regs[EFLAGS] & 0x40000);
    const uint64_t rip = regs[RIP];
    if(initial_from_user)
        METRIC_INC(handle_from_userspace_entries);
    if(!initial_from_user)
        regs[EFLAGS] |= 0x10000; //RF
#ifndef FREEBSD
    if(uelf_is_no_tf())
    {
        // Acquisitions by other paths consume the poison, so every UELF entry re-plants it while an FPKG syscall has it armed.
        fpkg_p2_rearm();
        // A handover or heal leaves "auth sm sx" natively free; re-plant the hook as soon as anything enters UELF.
        fself_p3_rearm();
        aslr_notf_rearm();
    }
#endif
    if(__builtin_expect(!initial_from_user && !initial_from_copyio, 1)
    && __builtin_expect(rip != (uint64_t)syscall_before && rip != (uint64_t)doreti_iret, 1)
    && __builtin_expect(intno != 3, 1))
    {
#ifndef FREEBSD
        handle_kernel_trap_fast(regs, rip);
#else
        handle_generic_decrypt_trap(regs);
#endif
        RETURN_HANDLE();
    }
    else if(!initial_from_user && !initial_from_copyio
         && intno == 3 && kpeek64(regs[RSP]) == (uint64_t)syscall_after)
    {
        uint64_t frame = kpeek64(regs[RDI] + td_frame);
        uint32_t sysno = (uint32_t)kpeek64(frame + iret_rax);
        // Indirect syscall(N, ...) / __syscall(N, ...) keep tf_rax == 0 or 198
        // while cpu_fetch_syscall_args dispatches sv_table[tf_rdi].sy_call.
        if(sysno == SYS_syscall || sysno == SYS___syscall)
            sysno = (uint32_t)kpeek64(frame + iret_rdi);
        uint64_t proc = kpeek64(regs[RDI] + td_proc);
        uint64_t proc_sysent = kpeek64(proc + (uint64_t)p_sysent);
        int is_ps4 = (proc_sysent == (uint64_t)sysentvec_ps4);
        uint32_t sv_size = 0;
        if(copy_u32_from_kernel(&sv_size, proc_sysent + __builtin_offsetof(struct sysentvec, sv_size))
        || !sv_size || sysno >= sv_size)
            sysno = 0;
        const uint64_t stock_sysent = (uint64_t)(is_ps4 ? sysents_ps4 : sysents) + (uint64_t)sysno * sizeof(struct sysent);
        regs[RAX] = stock_sysent;
        regs[RIP] = kpeek64(stock_sysent + __builtin_offsetof(struct sysent, sy_call));
        const uint64_t stock_call = regs[RIP];
        handle_syscall(regs, 1);
        if(!is_ps4 && regs[RIP] == stock_call)
            (void)sud_return_enosys_if_absent(regs, proc_sysent, stock_sysent);
    }
    else if(intno == 3 || initial_from_user || initial_from_copyio) //from userspace, or from copyin/copyout
    {
from_userspace:
        {
        const int from_user = !!(regs[CS] & 3);
        if(from_user) //from userspace
        {
            //determine correct gsbase for userspace
            uint64_t pcb;
            uint64_t gsbase;
            if(get_current_pcb_checked(&pcb))
                RETURN_HANDLE();
            if(copy_from_kernel(&gsbase, get_pcb_field_ptr(pcb, pcb_gsbase), sizeof(gsbase)))
                RETURN_HANDLE();
            //arm wrmsr in the exit path
            uint64_t args[3] = {gsbase >> 32, 0xc0000101, (uint32_t)gsbase};
            if(copy_to_wrmsr_args_cached(args))
                RETURN_HANDLE();
        }
        //inject a fake #DB/#BP/#GP exception
        uint64_t stack;
#ifndef FREEBSD
        if(intno == 1)
            stack = (uint64_t)ist4;
        else
#endif
        {
            if(from_user)
            {
                if(copy_rsp0_from_tss_cached(&stack))
                    RETURN_HANDLE();
            }
            else
                stack = regs[RSP];
        }
        stack &= -16;
        if(have_error_code)
        {
            stack -= 48;
            if(copy_to_kernel(stack, &regs[ERRC], 48))
                RETURN_HANDLE();
        }
        else
        {
            stack -= 40;
            if(copy_to_kernel(stack, &regs[RIP], 40))
                RETURN_HANDLE();
        }

        
        if (intno == 1)
            regs[RIP] = (uint64_t)int1_handler;
        else if(intno == 3)
            regs[RIP] = (uint64_t)int3_handler;
        else if(intno == 13)
            regs[RIP] = (uint64_t)int13_handler;

        regs[CS] = 0x20;
        regs[EFLAGS] = 2;
        regs[RSP] = stack;
        regs[SS] = 0;
        }
    }
    else if(regs[RIP] == (uint64_t)syscall_before)
    {
        /*
         * TODO(FW_PORT): derive the syscall entry stack layout from the new
         * kernel's syscall_before path.  1.xx reserves 0xe8 bytes below RBP
         * (rather than 0xd8), so its saved syscall-argument block is another
         * 0x10 bytes above the intercepted RSP.  Confirm this relation and
         * the 10.00+ extra 0x10 bytes before extending either version rule.
         */
        const uint64_t syscall_extra = (FWVER >= 0x1000 ? 0x10 : 0);
        const uint64_t syscall_rsi_offset = FWVER <= 0x114
                                          ? 0x98
                                          : syscall_rsp_to_rsi
                                          + syscall_extra;
        uint64_t syscall_target;
        regs[RAX] |= 0xffffull << 48;
        regs[RSI] = regs[RSP] + syscall_rsi_offset;
        if(copy_u64_from_kernel(&syscall_target, regs[RAX] + 8))
            RETURN_HANDLE();
        if(push_stack_checked(regs, (const uint64_t[1]){(uint64_t)syscall_after}, 8))
            RETURN_HANDLE();
        regs[RIP] = syscall_target;
        handle_syscall(regs, 1);
    }
    else if(regs[RIP] == (uint64_t)doreti_iret)
    {
        METRIC_INC(handle_doreti_iret_entries);
        uint64_t frame[5];
        if(copy_from_kernel(frame, regs[RSP], 16))
            RETURN_HANDLE();
        if((frame[1] & 3)) //#GP in iret to userspace
        {
            //pretend that the #GP was inside userspace
            //stock kernel crashes on this, lol
            if(copy_from_kernel(frame + 2, regs[RSP] + 16, sizeof(frame) - 16))
                RETURN_HANDLE();
            memcpy(&regs[RIP], frame, sizeof(frame));
            goto from_userspace;
        }
        uint64_t lr = frame[0];
        switch(TRAP_KIND(lr))
        {
        case TRAP_UTILS:
            handle_utils_trap(regs, TRAP_IDX(lr));
            break;
        case TRAP_KEKCALL: handle_kekcall_trap(regs, TRAP_IDX(lr)); break;
#ifndef FREEBSD
        case TRAP_FSELF: handle_fself_trap(regs, TRAP_IDX(lr)); break;
        case TRAP_FPKG: handle_fpkg_trap(regs, TRAP_IDX(lr)); break;
#endif
        }
    }
#undef RETURN_HANDLE
    METRIC_TIME(handle_cycles_total, handle_cycles_max, start_cycles);
}

void main(uint64_t just_return)
{
    METRIC_INC(uelf_main_entries);
    METRIC_TIME_START(start_cycles);
#define RETURN_UELF_MAIN() do { \
    METRIC_TIME(uelf_main_cycles_total, uelf_main_cycles_max, start_cycles); \
    return; \
} while(0)
    uint64_t regs[NREGS + 1];
    if(copy_from_trap_frame_cached(regs, sizeof(regs)))
    {
        METRIC_INC(uelf_main_trap_read_failures);
        RETURN_UELF_MAIN();
    }
    uint64_t jr_frame[5];
    if(copy_from_just_return_cached(jr_frame, just_return, sizeof(jr_frame)))
    {
        METRIC_INC(uelf_main_just_return_read_failures);
        RETURN_UELF_MAIN();
    }
    have_error_code = jr_frame[0];
    regs[RDX] = jr_frame[2];
    regs[RCX] = jr_frame[3];
    regs[RAX] = jr_frame[4];
    intno = regs[NREGS];
    handle(regs);
    if(copy_to_trap_frame_cached(regs, NREGS * sizeof(uint64_t)))
        METRIC_INC(uelf_main_trap_write_failures);
    METRIC_TIME(uelf_main_cycles_total, uelf_main_cycles_max, start_cycles);
#undef RETURN_UELF_MAIN
}
