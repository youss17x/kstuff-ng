#pragma once

#include <stdint.h>
#include "kstuff_sud.h"

struct sud_syscall_hint {
    uint64_t frame;
    uint64_t tf_rip;
    uint64_t proc;
    uint64_t proc_sysent;
    uint32_t sysno;
    uint8_t  have_tf;
    uint8_t  is_sud_sv;
};

int sud_set_dispatch(uint64_t td, uint64_t mode, uint64_t allow_start,
                     uint64_t allow_len, uint64_t selector, uint64_t handler);
int sud_query_thread(uint64_t td);
void sud_clear_thread(uint64_t td);
void sud_clear_proc(uint64_t td);
int try_dispatch_syscall_user_hint(uint64_t* regs, const struct sud_syscall_hint* hint);
int try_handle_sud_reject_trap(uint64_t* regs, uint64_t rip);
static inline int try_dispatch_syscall_user(uint64_t* regs)
{
    return try_dispatch_syscall_user_hint(regs, (const struct sud_syscall_hint*)0);
}
