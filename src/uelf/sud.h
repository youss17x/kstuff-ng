#pragma once

#include <stdint.h>
#include "kstuff_sud.h"

int sud_set_dispatch(uint64_t td, uint64_t mode, uint64_t allow_start,
                     uint64_t allow_len, uint64_t selector, uint64_t handler);
int sud_query_thread(uint64_t td, int *active_out);
void sud_clear_thread(uint64_t td);
void sud_clear_proc(uint64_t td);
int try_dispatch_syscall_user(uint64_t* regs);
int sud_return_enosys_if_absent(uint64_t* regs, uint64_t proc_sysent,
                                uint64_t stock_sysent);
void sud_handle_copyout_trap(uint64_t* regs);
