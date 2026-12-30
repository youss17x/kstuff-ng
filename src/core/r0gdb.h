#pragma once
#include <sys/types.h>

struct regs
{
    unsigned long long rax;
    unsigned long long rbx;
    unsigned long long rcx;
    unsigned long long rdx;
    unsigned long long rsi;
    unsigned long long rdi;
    unsigned long long rbp;
    unsigned long long rsp;
    unsigned long long r8;
    unsigned long long r9;
    unsigned long long r10;
    unsigned long long r11;
    unsigned long long r12;
    unsigned long long r13;
    unsigned long long r14;
    unsigned long long r15;
    unsigned long long rip;
    unsigned int eflags;
    unsigned int cs;
    unsigned int ss;
    unsigned int ds;
    unsigned int es;
    unsigned int fs;
    unsigned int gs;
};

/* krw utils */

uint64_t kread8(uint64_t ptr);
int kwrite20(uint64_t ptr, uint64_t a, uint64_t b, uint32_t c);
uint64_t kmalloc(int sz);
int kfree(uint64_t ptr);
ssize_t copyout(void* dst, uint64_t src, size_t count);
ssize_t copyin(uint64_t dst, const void* src, size_t count);

/* init */

//call before everything
int r0gdb_init(void* ds, int a, int b, uintptr_t c, uintptr_t d);

//restore IDT entries and TSS IST stacks patched during instrumentation
void r0gdb_cleanup(void);

//restore the caller's pre-r0gdb CPU affinity mask so resident worker threads
//do not stay pinned to the single setup CPU (e.g. CPU 9) while games run
void r0gdb_restore_affinity(void);

//rdmsr & wrmsr (after instrumentation is initialized)
uint64_t r0gdb_rdmsr(uint32_t ecx);
void r0gdb_wrmsr(uint32_t ecx, uint64_t value);

//read CR3 (after instrumentation is initialized)
uint64_t r0gdb_read_cr3(void);

//14.xx: kernel calls go through int9 + a ret chain because a ring-0 #DB never comes back
int r0gdb_rop_mode(void);

#if KSTUFF_RIK_PROBE
//bisect run_in_kernel on a new firmware, then restore gates
int r0gdb_rik_probe(void);
#endif

/* utils */

//kernel function call
uint64_t r0gdb_kfncall(uint64_t kfn, ...);

//kernel malloc via function call
uint64_t r0gdb_kmalloc(size_t sz);

//get current firmware version
uint32_t r0gdb_get_fw_version(void);

uint64_t r0gdb_find_syscall_cfi_table_jmp_int3_addr(void);
