#ifndef KSTUFF_LIBKERNEL_GETPID_H
#define KSTUFF_LIBKERNEL_GETPID_H

#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

#define LIBKERNEL_GETPID_NID "HoLVWNanBBc" /* getpid */

/*
 *  +0x00: mov rax, 0x14   ; SYS_getpid
 *  +0x07: mov r10, rcx    ; syscall argument 4
 *  +0x0a: syscall
 *  +0x0c: jb +1           ; branch to the error path after ret
 *  +0x0e: ret
 *
 * Enter at +0x07 after setting rax and rcx for an arbitrary syscall.
 */
static const unsigned char libkernel_getpid_stub[] = {
    0x48, 0xc7, 0xc0, 0x14, 0x00, 0x00, 0x00,
    0x49, 0x89, 0xca, 0x0f, 0x05, 0x72, 0x01, 0xc3
};

enum { LIBKERNEL_GETPID_TRAMPOLINE_OFFSET = 7 };

static inline uintptr_t libkernel_getpid_trampoline_address(uintptr_t address) {
    if (address < 0x10000 ||
        address >= 0x0000800000000000ULL - sizeof(libkernel_getpid_stub))
        return 0;
    return address + LIBKERNEL_GETPID_TRAMPOLINE_OFFSET;
}

static inline int libkernel_getpid_stub_matches(const unsigned char *code) {
    for (size_t i = 0; i < sizeof(libkernel_getpid_stub); ++i)
        if (code[i] != libkernel_getpid_stub[i])
            return 0;
    return 1;
}

/* The local getpid import is already resolved; its text may be execute-only. */
static inline void *libkernel_getpid_trampoline(void) {
    return (void *)libkernel_getpid_trampoline_address(
        (uintptr_t)(void *)&getpid);
}

#endif
