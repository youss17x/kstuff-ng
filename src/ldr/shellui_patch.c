#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/user.h>
#include <ps5/klog.h>
#include <ps5/kernel.h>
#include <ps5/mdbg.h>

#include "libkernel_getpid.h"
#include "utils.h"

enum { PID_LOOKUP_ERROR = -2, PID_NOT_FOUND = -1 };
#define SHELLUI_EVENT_RETRY_CHECKS 5

#define LOG_PUTS(s)   \
    {                 \
        puts(s);      \
        klog_puts(s); \
    }

#define LOG_PRINTF(s, ...)               \
    {                                    \
        fprintf(stdout, s, __VA_ARGS__); \
        klog_printf(s, __VA_ARGS__);     \
    }

#define LOG_PERROR(s)                                         \
    {                                                         \
        fprintf(stderr, "%s:%d:%s: %s\n", __FILE__, __LINE__, \
                s, strerror(errno));                          \
        klog_printf("%s:%d:%s: %s\n", __FILE__, __LINE__,     \
                    s, strerror(errno));                      \
    }

/* ---------- Hook machinery (from old code) ---------- */

#define DECLARE_HOOK(return_type, name, arguments) \
    extern char __start_##name[];                  \
    extern char __stop_##name[];                   \
    __attribute__((used, noinline, section(#name))) static return_type name##_func arguments

#define HOOK_START(name) __start_##name
#define HOOK_SIZE(name) ((size_t)((uintptr_t)__stop_##name - (uintptr_t)__start_##name))

#define SHELLUI_PAGE_SIZE 0x4000ull
#define KEKCALL_REMOTE_SYSCALL 0x500000027ull
#define HOOK_SYSCALL_ADDRESS_PLACEHOLDER 0x4141696941416969ull

static bool if_exists(const char *path) {
    struct stat buffer;
    return stat(path, &buffer) == 0;
}

static bool sceKernelIsTestKit(void) {
    return if_exists("/system/priv/lib/libSceDeci5Ttyp.sprx");
}

static bool sceKernelIsDevKit(void) {
    return if_exists("/system/priv/lib/libSceDeci5Dtracep.sprx");
}

static unsigned long vmspace_pmap(unsigned long vmspace_kaddr) {
    /*
     * TODO(FW_PORT): verify vmspace->vm_pmap in the new kernel before
     * extending these ranges.  Find kernel functions which load p_vmspace and
     * then address the embedded pmap; confirm pm_pml4/pm_cr3 remain at +0x20.
     * 13.60 vmspace_free and pmap activation paths use vmspace+0x2e8 and load
     * CR3 from vmspace+0x310, confirming pmap+0x28.
     */
    switch (kernel_get_fw_version() >> 16) {
        case 0x100 ... 0x102: return vmspace_kaddr + 0x2C0;
        case 0x105 ... 0x550: return vmspace_kaddr + 0x2E0;
        case 0x600 ... 0x1423: return vmspace_kaddr + 0x2E8;
        default: return 0; // unsupported fw version
    }
}

static unsigned long kernel_get_proc_cr3(int pid, unsigned long *optional_out_kernel_dmap_base) {
    unsigned long proc = kernel_get_proc(pid);
    if (proc == 0) {
        return 0;
    }

    unsigned long vmspace = kernel_getlong(proc + KERNEL_OFFSET_PROC_P_VMSPACE);
    if (vmspace == 0) {
        return 0;
    }

    unsigned long pmap = vmspace_pmap(vmspace);
    if (pmap == 0) {
        return 0;
    }
    unsigned long data[2];
    if (kernel_copyout(pmap + 32, data, sizeof(data))) {
        return 0;
    }

    unsigned long pm_pml4 = data[0];
    unsigned long pm_cr3 = data[1];

    if (optional_out_kernel_dmap_base) {
        *optional_out_kernel_dmap_base = pm_pml4 - pm_cr3;
    }
    return pm_cr3;
}

// from ps5-kstuff/main.c
static uint64_t virt2phys(uintptr_t addr, uint64_t *phys_limit, uint64_t dmap, uint64_t pml) {
    pml &= PG_FRAME;

    for (int i = 39; i >= 12; i -= 9) {
        unsigned long index = (addr >> i) & ((1ull << 9) - 1);
        unsigned long entry_offset = index * sizeof(unsigned long);
        pml = kernel_getlong(dmap + pml + entry_offset);

        if (!(pml & X86_PG_V)) {
            return -1;
        }
        if ((pml & X86_PG_PS) || i == 12) {
            pml &= (1ull << 52) - (1ull << i);
            pml |= addr & ((1ull << i) - 1);
            if (phys_limit) {
                *phys_limit = (pml | ((1ull << i) - 1)) + 1;
            }
            return pml;
        }
        pml &= PG_FRAME;
    }

    __builtin_unreachable();
}

static int phys_copyin(uint64_t vaddr, const void *src, uint64_t sz, uint64_t dmap, uint64_t pml) {
    const char *p_src = src;
    uint64_t phys, phys_end;
    while (sz) {
        phys = virt2phys(vaddr, &phys_end, dmap, pml);
        if (phys == (uint64_t)-1)
            return -1;
        size_t chk = phys_end - phys;
        if (sz < chk)
            chk = sz;
        if (kernel_copyin(p_src, dmap + phys, chk))
            return -1;
        vaddr += chk;
        p_src += chk;
        sz -= chk;
    }
    return 0;
}

static uint64_t kstuff_remote_syscall(int pid, int nr,
                                      uint64_t a0, uint64_t a1, uint64_t a2,
                                      uint64_t a3, uint64_t a4, uint64_t a5) {
    uint64_t args[6] = {a0, a1, a2, a3, a4, a5};
    return __syscall(KEKCALL_REMOTE_SYSCALL, pid, nr, args);
}

/* More robust userland_copyin (handles non-writable pages) */
static int userland_copyin(pid_t pid, const void *buf, intptr_t addr, size_t len) {
    struct {
        uint64_t addr;
        int prot_before;
        bool changed;
    } pages[2] = {{0}};

    if (!buf || !len || len > SHELLUI_PAGE_SIZE ||
        (uint64_t)addr + len - 1 < (uint64_t)addr)
        return -1;

    uint64_t first = (uint64_t)addr & ~(SHELLUI_PAGE_SIZE - 1);
    uint64_t last  = ((uint64_t)addr + len - 1) & ~(SHELLUI_PAGE_SIZE - 1);
    size_t count = 1 + (last != first);
    int res = -1;

    for (size_t i = 0; i < count; i++) {
        pages[i].addr = first + i * SHELLUI_PAGE_SIZE;
        pages[i].prot_before = -1;
        for (int retry = 0; retry < 5; retry++) {
            pages[i].prot_before = kernel_get_vmem_protection(
                pid, pages[i].addr, SHELLUI_PAGE_SIZE);
            if (pages[i].prot_before >= 0)
                break;
        }
        if (pages[i].prot_before < 0) {
            LOG_PERROR("userland_copyin: kernel_get_vmem_protection");
            goto restore;
        }
        if (!(pages[i].prot_before & PROT_WRITE)) {
            if (kstuff_remote_syscall(pid, SYS_mprotect, pages[i].addr,
                                       SHELLUI_PAGE_SIZE,
                                       pages[i].prot_before | PROT_WRITE,
                                       0, 0, 0)) {
                LOG_PERROR("userland_copyin: mprotect");
                goto restore;
            }
            pages[i].changed = true;
        }
        if (kstuff_remote_syscall(pid, SYS_mlock, pages[i].addr,
                                   SHELLUI_PAGE_SIZE, 0, 0, 0, 0)) {
            LOG_PERROR("userland_copyin: mlock");
            goto restore;
        }
    }

    unsigned long dmap;
    unsigned long cr3 = kernel_get_proc_cr3(pid, &dmap);
    if (!cr3) {
        LOG_PUTS("userland_copyin: kernel_get_proc_cr3 failed");
    } else if (phys_copyin(addr, buf, len, dmap, cr3)) {
        LOG_PUTS("userland_copyin: phys_copyin failed");
    } else {
        res = 0;
    }

restore:
    for (size_t i = count; i > 0; i--) {
        if (!pages[i - 1].changed)
            continue;
        if (kstuff_remote_syscall(pid, SYS_mprotect, pages[i - 1].addr,
                                   SHELLUI_PAGE_SIZE,
                                   pages[i - 1].prot_before, 0, 0, 0)) {
            LOG_PERROR("userland_copyin: mprotect restore failed");
            res = -1;
        }
    }
    return res;
}

static int replace_function(int pid, uint64_t function_address, const char *nid,
                            const void *hook_func, size_t hook_func_size,
                            uint64_t syscall_gadget) {
    if (function_address < 0x10000 ||
        function_address >= 0x0000800000000000ull) {
        LOG_PRINTF("replace_function: invalid address for %s pid=%d\n", nid, pid);
        return -1;
    }
    LOG_PRINTF("replace_function: %s resolved to 0x%lx\n", nid, function_address);

    if (!hook_func_size || hook_func_size > SHELLUI_PAGE_SIZE) {
        LOG_PRINTF("replace_function: invalid hook size for %s\n", nid);
        return -1;
    }

    static uint8_t hook_buf[SHELLUI_PAGE_SIZE];
    static uint8_t existing_buf[SHELLUI_PAGE_SIZE];
    uint8_t *hook_func_copy = hook_buf;
    memcpy(hook_func_copy, hook_func, hook_func_size);

    size_t placeholders = 0;
    for (size_t i = 0; i + sizeof(uint64_t) <= hook_func_size; i++) {
        uint64_t word;
        memcpy(&word, hook_func_copy + i, sizeof(word));
        if (word == HOOK_SYSCALL_ADDRESS_PLACEHOLDER)
            placeholders++;
    }
    if (placeholders != (size_t)(syscall_gadget != 0)) {
        LOG_PRINTF("replace_function: syscall placeholder mismatch for %s\n", nid);
        return -1;
    }

    if (syscall_gadget) {
        for (size_t i = 0; i + sizeof(uint64_t) <= hook_func_size; i++) {
            uint64_t word;
            memcpy(&word, hook_func_copy + i, sizeof(word));
            if (word == HOOK_SYSCALL_ADDRESS_PLACEHOLDER)
                memcpy(hook_func_copy + i, &syscall_gadget,
                       sizeof(syscall_gadget));
        }
    }

    uint8_t entry[12];
    if (mdbg_copyout(pid, function_address, entry, sizeof(entry))) {
        LOG_PRINTF("replace_function: cannot read entry for %s\n", nid);
        return -1;
    }
    if (entry[0] == 0x48 && entry[1] == 0xb8 &&
        entry[10] == 0xff && entry[11] == 0xe0) {
        uint64_t existing;
        memcpy(&existing, entry + 2, sizeof(existing));
        uint8_t *existing_code = existing_buf;
        int same = existing_code &&
            existing >= 0x10000 && existing < 0x0000800000000000ull &&
            !mdbg_copyout(pid, existing, existing_code, hook_func_size) &&
            !memcmp(existing_code, hook_func_copy, hook_func_size);
        if (same)
            return 0;
        LOG_PRINTF("replace_function: unknown existing detour for %s\n", nid);
        return -1;
    }

    if (hook_func_size <= 16) {
        int result = userland_copyin(pid, hook_func_copy, function_address,
                                     hook_func_size);
        if (result)
            LOG_PUTS("replace_function: userland_copyin failed");
        return result;
    }

    uint64_t remote_func_addr = kstuff_remote_syscall(pid, SYS_mmap, 0,
        hook_func_size,
        PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, (uint64_t)-1, 0);
    if (remote_func_addr < 0x10000 ||
        remote_func_addr >= 0x0000800000000000ull) {
        LOG_PERROR("replace_function: kstuff_remote_syscall(mmap) failed");
        return -1;
    }
    if (userland_copyin(pid, hook_func_copy, remote_func_addr, hook_func_size)) {
        LOG_PUTS("replace_function: userland_copyin failed");
        kstuff_remote_syscall(pid, SYS_munmap, remote_func_addr,
                              hook_func_size, 0, 0, 0, 0);
        return -1;
    }
    if (kstuff_remote_syscall(pid, SYS_mprotect,
            remote_func_addr & ~(SHELLUI_PAGE_SIZE - 1), SHELLUI_PAGE_SIZE,
            PROT_READ | PROT_EXEC, 0, 0, 0)) {
        LOG_PERROR("replace_function: kstuff_remote_syscall(mprotect) failed");
        kstuff_remote_syscall(pid, SYS_munmap, remote_func_addr,
                              hook_func_size, 0, 0, 0, 0);
        return -1;
    }

    uint8_t jump[] = {
        0x48, 0xB8,                     // mov rax, imm64
        0, 0, 0, 0, 0, 0, 0, 0,
        0xFF, 0xE0                      // jmp rax
    };
    memcpy(jump + 2, &remote_func_addr, sizeof(remote_func_addr));

    if (userland_copyin(pid, jump, function_address, sizeof(jump))) {
        LOG_PUTS("replace_function: userland_copyin(jump) failed");
        uint8_t published[sizeof(jump)];
        if (!mdbg_copyout(pid, function_address, published, sizeof(published))) {
            if (!memcmp(published, jump, sizeof(jump)))
                return 0;
            if (!memcmp(published, entry, sizeof(entry))) {
                kstuff_remote_syscall(pid, SYS_munmap, remote_func_addr,
                                      hook_func_size, 0, 0, 0, 0);
                return -1;
            }
        }
        LOG_PUTS("replace_function: uncertain jump; retry only after ShellUI restart");
        return -2;
    }
    return 0;
}

__attribute__((always_inline)) static inline off_t
__syscall_for_hook(uint64_t number, uint64_t a1, uint64_t a2, uint64_t a3,
                   uint64_t a4, uint64_t a5, uint64_t a6) {
    off_t result;
    __asm__ volatile(
        "movq %[number], %%rax\n\t"
        "movq %[arg1], %%rdi\n\t"
        "movq %[arg2], %%rsi\n\t"
        "movq %[arg3], %%rdx\n\t"
        "movq %[arg4], %%rcx\n\t"
        "movq %[arg5], %%r8\n\t"
        "movq %[arg6], %%r9\n\t"
        "movabsq %[gadget], %%r11\n\t"
        "call *%%r11\n\t"
        : "=&a"(result)
        : [number] "r"(number),
          [arg1] "r"(a1),
          [arg2] "r"(a2),
          [arg3] "r"(a3),
          [arg4] "r"(a4),
          [arg5] "r"(a5),
          [arg6] "r"(a6),
          [gadget] "i"(HOOK_SYSCALL_ADDRESS_PLACEHOLDER)
        : "rcx", "rdi", "rsi", "rdx", "r8", "r9", "r10", "r11", "cc", "memory");
    return result;
}

/* ---------- The three hooks ---------- */

DECLARE_HOOK(int, libkernel_ioctl_hook, (int fd, unsigned long request, void *argp)) {
    int res = __syscall_for_hook(SYS_ioctl, fd, request, (uint64_t)argp, 0, 0, 0);
    if (res == 0 && request == 0x40144401 && argp) {
        uint8_t *end_timestamp = (uint8_t *)argp + 4;
        for (int i = 0; i < 4; i++)
            end_timestamp[i] = 0xff;
    }
    return res;
}

DECLARE_HOOK(int, libkernel___sys_netgetiflist_hook, (void *ifListArray, int n, uint64_t unk)) {
    int res = __syscall_for_hook(0x7d, (uint64_t)ifListArray, n, unk, 0, 0, 0);
    if (res > 0 && res <= n && ifListArray) {
        for (int i = 0; i < res; i++) {
            uint8_t *mac_addr = (uint8_t *)ifListArray + (size_t)i * 480 + 80;
            for (int j = 0; j < 6; j++)
                mac_addr[j] = 0x69;
        }
    }
    return res;
}

DECLARE_HOOK(int, libkernel_sceKernelGetHwSerialNumber_hook, (char *serial)) {
    // Fake serial (adjust as needed)
    serial[0]  = 'K';
    serial[1]  = '1';
    serial[2]  = '0';
    serial[3]  = '0';
    serial[4]  = '0';
    serial[5]  = '0';
    serial[6]  = '0';
    serial[7]  = 'D';
    serial[8]  = 'Y';
    serial[9]  = '0';
    serial[10] = '0';
    serial[11] = '0';
    serial[12] = '0';
    serial[13] = '0';
    serial[14] = '0';
    serial[15] = '0';
    serial[16] = '0';
    serial[17] = '\0';
    return 0;
}

/* A pending process or module is retried by the process watcher. */
struct shellui_patch_progress {
    pid_t pid;
    uint64_t proc;
    unsigned attempts;
    unsigned kit_attempts;
    bool kit_device_info;
    bool kit_expiration;
    bool blocked;
};

static bool shellui_same_process(const struct shellui_patch_progress *progress) {
    return progress->proc && kernel_get_proc(progress->pid) == progress->proc;
}

static void shellui_progress_reset(struct shellui_patch_progress *progress,
                                   pid_t pid, uint64_t proc) {
    progress->pid = pid;
    progress->proc = proc;
    progress->attempts = 0;
    progress->kit_attempts = 0;
    progress->blocked = false;
    bool is_kit = sceKernelIsTestKit() || sceKernelIsDevKit();
    progress->kit_device_info = is_kit &&
        !if_exists("/data/.kstuff_disable_shellui_device_info_redact_patch");
    progress->kit_expiration = is_kit &&
        !if_exists("/data/.kstuff_disable_shellui_kit_expiration_patch");
}

static bool patch_shellui(struct shellui_patch_progress *progress) {
    static const uint8_t trophy_stub[] = {
        0xC6, 0x07, 0x00,   // mov byte ptr [rdi], 0
        0x31, 0xC0,         // xor eax, eax
        0xC3                // ret
    };
    const struct {
        bool enabled;
        const char *nid;
        const void *code;
        size_t size;
        bool needs_syscall;
    } hooks[] = {
        {progress->kit_device_info, "X86Q0qQJ1m0", /* __sys_netgetiflist */
         HOOK_START(libkernel___sys_netgetiflist_hook),
         HOOK_SIZE(libkernel___sys_netgetiflist_hook), true},
        {progress->kit_device_info, "PgGve9EvhPE", /* sceKernelGetHwSerialNumber */
         HOOK_START(libkernel_sceKernelGetHwSerialNumber_hook),
         HOOK_SIZE(libkernel_sceKernelGetHwSerialNumber_hook), false},
        {progress->kit_expiration, "PfccT7qURYE", /* ioctl */
         HOOK_START(libkernel_ioctl_hook),
         HOOK_SIZE(libkernel_ioctl_hook), true},
    };
    uint64_t hook_addresses[sizeof(hooks) / sizeof(hooks[0])] = {0};
    struct {
        const char *module;
        const char *nid;
        const char *label;
        uint64_t address;
    } trophies[] = {
        {"libSceNpTrophy.sprx", "-qjm2fFE64M", /* sceNpTrophySystemIsServerAvailable */
         "sceNpTrophySystemIsServerAvailable", 0},
        {"libSceNpTrophy2.sprx", "7xSkVM0yhV0", /* sceNpTrophy2SystemIsServerAvailable */
         "sceNpTrophy2SystemIsServerAvailable", 0},
    };
    uint64_t syscall_gadget = 0;
    const char *pending = NULL;
    int pid = progress->pid;

    if (progress->blocked)
        return false;
    if (!shellui_same_process(progress)) {
        pending = "ShellUI process";
        goto retry;
    }

    /* Resolve everything before modifying the process. */
    for (size_t i = 0; i < sizeof(trophies) / sizeof(trophies[0]); ++i) {
        uint32_t handle;
        if (kernel_dynlib_handle(pid, trophies[i].module, &handle)) {
            pending = trophies[i].module;
            goto retry;
        }
        trophies[i].address = kernel_dynlib_resolve(pid, handle,
                                                   trophies[i].nid);
        if (trophies[i].address < 0x10000 ||
            trophies[i].address >= 0x0000800000000000ull) {
            pending = trophies[i].label;
            goto retry;
        }
    }
    for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); ++i) {
        if (!hooks[i].enabled)
            continue;
        hook_addresses[i] = kernel_dynlib_resolve(pid, 0x2001, hooks[i].nid);
        if (hook_addresses[i] < 0x10000 ||
            hook_addresses[i] >= 0x0000800000000000ull) {
            pending = "kit function";
            goto retry;
        }
    }
    if (progress->kit_device_info || progress->kit_expiration) {
        uint64_t getpid_address = kernel_dynlib_resolve(pid, 0x2001,
                                                        LIBKERNEL_GETPID_NID);
        uint8_t actual_stub[sizeof(libkernel_getpid_stub)];
        syscall_gadget = libkernel_getpid_trampoline_address(getpid_address);
        if (!syscall_gadget ||
            mdbg_copyout(pid, getpid_address, actual_stub,
                         sizeof(actual_stub)) ||
            !libkernel_getpid_stub_matches(actual_stub)) {
            pending = "libkernel syscall stub";
            goto retry;
        }
    }
    if (!shellui_same_process(progress)) {
        pending = "ShellUI process";
        goto retry;
    }

    if (progress->kit_device_info || progress->kit_expiration) {
        unsigned attempt = progress->kit_attempts++;
        if (attempt >= 5 && attempt % 5) {
            pending = "kit retry";
            goto retry;
        }
        for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); ++i) {
            if (!hooks[i].enabled)
                continue;
            if (!shellui_same_process(progress)) {
                pending = "ShellUI process";
                goto retry;
            }
            int result = replace_function(pid, hook_addresses[i], hooks[i].nid,
                                          hooks[i].code, hooks[i].size,
                                          hooks[i].needs_syscall ? syscall_gadget : 0);
            if (result == -2) {
                progress->blocked = true;
                return false;
            }
            if (result) {
                pending = "kit hook";
                goto retry;
            }
        }
        progress->kit_attempts = 0;
    }

    if (!shellui_same_process(progress)) {
        pending = "ShellUI process";
        goto retry;
    }
    // make Sce.Vsh.Np.TrophyAccessor.Utils::IsOnlineModeAvailable always return false
    for (size_t i = 0; i < sizeof(trophies) / sizeof(trophies[0]); ++i) {
        if (userland_copyin(pid, trophy_stub, trophies[i].address,
                            sizeof(trophy_stub))) {
            pending = trophies[i].label;
            goto retry;
        }
    }
    LOG_PRINTF("Successfully patched SceShellUI (pid %d)\n", pid);
    return true;

retry:
    if (++progress->attempts == 5 || progress->attempts % 30 == 0)
        LOG_PRINTF("ShellUI pid %d patch pending: %s\n", pid, pending);
    return false;
}

/* ---------- find_pid (new version kept) ---------- */

static pid_t find_pid(const char *name) {
    int mib[4] = {1, 14, 8, 0};
    pid_t mypid = getpid();
    pid_t pid = PID_NOT_FOUND;
    size_t buf_size;
    uint8_t *buf;

    if (sysctl(mib, 4, 0, &buf_size, 0, 0)) {
        LOG_PERROR("sysctl");
        return PID_LOOKUP_ERROR;
    }

    if (!(buf = malloc(buf_size))) {
        LOG_PERROR("malloc");
        return PID_LOOKUP_ERROR;
    }

    if (sysctl(mib, 4, buf, &buf_size, 0, 0)) {
        LOG_PERROR("sysctl");
        free(buf);
        return PID_LOOKUP_ERROR;
    }

    const size_t name_len = strlen(name);
    for (size_t offset = 0; offset < buf_size;) {
        int entry_size;
        if (buf_size - offset < sizeof(entry_size)) {
            pid = PID_LOOKUP_ERROR;
            break;
        }
        memcpy(&entry_size, buf + offset, sizeof(entry_size));
        if (entry_size < 447 + TDNAMLEN + 1 ||
            (size_t)entry_size > buf_size - offset) {
            pid = PID_LOOKUP_ERROR;
            break;
        }

        uint8_t *entry = buf + offset;
        pid_t entry_pid;
        memcpy(&entry_pid, entry + 72, sizeof(entry_pid));
        const char *entry_name = (const char *)entry + 447;
        if (name_len < TDNAMLEN + 1 &&
            strnlen(entry_name, TDNAMLEN + 1) == name_len &&
            memcmp(name, entry_name, name_len) == 0 &&
            entry_pid != mypid) {
            pid = entry_pid;
        }
        offset += (size_t)entry_size;
    }

    free(buf);
    return pid;
}

typedef struct app_info {
    uint32_t app_id;
    uint64_t unknown1;
    char title_id[14];
    char unknown2[0x3c];
} app_info_t;

int sceKernelGetAppInfo(pid_t pid, app_info_t *info);

static bool patch_new_shellui(pid_t pid, pid_t *patched_pid,
                              struct shellui_patch_progress *progress) {
    if (pid <= 0)
        return false;
    uint64_t proc = kernel_get_proc(pid);
    if (!proc)
        return false;
    if (progress->pid != pid || progress->proc != proc) {
        shellui_progress_reset(progress, pid, proc);
        *patched_pid = PID_NOT_FOUND;
        LOG_PRINTF("Patching shellui instance (pid %d)...\n", pid);
    }
    if (pid == *patched_pid)
        return true;
    if (!patch_shellui(progress))
        return false;
    *patched_pid = pid;
    return true;
}

static void *shellui_patch_thread(void *arg) {
    pid_t patched_pid = -1;
    struct shellui_patch_progress progress = {.pid = PID_NOT_FOUND};
    pid_t syscore_pid = -1;
    int retry_checks = 0;
    bool retry_until_patched = false;
    int kq = -1;

    while (1) {
        if (kq < 0) {
            kq = kqueue();
            if (kq < 0) {
                LOG_PERROR("kqueue");
                sleep(1);
                continue;
            }
        }

        if (syscore_pid < 0) {
            syscore_pid = find_pid("SceSysCore.elf");
            if (syscore_pid < 0) {
                pid_t shellui_pid = find_pid("SceShellUI");
                if (shellui_pid > 0) {
                    retry_until_patched = !patch_new_shellui(shellui_pid, &patched_pid, &progress);
                    retry_checks = 0;
                }
                sleep(1);
                continue;
            }

            struct kevent kev;
            EV_SET(&kev, syscore_pid, EVFILT_PROC, EV_ADD | EV_ENABLE | EV_CLEAR,
                   NOTE_FORK | NOTE_EXEC | NOTE_TRACK | NOTE_EXIT, 0, NULL);
            if (kevent(kq, &kev, 1, NULL, 0, NULL) < 0) {
                LOG_PERROR("kevent register SceSysCore");
                close(kq);
                kq = -1;
                syscore_pid = -1;
                sleep(1);
                continue;
            }

            pid_t shellui_pid = find_pid("SceShellUI");
            if (shellui_pid > 0) {
                retry_until_patched = !patch_new_shellui(shellui_pid, &patched_pid, &progress);
                retry_checks = 0;
            } else if (shellui_pid == PID_LOOKUP_ERROR) {
                retry_until_patched = true;
                retry_checks = 0;
            }
        }

        struct kevent event;
        struct timespec timeout = {1, 0};
        int nev = kevent(kq, NULL, 0, &event, 1,
                         (retry_until_patched || retry_checks > 0) ? &timeout : NULL);
        if (nev < 0) {
            if (errno == EINTR)
                continue;
            LOG_PERROR("kevent wait for SceShellUI");
            close(kq);
            kq = -1;
            syscore_pid = -1;
            sleep(1);
            continue;
        }

        if (nev == 0) {
            pid_t shellui_pid = find_pid("SceShellUI");
            if (shellui_pid == PID_LOOKUP_ERROR) {
                retry_until_patched = true;
                retry_checks = 0;
            } else if (shellui_pid > 0) {
                retry_until_patched = !patch_new_shellui(shellui_pid, &patched_pid, &progress);
                retry_checks = 0;
            } else {
                if (retry_checks > 0)
                    --retry_checks;
            }
            continue;
        }

        if (event.flags & EV_ERROR) {
            errno = (int)event.data;
            LOG_PERROR("SceSysCore process watch failed");
            close(kq);
            kq = -1;
            syscore_pid = -1;
            sleep(1);
            continue;
        }

        if (event.ident == (uintptr_t)syscore_pid && (event.fflags & NOTE_EXIT)) {
            close(kq);
            kq = -1;
            syscore_pid = -1;
            patched_pid = -1;
            progress.pid = PID_NOT_FOUND;
            retry_checks = 0;
            retry_until_patched = false;
            continue;
        }

        if (event.fflags & NOTE_TRACKERR) {
            LOG_PUTS("Failed to track a SceSysCore child; re-registering");
            close(kq);
            kq = -1;
            syscore_pid = -1;
            continue;
        }

        if (!(event.fflags & NOTE_EXEC))
            continue;

        pid_t new_pid = event.ident;
        app_info_t appinfo;
        if (sceKernelGetAppInfo(new_pid, &appinfo)) {
            LOG_PERROR("sceKernelGetAppInfo");
            retry_checks = SHELLUI_EVENT_RETRY_CHECKS;
            retry_until_patched = false;
            continue;
        }
        if (strncmp(appinfo.title_id, "NPXS40087", sizeof(appinfo.title_id)) == 0) {
            if (new_pid == patched_pid)
                progress.pid = PID_NOT_FOUND;
            retry_until_patched = !patch_new_shellui(new_pid, &patched_pid, &progress);
            retry_checks = 0;
        } else if (appinfo.title_id[0] == '\0') {
            retry_checks = SHELLUI_EVENT_RETRY_CHECKS;
            retry_until_patched = false;
        }
    }

    __builtin_unreachable();
}

int start_shellui_patch_thread() {
    pthread_t thread;
    int ret = pthread_create(&thread, NULL, shellui_patch_thread, NULL);
    if (ret != 0) {
        errno = ret;
        LOG_PERROR("pthread_create");
        return -1;
    }

    pthread_detach(thread);
    return 0;
}
