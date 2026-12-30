#include <sys/types.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/syscall.h>
#include <signal.h>
#include <stdint.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/stat.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>
#include "r0gdb.h"
#include "diag.h"
#include "offsets.h"
#include "libkernel_getpid.h"
#include "structs.h"
#include "shared_area.h"
#include "../../include/utils.h"
#include "../../include/shellcore-imports.h"
#include "../../include/fpkg-resume.h"
#include "../../include/fpkg-control.h"
#include "../../include/fpkg-firmware-profile.h"

#include <ps5/kernel.h>
#include <ps5/klog.h>

__attribute__((noreturn)) void die(int line)
{
    klog_printf("kstuff-ng: DIAG die() at core_main.c line %d\n", line);
    notify("problem encountered on core_main.c line %d", line);
    r0gdb_cleanup();
    asm volatile("ud2");
    __builtin_unreachable();
}

#define die() die(__LINE__)

void load_stamp(const char* phase)
{
#if !KSTUFF_DIAG_SLOW
    if(!r0gdb_rop_mode())
        return;
#endif
    static uint64_t first_ms, last_ms;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    uint64_t ms = (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
    if(!first_ms)
        first_ms = last_ms = ms;
    LOAD_LOG("kstuff-ng: LOAD t=%lums (+%lums) %s\n",
             (unsigned long)(ms - first_ms), (unsigned long)(ms - last_ms), phase);
    last_ms = ms;
}

extern uint64_t kdata_base;

void kmemcpy(void* dst, const void* src, size_t sz);

static void kpoke64(void* dst, uint64_t src)
{
    kmemcpy(dst, &src, 8);
}

enum { KZERO_CHUNK_SIZE = 1 << 16 };

static void* get_zero_chunk(void)
{
    static char* zero_chunk;
    if(!zero_chunk)
    {
        zero_chunk = mmap(0, KZERO_CHUNK_SIZE, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
        if(zero_chunk == MAP_FAILED)
            die();
        if(mlock(zero_chunk, KZERO_CHUNK_SIZE))
            die();
    }
    return zero_chunk;
}

static void kmemzero(void* dst, size_t sz)
{
    const char* zero_chunk = get_zero_chunk();
    while(sz)
    {
        size_t chunk = sz;
        if(chunk > KZERO_CHUNK_SIZE)
            chunk = KZERO_CHUNK_SIZE;
        kmemcpy(dst, zero_chunk, chunk);
        dst = (char*)dst + chunk;
        sz -= chunk;
    }
}

static void copyin_chunks_or_die(uint64_t dst, const void* src,
                                 size_t size, size_t chunk_size)
{
    const char* bytes = src;
    while(size)
    {
        size_t chunk = size < chunk_size ? size : chunk_size;
        if(copyin(dst, bytes, chunk) != (ssize_t)chunk)
            die();
        dst += chunk;
        bytes += chunk;
        size -= chunk;
    }
}

static void copyin_page_or_die(uint64_t dst, const uint64_t page[512])
{
    if(copyin(dst, page, 4096) != 4096)
        die();
}

#define kmalloc my_kmalloc

// Unified UELF images can exceed a single 4 MiB block mid-install, so refill in 1 MiB chunks.
static uint64_t mem_blocks[32];
enum { KMALLOC_CHUNK_SIZE = 1 << 20 };
enum { KMALLOC_SLOTS = sizeof(mem_blocks) / sizeof(mem_blocks[0]) };
// On 14.xx no-TF, once the KELF #GP hook owns TSS IST3, r0gdb's int9 gate (also IST3) can no longer run kernel calls, so the pool can't grow.
static int kmalloc_pool_frozen;

static size_t align_up(size_t value, size_t alignment)
{
    return (value + alignment - 1) & ~(alignment - 1);
}

static void kmalloc_add_block(size_t min_size)
{
    if(kmalloc_pool_frozen)
    {
        klog_printf("kstuff-ng: DIAG KB pool exhausted after IST3 handover (need 0x%lx)\n", (unsigned long)min_size);
        die();
    }
    size_t block_size = align_up(min_size, 4096);
    if(block_size < KMALLOC_CHUNK_SIZE)
        block_size = KMALLOC_CHUNK_SIZE;
    for(int i = 0; i < KMALLOC_SLOTS; i += 2)
    {
        if(mem_blocks[i] || mem_blocks[i+1])
            continue;
        if(r0gdb_rop_mode())
        {
            klog_printf("kstuff-ng: DIAG KB add slot=%d size=0x%lx\n", i / 2, (unsigned long)block_size); diag_settle(60000);
        }
        /* The kernel allocator uses M_NOWAIT. Do not spin forever if memory
         * pressure prevents this pool from being allocated. */
        for(int attempt = 0; attempt < 32 && !mem_blocks[i]; attempt++)
        {
            mem_blocks[i] = r0gdb_kmalloc(block_size);
            if(!mem_blocks[i])
                usleep(1000);
        }
        if(!mem_blocks[i])
            die();
        mem_blocks[i+1] = mem_blocks[i] + block_size;
        if(r0gdb_rop_mode())
        {
            klog_printf("kstuff-ng: DIAG KB slot=%d -> 0x%lx\n", i / 2, (unsigned long)mem_blocks[i]); diag_settle(60000);
        }
        return;
    }
    die();
}

static void* kmalloc(size_t sz)
{
    sz = align_up(sz, 16);
    for(int i = 0; i < KMALLOC_SLOTS; i += 2)
    {
        if(mem_blocks[i] + sz <= mem_blocks[i+1])
        {
            uint64_t ans = mem_blocks[i];
            mem_blocks[i] += sz;
            return (void*)ans;
        }
    }
    kmalloc_add_block(sz);
    for(int i = 0; i < KMALLOC_SLOTS; i += 2)
    {
        if(mem_blocks[i] + sz <= mem_blocks[i+1])
        {
            uint64_t ans = mem_blocks[i];
            mem_blocks[i] += sz;
            return (void*)ans;
        }
    }
    die();
    return 0;
}

#define NCPUS 16
#define IDT (offsets.idt)
/*
 * TODO(FW_PORT): verify GDT/TSS array stride, CPU count, PCPU stride, and the
 * IST slot offsets on the new firmware.  Derive them from the per-CPU setup
 * code and confirm all populated entries, rather than extending the >= 7.00
 * assumption from one sample.
 */
#define GDT(i) (offsets.gdt_array+0x68*(i))
#define TSS(i) (offsets.tss_array+0x68*(i))
#define PCPU(i, fwver) ((fwver >= 0x700) ? (offsets.pcpu_array+0x980*(i)) : (offsets.pcpu_array+0x900*(i)))

size_t virt2file(uint64_t* phdr, uint16_t phnum, uintptr_t addr)
{
    for(size_t i = 0; i < phnum; i++)
    {
        uint64_t* h = phdr + 7*i;
        if((uint32_t)h[0] != 1)
            continue;
        if(h[2] <= addr && h[2] + h[4] > addr)
            return addr + h[1] - h[2];
    }
    return -1;
}

void* load_kelf(void* ehdr, const char** symbols, uint64_t* values, void** base, void** entry, uint64_t mapped_kptr)
{
    uint64_t* phdr = (void*)((char*)ehdr + *(uint64_t*)((char*)ehdr + 32));
    uint16_t phnum = *(uint16_t*)((char*)ehdr + 56);
    uint64_t* dynamic = 0;
    size_t sz_dynamic = 0;
    uint64_t kernel_size = 0;
    for(size_t i = 0; i < phnum; i++)
    {
        uint64_t* h = phdr + 7*i;
        if((uint32_t)h[0] == 2)
        {
            dynamic = (void*)((char*)ehdr + h[1]);
            sz_dynamic = h[4];
        }
        else if((uint32_t)h[0] == 1)
        {
            uint64_t limit = h[2] + h[5];
            if(limit > kernel_size)
                kernel_size = limit;
        }
    }
    kernel_size = ((kernel_size + 4095) | 4095) - 4095;
    char* kptr = kmalloc(kernel_size+4096);
    kptr = (char*)((((uint64_t)kptr - 1) | 4095) + 1);
    if(!mapped_kptr)
        mapped_kptr = (uint64_t)kptr;
    base[0] = kptr;
    base[1] = kptr + kernel_size;
    for(size_t i = 0; i < phnum; i++)
    {
        uint64_t* h = phdr + 7*i;
        if((uint32_t)h[0] != 1)
            continue;
        kmemcpy(kptr+h[2], (char*)ehdr + h[1], h[4]);
        kmemzero(kptr+h[2]+h[4], h[5]-h[4]);
    }
    char* strtab = 0;
    uint64_t* symtab = 0;
    uint64_t* rela = 0;
    size_t relasz = 0;
    for(size_t i = 0; i < sz_dynamic / 16; i++)
    {
        uint64_t* kv = dynamic + 2*i;
        if(kv[0] == 5)
            strtab = (char*)ehdr + virt2file(phdr, phnum, kv[1]);
        else if(kv[0] == 6)
            symtab = (void*)((char*)ehdr + virt2file(phdr, phnum, kv[1]));
        else if(kv[0] == 7)
            rela = (void*)((char*)ehdr + virt2file(phdr, phnum, kv[1]));
        else if(kv[0] == 8)
            relasz = kv[1];
    }
    if(relasz && !rela)
        die();
    for(size_t i = 0; i < relasz / 24; i++)
    {
        uint64_t* oia = rela + 3*i;
        if((uint32_t)oia[1] == 1 || (uint32_t)oia[1] == 6)
        {
            if(!symtab || !strtab)
                die();
            uint64_t* sym = symtab + 3 * (oia[1] >> 32);
            const char* name = strtab + (uint32_t)sym[0];
            uint64_t value = sym[1];
            if(!value)
            {
                int found = 0;
                for(size_t i = 0; symbols[i]; i++)
                    if(!strcmp(symbols[i], name))
                    {
                        sym[1] = value = values[i];
                        found = 1;
                        break;
                    }
                    else if(symbols[i][0] == '.' && !strcmp(symbols[i]+1, name))
                    {
                        value = values[i];
                        found = 1;
                        break;
                    }
                if(!found)
                    die();
            }
            if((uint32_t)oia[1] == 6 && oia[2])
                die();
            if(oia[0] + 8 > kernel_size)
                die();
            kpoke64(kptr+oia[0], oia[2]+value);
        }
        else if((uint32_t)oia[1] == 8)
        {
            if(oia[0] + 8 > kernel_size)
                die();
            kpoke64(kptr+oia[0], (uint64_t)(mapped_kptr+oia[2]));
        }
        else
            die();
    }
    *entry = kptr + *(uint64_t*)((char*)ehdr + 24);
    return kptr;
}

#include "../blob_embed.h"

asm(".section .text\nkekcall:\nmov 8(%rsp), %rax\njmp *p_kekcall(%rip)");

uint64_t kekcall(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t nr);

#define KEKCALL_GETPPID        0x000000027
#define KEKCALL_READ_DR        0x100000027
#define KEKCALL_WRITE_DR       0x200000027
#define KEKCALL_RDMSR          0x300000027
#define KEKCALL_REMOTE_SYSCALL 0x500000027
#define KEKCALL_CHECK          0xffffffff00000027

void* p_kekcall;

void sdk_dynlib_init(void);

uint64_t get_dmap_base(void)
{
    uint64_t ptrs[2];
    copyout(ptrs, offsets.kernel_pmap_store+32, sizeof(ptrs));
    return ptrs[0] - ptrs[1];
}

uint64_t virt2phys(uintptr_t addr, uint64_t* phys_limit, uint64_t dmap, uint64_t pml)
{
    if (!dmap) dmap = get_dmap_base();
    if (!pml) pml = r0gdb_read_cr3();
    for(int i = 39; i >= 12; i -= 9)
    {
        uint64_t inner_pml;
        copyout(&inner_pml, dmap+pml+((addr & (0x1ffull << i)) >> (i - 3)), 8);
        if(!(inner_pml & 1)) //not present
            return -1;
        if((inner_pml & 128) || i == 12) //hugepage
        {
            inner_pml &= (1ull << 52) - (1ull << i);
            inner_pml |= addr & ((1ull << i) - 1);
            if (phys_limit) *phys_limit = (inner_pml | ((1ull << i) - 1)) + 1;
            return inner_pml;
        }
        inner_pml &= (1ull << 52) - (1ull << 12);
        pml = inner_pml;
    }
    return UINT64_MAX;
}

static uint64_t virt2phys_or_die(uintptr_t addr, uint64_t* phys_limit, uint64_t dmap, uint64_t pml)
{
    uint64_t phys = virt2phys(addr, phys_limit, dmap, pml);
    if(phys == (uint64_t)-1)
        die();
    return phys;
}

static void build_uelf_pml1(uint64_t pml1[512], uint64_t user_start,
                            uint64_t user_end, uint64_t dmap, uint64_t cr3)
{
    uint64_t phys = 0;
    uint64_t phys_end = 0;
    uint64_t vaddr = user_start;
    for(uint64_t i = 0; vaddr < user_end; i++, vaddr += 4096)
    {
        if(phys >= phys_end)
            phys = virt2phys_or_die(vaddr, &phys_end, dmap, cr3);
        pml1[i] = phys | 7;
        phys += 4096;
    }
}

int get_proc_cr3(uint64_t pid, uint64_t* cr3, uint64_t* dmap_base)
{
    uint64_t proc = kernel_get_proc(pid);
    if(proc == 0)
        return -1;
    uint64_t vmspace = kread8(proc + 0x200);
    /*
     * TODO(FW_PORT): verify vmspace->vm_pmap for the new firmware from the
     * kernel's vmspace/pmap accessors.  Add a new explicit range (or move this
     * into the offset table) if it is neither 0x2e0 nor 0x2e8.
     */
    uint32_t fwver = r0gdb_get_fw_version() >> 16;
    uint32_t vmspace_pmap_offset = fwver <= 0x102 ? 0x2C0
                                  : fwver >= 0x600 ? 0x2E8
                                  : 0x2E0;
    uint64_t ptrs[2] = {0};
    copyout(ptrs, vmspace + vmspace_pmap_offset + 32, sizeof(ptrs));
    if (cr3) *cr3 = ptrs[1];
    if (dmap_base) *dmap_base = ptrs[0] - ptrs[1];
    return 0;
}

int phys_copyin(uint64_t vaddr, const void* src, uint64_t sz, uint64_t dmap, uint64_t pml)
{
    const char* p_src = src;
    uint64_t phys, phys_end;
    while(sz)
    {
        phys = virt2phys(vaddr, &phys_end, dmap, pml);
        if(phys == UINT64_MAX)
            return -1;
        size_t chk = phys_end - phys;
        if(sz < chk)
            chk = sz;
        ssize_t copied = copyin(dmap + phys, p_src, chk);
        if(copied < 0 || (size_t)copied != chk)
            return -1;
        vaddr += chk;
        p_src += chk;
        sz -= chk;
    }
    return 0;
}

static int phys_copyout(void* dst, uint64_t vaddr, uint64_t sz,
                        uint64_t dmap, uint64_t pml)
{
    char* p_dst = dst;
    uint64_t phys, phys_end;
    while(sz)
    {
        phys = virt2phys(vaddr, &phys_end, dmap, pml);
        if(phys == UINT64_MAX)
            return -1;
        size_t chk = phys_end - phys;
        if(sz < chk)
            chk = sz;
        ssize_t copied = copyout(p_dst, dmap + phys, chk);
        if(copied < 0 || (size_t)copied != chk)
            return -1;
        vaddr += chk;
        p_dst += chk;
        sz -= chk;
    }
    return 0;
}

uint64_t find_empty_pml4_index(int idx)
{
    uint64_t dmap = get_dmap_base();
    uint64_t cr3 = r0gdb_read_cr3();
    uint64_t pml4[512];
    copyout(pml4, dmap+cr3, 4096);
    for(int i = 256; i < 512; i++)
        if(!pml4[i] && !idx--)
            return i;
    return UINT64_MAX;
}

enum { UELF_SHARED_AREA_OFFSET = 0x1f0000 };

/*
 * shared_area grew beyond one page when FPKG staging was added. Kernel malloc
 * provides contiguous virtual space, not necessarily contiguous physical
 * pages, so translating only its first byte and adding offsets can corrupt an
 * unrelated page. Map every backing page explicitly into each uelf CR3.
 */
static void build_uelf_shared_area_mapping(uint64_t pml1[512],
                                           uint64_t kernel_address,
                                           uint64_t user_address,
                                           uint64_t uelf_virt_base,
                                           uint64_t dmap,
                                           uint64_t cr3)
{
    if((kernel_address & 4095) || (user_address & 4095)
    || (SHARED_AREA_SIZE & 4095)
    || user_address < uelf_virt_base
    || user_address + SHARED_AREA_SIZE < user_address
    || user_address + SHARED_AREA_SIZE > uelf_virt_base + 0x200000)
        die();

    uint64_t pte = (user_address - uelf_virt_base) >> 12;
    for(uint64_t offset = 0; offset < SHARED_AREA_SIZE; offset += 4096)
    {
        uint64_t phys = virt2phys_or_die(kernel_address + offset, 0,
                                        dmap, cr3);
        pml1[pte + offset / 4096] = phys | 7;
    }
}

void build_uelf_cr3(uint64_t uelf_cr3, void* uelf_base[2],
                    uint64_t uelf_virt_base, uint64_t dmap_virt_base,
                    uint64_t shared_area_kernel,
                    uint64_t shared_area_user,
                    uint64_t dmap, uint64_t cr3)
{
    enum
    {
        X86_PG_V = 1,
        X86_PG_RW = 2,
        X86_PG_U = 4,
        X86_PG_PS = 1 << 7,
    };
    const uint64_t user_page = X86_PG_V | X86_PG_RW | X86_PG_U;
    const uint64_t user_large_page = user_page | X86_PG_PS;
    uint64_t user_start = (uint64_t)uelf_base[0];
    uint64_t user_end = (uint64_t)uelf_base[1];
    if((uelf_virt_base & 0x1fffff)
    || (dmap_virt_base & ((1ull << 39) - 1))
    || user_end - user_start > UELF_SHARED_AREA_OFFSET)
        die();
    uint64_t page[512] = {0};
    uint64_t pml4_virt = uelf_cr3;
    /* Read the current kernel mappings on every build. The kernel CR3 and
     * shared-area backing pages must not be cached across invocations. */
    if(copyout(page + 256, dmap + cr3 + 2048, 2048) != 2048)
        die();
    uint64_t pml3_virt = uelf_cr3 + 4096;
    uint64_t pml3_dmap = uelf_cr3 + 16384; //user-accessible direct mapping of physical memory
    page[(uelf_virt_base >> 39) & 511] =
        virt2phys_or_die(pml3_virt, 0, dmap, cr3) | user_page;
    page[(dmap_virt_base >> 39) & 511] =
        virt2phys_or_die(pml3_dmap, 0, dmap, cr3) | user_page;
    copyin_page_or_die(pml4_virt, page);

    memset(page, 0, sizeof(page));
    uint64_t pml2_virt = uelf_cr3 + 8192;
    page[(uelf_virt_base >> 30) & 511] =
        virt2phys_or_die(pml2_virt, 0, dmap, cr3) | user_page;
    copyin_page_or_die(pml3_virt, page);

    memset(page, 0, sizeof(page));
    uint64_t pml1_virt = uelf_cr3 + 12288;
    page[(uelf_virt_base >> 21) & 511] =
        virt2phys_or_die(pml1_virt, 0, dmap, cr3) | user_page;
    copyin_page_or_die(pml2_virt, page);

    memset(page, 0, sizeof(page));
    build_uelf_pml1(page, user_start, user_end, dmap, cr3);
    build_uelf_shared_area_mapping(page, shared_area_kernel,
                                   shared_area_user, uelf_virt_base,
                                   dmap, cr3);
    copyin_page_or_die(pml1_virt, page);

    for(uint64_t i = 0; i < 512; i++)
        page[i] = (i << 30) | user_large_page;
    copyin_page_or_die(pml3_dmap, page);
}

int find_proc(const char* name)
{
    for(int pid = 1; pid < 1024; pid++)
    {
        size_t sz = 1096;
        int key[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
        char buf[1097] = {0};
        if(sysctl(key, 4, buf, &sz, 0, 0) != 0 || sz <= 447)
            continue;
        buf[sz < sizeof(buf) ? sz : sizeof(buf) - 1] = '\0';
        if(!strcmp(buf + 447, name))
            return pid;
    }
    return -1;
}

// Kernel address of the UELF shared area, for main.c's probe relay on 14.xx.
uint64_t kstuff_shared_area_kernel;

static uint64_t remote_syscall(int pid, int nr,
                               uint64_t arg0, uint64_t arg1,
                               uint64_t arg2, uint64_t arg3,
                               uint64_t arg4, uint64_t arg5)
{
    uint64_t args[6] = {arg0, arg1, arg2, arg3, arg4, arg5};
    uint64_t ret = kekcall(pid, nr, (uint64_t)args, 0, 0, 0, KEKCALL_REMOTE_SYSCALL);
    if(nr == SYS_mprotect && ret && r0gdb_rop_mode())
        LOAD_LOG("kstuff-ng: DIAG MP remote mprotect pid=%d addr=0x%lx prot=%d -> %ld\n",
            pid, (unsigned long)arg0, (int)arg2, (long)ret);
    return ret;
}

#define SYS_mlock 203
#define SYS_mdbg_call 573
#define SYS_dynlib_get_info_ex 608
#define SYS_dynlib_load_prx 594
#define SYS_get_self_auth_info 607
#define SYS_get_sdk_compiled_version 647
#define SYS_get_fpkg_sdk_compiled_version 713

struct module_segment
{
    uint64_t addr;
    uint32_t size;
    uint32_t flags;
};

struct module_info_ex
{
    size_t st_size;
    char name[256];
    int id;
    uint32_t tls_index;
    uint64_t tls_init_addr;
    uint32_t tls_init_size;
    uint32_t tls_size;
    uint32_t tls_offset;
    uint32_t tls_align;
    uint64_t init_proc_addr;
    uint64_t fini_proc_addr;
    uint64_t reserved1;
    uint64_t reserved2;
    uint64_t eh_frame_hdr_addr;
    uint64_t eh_frame_addr;
    uint32_t eh_frame_hdr_size;
    uint32_t eh_frame_size;
    struct module_segment segments[4];
    uint32_t segment_count;
    uint32_t ref_count;
};

struct shellcore_patch
{
    uint64_t offset;
    char* data;
    size_t sz;
    // Optional original bytes: a site not verified against that firmware's own dump is skipped unless they match.
    char* expected;
    size_t expected_sz;
};

/*
 * TODO(FW_PORT): add shellcore_patches/<major>_<minor>.h here after deriving
 * every patch from that exact SceShellCore build.  Patch offsets are relative
 * to the module image; verify original bytes and the retail/testkit/devkit
 * variants before enabling the firmware.
 */
#include "shellcore_patches/1_00.h"
#include "shellcore_patches/1_01.h"
#include "shellcore_patches/1_02.h"
#include "shellcore_patches/1_05.h"
#include "shellcore_patches/1_10.h"
#include "shellcore_patches/1_11.h"
#include "shellcore_patches/1_12.h"
#include "shellcore_patches/1_13.h"
#include "shellcore_patches/1_14.h"
#include "shellcore_patches/2_00.h"
#include "shellcore_patches/2_20.h"
#include "shellcore_patches/2_25.h"
#include "shellcore_patches/2_26.h"
#include "shellcore_patches/2_30.h"
#include "shellcore_patches/2_50.h"
#include "shellcore_patches/2_70.h"
#include "shellcore_patches/3_00.h"
#include "shellcore_patches/3_10.h"
#include "shellcore_patches/3_20.h"
#include "shellcore_patches/3_21.h"
#include "shellcore_patches/4_00.h"
#include "shellcore_patches/4_02.h"
#include "shellcore_patches/4_03.h"
#include "shellcore_patches/4_50.h"
#include "shellcore_patches/4_51.h"
#include "shellcore_patches/5_00.h"
#include "shellcore_patches/5_02.h"
#include "shellcore_patches/5_10.h"
#include "shellcore_patches/5_50.h"
#include "shellcore_patches/6_00.h"
#include "shellcore_patches/6_02.h"
#include "shellcore_patches/6_50.h"
#include "shellcore_patches/7_00.h"
#include "shellcore_patches/7_01.h"
#include "shellcore_patches/7_20.h"
#include "shellcore_patches/7_40.h"
#include "shellcore_patches/7_60.h"
#include "shellcore_patches/7_61.h"
#include "shellcore_patches/8_00.h"
#include "shellcore_patches/8_20.h"
#include "shellcore_patches/8_40.h"
#include "shellcore_patches/8_60.h"
#include "shellcore_patches/9_05.h"
#include "shellcore_patches/9_00.h"
#include "shellcore_patches/9_20.h"
#include "shellcore_patches/9_40.h"
#include "shellcore_patches/9_60.h"
#include "shellcore_patches/10_00.h"
#include "shellcore_patches/10_01.h"
#include "shellcore_patches/10_20.h"
#include "shellcore_patches/10_40.h"
#include "shellcore_patches/10_60.h"
#include "shellcore_patches/11_00.h"
#include "shellcore_patches/11_20.h"
#include "shellcore_patches/11_40.h"
#include "shellcore_patches/11_60.h"
#include "shellcore_patches/12_00.h"
#include "shellcore_patches/12_02.h"
#include "shellcore_patches/12_20.h"
#include "shellcore_patches/12_40.h"
#include "shellcore_patches/12_60.h"
#include "shellcore_patches/12_70.h"
#include "shellcore_patches/13_00.h"
#include "shellcore_patches/13_20.h"
#include "shellcore_patches/13_40.h"
#include "shellcore_patches/13_42.h"
#include "shellcore_patches/13_60.h"
#include "shellcore_patches/14_00.h"
#include "shellcore_patches/14_10.h"
#include "shellcore_patches/14_20.h"
#include "shellcore_patches/14_22.h"
#include "shellcore_patches/14_23.h"
#include "shellcore_patches/14_40.h"
#include "shellcore_patches/14_42.h"

extern char _start[];

static void relocate_shellcore_patches(struct shellcore_patch* patches, size_t n_patches)
{
    static uint64_t start_nonreloc = (uint64_t)_start;
    uint64_t start = (uint64_t)_start;
    for(size_t i = 0; i < n_patches; i++)
    {
        patches[i].data += start - start_nonreloc;
        if(patches[i].expected)
            patches[i].expected += start - start_nonreloc;
    }
}

bool if_exists(const char *path) {
    struct stat buffer;
    return stat(path, &buffer) == 0;
}

bool sceKernelIsTestKit(void) {
    return if_exists("/system/priv/lib/libSceDeci5Ttyp.sprx");
}

bool sceKernelIsDevKit(void) {
    return if_exists("/system/priv/lib/libSceDeci5Dtracep.sprx");
}

enum kit_type {
    KIT_RETAIL,
    KIT_TESTKIT,
    KIT_DEVKIT
};

static enum kit_type get_kit_type(void) {
    if (sceKernelIsDevKit())   return KIT_DEVKIT;
    if (sceKernelIsTestKit())  return KIT_TESTKIT;
    return KIT_RETAIL;
}

extern const unsigned char fpkg_mount_blob_start[];
extern const unsigned char fpkg_mount_blob_end[];

#define SHELLCORE_FPKG_SYSCALL_PLACEHOLDER 0x4C43535953525050ull
#define SHELLCORE_FPKG_CLOSE_PLACEHOLDER   0x3145534F4C435250ull
#define SHELLCORE_FPKG_OPEN_PLACEHOLDER    0x314E45504F525050ull
#define SHELLCORE_FPKG_PREAD_PLACEHOLDER   0x3144414552525050ull
#define SHELLCORE_FPKG_MOUNT_PLACEHOLDER   0x31544E554D525050ull
#define SHELLCORE_GAME_MOUNT_PLACEHOLDER  0x31544E554D454D47ull
#define SHELLCORE_GAME_UMOUNT_PLACEHOLDER 0x31544D55454D4147ull
#define SHELLCORE_FPKG_UMOUNT_PLACEHOLDER  0x31544D5552505050ull
#define SHELLCORE_GAME_MOUNT_MARKER       0x314D47454B504746ull
#define SHELLCORE_GAME_UMOUNT_MARKER      0x315547454B504746ull
#define SHELLCORE_FPKG_UMOUNT_MARKER       0x315550504B504746ull
#define SHELLCORE_FPKG_WRAPPER_MAP_SIZE   0x4000
#define SHELLCORE_LOCKED_PAGE_CAP         128

static const char* shellcore_patch_failure;

static int shellcore_fpkg_fail(const char* reason)
{
    shellcore_patch_failure = reason;
    return -1;
}

struct shellcore_locked_pages
{
    uint64_t pages[SHELLCORE_LOCKED_PAGE_CAP];
    size_t count;
};

static int lock_shellcore_range(int pid, uint64_t address, uint64_t size,
                                struct shellcore_locked_pages* locked)
{
    if(!size || address + size - 1 < address)
        return -1;
    const uint64_t page_mask = SHELLCORE_FPKG_WRAPPER_MAP_SIZE - 1;
    uint64_t page = address & ~page_mask;
    uint64_t last = (address + size - 1) & ~page_mask;
    for(;; page += SHELLCORE_FPKG_WRAPPER_MAP_SIZE)
    {
        size_t i = 0;
        while(i < locked->count && locked->pages[i] != page)
            i++;
        if(i == locked->count)
        {
            if(locked->count == SHELLCORE_LOCKED_PAGE_CAP
            || remote_syscall(pid, SYS_mlock, page,
                              SHELLCORE_FPKG_WRAPPER_MAP_SIZE,
                              0, 0, 0, 0))
                return -1;
            locked->pages[locked->count++] = page;
        }
        if(page == last)
            break;
    }
    return 0;
}

static int replace_shellcore_blob_u64(unsigned char* blob, size_t blob_size,
                                      uint64_t placeholder, uint64_t value,
                                      size_t expected_count)
{
    size_t count = 0;
    for(size_t offset = 0; offset + sizeof(uint64_t) <= blob_size; offset++)
    {
        uint64_t current;
        memcpy(&current, blob + offset, sizeof(current));
        if(current != placeholder)
            continue;
        memcpy(blob + offset, &value, sizeof(value));
        count++;
    }
    return count == expected_count ? 0 : -1;
}

static int shellcore_bytes_equal(const unsigned char* lhs,
                                 const unsigned char* rhs, size_t size)
{
    for(size_t i = 0; i < size; i++)
        if(lhs[i] != rhs[i])
            return 0;
    return 1;
}

static int verify_shellcore_blob(uint64_t address, const unsigned char* blob,
                                 size_t size, uint64_t dmap, uint64_t cr3)
{
    unsigned char readback[0x400];
    for(size_t offset = 0; offset < size; offset += sizeof(readback))
    {
        size_t length = size - offset;
        if(length > sizeof(readback))
            length = sizeof(readback);
        if(phys_copyout(readback, address + offset, length, dmap, cr3)
        || !shellcore_bytes_equal(readback, blob + offset, length))
            return -1;
    }
    return 0;
}

extern intptr_t (*kstuff_dynlib_resolve)(int pid, uint32_t handle,
                                         const char* nid);
extern int (*kstuff_dynlib_handle)(int pid, const char* name,
                                   uint32_t* handle);
extern kstuff_shellcore_imports_fn kstuff_shellcore_imports;

static int find_shellcore_blob_entry(const unsigned char* blob,
                                     size_t blob_size, uint64_t marker,
                                     size_t* entry_offset)
{
    size_t count = 0;
    for(size_t offset = 0; offset + sizeof(marker) <= blob_size; offset++)
    {
        uint64_t current;
        memcpy(&current, blob + offset, sizeof(current));
        if(current != marker)
            continue;
        *entry_offset = offset + sizeof(marker);
        count++;
    }
    return count == 1 && *entry_offset < blob_size ? 0 : -1;
}

static int read_shellcore_import(int pid, uint64_t shellcore_base,
                                 uint64_t text_end, uint64_t got,
                                 uint64_t dmap, uint64_t cr3,
                                 struct shellcore_locked_pages* locked,
                                 uint64_t* target, uint64_t* lazy_plt)
{
    if(!got || lock_shellcore_range(pid, got, sizeof(*target), locked)
    || phys_copyout(target, got, sizeof(*target), dmap, cr3)
    || *target < 0x10000 || *target >= 0x0000800000000000ull)
        return -1;
    *lazy_plt = 0;
    if(*target >= shellcore_base + 6 && *target < text_end)
    {
        unsigned char plt[6];
        uint64_t plt_addr = *target - sizeof(plt);
        if(lock_shellcore_range(pid, plt_addr, sizeof(plt), locked)
        || phys_copyout(plt, plt_addr, sizeof(plt), dmap, cr3)
        || plt[0] != 0xff || plt[1] != 0x25)
            return -1;
        int32_t displacement;
        memcpy(&displacement, plt + 2, sizeof(displacement));
        if(*target + displacement != got)
            return -1;
        *lazy_plt = plt_addr;
    }
    return 0;
}

static int resolve_shellcore_syscall_trampoline(
    int pid, uint64_t dmap, uint64_t cr3,
    struct shellcore_locked_pages* locked, uint64_t* target)
{
    static const uint32_t libkernel_handles[] = {1, 0x2001};
    for(size_t i = 0; i < sizeof(libkernel_handles)
                           / sizeof(libkernel_handles[0]); i++)
    {
        uint64_t address = kstuff_dynlib_resolve(
            pid, libkernel_handles[i], LIBKERNEL_GETPID_NID);
        uintptr_t trampoline = libkernel_getpid_trampoline_address(address);
        if(!trampoline)
            continue;
        unsigned char code[sizeof(libkernel_getpid_stub)];
        if(phys_copyout(code, address, sizeof(code), dmap, cr3)
        && (lock_shellcore_range(pid, address, sizeof(code), locked)
            || phys_copyout(code, address, sizeof(code), dmap, cr3)))
            continue;
        if(libkernel_getpid_stub_matches(code))
        {
            *target = trampoline;
            return 0;
        }
    }
    return -1;
}

static int install_shellcore_fpkg_hook(
    int pid, uint64_t shellcore_base, uint64_t text_end,
    uint64_t dmap, uint64_t cr3,
    struct shellcore_locked_pages* locked)
{
    const size_t blob_size = (size_t)((uintptr_t)fpkg_mount_blob_end
                                    - (uintptr_t)fpkg_mount_blob_start);
    static unsigned char prepared_blob[SHELLCORE_FPKG_WRAPPER_MAP_SIZE];
    uint64_t helper_target[3] = {0};
    uint64_t api_got[4] = {0}, api_target[4] = {0};
    uint64_t import_got[SHELLCORE_IMPORT_COUNT];
    uint64_t api_original_got[4] = {0};
    uint64_t api_wrapper[4];
    uint32_t fs_handle = 0;
    int have_fs_handle = 0;
    size_t game_mount_entry = 0;
    size_t game_umount_entry = 0;
    size_t fpkg_umount_entry = 0;

    const size_t api_count = sizeof(api_got) / sizeof(api_got[0]);
    if(!blob_size || blob_size > sizeof(prepared_blob))
        return shellcore_fpkg_fail("fpkg scope: invalid wrapper blob size");

    uint32_t required_mask = SHELLCORE_IMPORT_BIT(SHELLCORE_IMPORT_MOUNT_GAME)
                           | SHELLCORE_IMPORT_BIT(SHELLCORE_IMPORT_UMOUNT_GAME)
                           | SHELLCORE_IMPORT_BIT(SHELLCORE_IMPORT_CLOSE)
                           | SHELLCORE_IMPORT_BIT(SHELLCORE_IMPORT_OPEN)
                           | SHELLCORE_IMPORT_BIT(SHELLCORE_IMPORT_PREAD)
                           | SHELLCORE_IMPORT_BIT(SHELLCORE_IMPORT_MOUNT_FPKG)
                           | SHELLCORE_IMPORT_BIT(SHELLCORE_IMPORT_UMOUNT_FPKG);
    if(kstuff_shellcore_imports(pid, shellcore_base, required_mask,
                                import_got))
        return shellcore_fpkg_fail("fpkg scope: ShellCore imports unavailable");
    for(size_t i = 0; i < 3; i++)
    {
        uint64_t lazy_plt;
        if(read_shellcore_import(pid, shellcore_base, text_end, import_got[i],
                                 dmap, cr3, locked, &helper_target[i],
                                 &lazy_plt))
            return shellcore_fpkg_fail("fpkg scope: helper import mismatch");
        if(lazy_plt)
            helper_target[i] = lazy_plt;
    }
    for(size_t i = 0; i < api_count; i++)
    {
        api_got[i] = import_got[SHELLCORE_IMPORT_MOUNT_GAME + i];
        uint64_t lazy_plt;
        if(read_shellcore_import(pid, shellcore_base, text_end, api_got[i],
                                 dmap, cr3, locked, &api_target[i],
                                 &lazy_plt))
            return shellcore_fpkg_fail(
                "fpkg scope: package API import mismatch");
        if(api_got[i] & (sizeof(api_got[i]) - 1))
            return shellcore_fpkg_fail("fpkg scope: unaligned API GOT slot");
        for(size_t previous = 0; previous < i; previous++)
            if(api_got[previous] == api_got[i])
                return shellcore_fpkg_fail("fpkg scope: duplicate API GOT slot");
        api_original_got[i] = api_target[i];
        if(lazy_plt)
        {
            if(!have_fs_handle)
            {
                if(kstuff_dynlib_handle(pid, "libSceFsInternalForVsh.prx",
                                         &fs_handle))
                    return shellcore_fpkg_fail(
                        "fpkg scope: package API module unavailable");
                have_fs_handle = 1;
            }
            uint64_t address = kstuff_dynlib_resolve(pid, fs_handle,
                shellcore_import_nids[SHELLCORE_IMPORT_MOUNT_GAME + i]);
            if(address < 0x10000 || address >= 0x0000800000000000ull)
                return shellcore_fpkg_fail(
                    "fpkg scope: package API export unavailable");
            api_target[i] = address;
        }
    }

    /* A validated libkernel syscall instruction is required; getpid@GOT may
     * still be lazy on any supported firmware. */
    uint64_t syscall_target;
    if(resolve_shellcore_syscall_trampoline(pid, dmap, cr3, locked,
                                            &syscall_target))
        return shellcore_fpkg_fail(
            "fpkg scope: libkernel syscall trampoline unavailable");

    memcpy(prepared_blob, fpkg_mount_blob_start, blob_size);
    if(replace_shellcore_blob_u64(prepared_blob, blob_size,
                                  SHELLCORE_FPKG_SYSCALL_PLACEHOLDER,
                                  syscall_target, 1)
    || replace_shellcore_blob_u64(prepared_blob, blob_size,
                                  SHELLCORE_FPKG_CLOSE_PLACEHOLDER,
                                  helper_target[0], 2)
    || replace_shellcore_blob_u64(prepared_blob, blob_size,
                                  SHELLCORE_FPKG_OPEN_PLACEHOLDER,
                                  helper_target[1], 1)
    || replace_shellcore_blob_u64(prepared_blob, blob_size,
                                  SHELLCORE_FPKG_PREAD_PLACEHOLDER,
                                  helper_target[2], 1)
    || replace_shellcore_blob_u64(prepared_blob, blob_size,
                                  SHELLCORE_FPKG_MOUNT_PLACEHOLDER,
                                  api_target[2], 1)
    || replace_shellcore_blob_u64(prepared_blob, blob_size,
                                  SHELLCORE_GAME_MOUNT_PLACEHOLDER,
                                  api_target[0], 1)
    || replace_shellcore_blob_u64(prepared_blob, blob_size,
                                  SHELLCORE_GAME_UMOUNT_PLACEHOLDER,
                                  api_target[1], 1)
    || replace_shellcore_blob_u64(prepared_blob, blob_size,
                                  SHELLCORE_FPKG_UMOUNT_PLACEHOLDER,
                                  api_target[3], 1)
    || find_shellcore_blob_entry(prepared_blob, blob_size,
                                 SHELLCORE_GAME_MOUNT_MARKER,
                                 &game_mount_entry)
    || find_shellcore_blob_entry(prepared_blob, blob_size,
                                 SHELLCORE_GAME_UMOUNT_MARKER,
                                 &game_umount_entry)
    || find_shellcore_blob_entry(prepared_blob, blob_size,
                                 SHELLCORE_FPKG_UMOUNT_MARKER,
                                 &fpkg_umount_entry))
        return shellcore_fpkg_fail("fpkg scope: wrapper placeholders mismatch");

    uint64_t wrapper_base = 0;
    for(int attempt = 0; attempt < 25; attempt++)
    {
        wrapper_base = remote_syscall(
            pid, SYS_mmap, 0, SHELLCORE_FPKG_WRAPPER_MAP_SIZE,
            PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON,
            (uint64_t)-1, 0);
        if(wrapper_base >= 0x10000 && wrapper_base < 0x0000800000000000ull)
            break;
        char mb[160];
        snprintf(mb, sizeof(mb),
                 "fpkg scope: wrapper mmap attempt %d ret=0x%lx",
                 attempt, (unsigned long)wrapper_base);
        klog_printf("kstuff-ng: %s\n", mb);
        usleep(20000);
    }
    if(wrapper_base < 0x10000 || wrapper_base >= 0x0000800000000000ull)
    {
        char mb[160];
        snprintf(mb, sizeof(mb),
                 "fpkg scope: wrapper mmap failed ret=0x%lx",
                 (unsigned long)wrapper_base);
        klog_printf("kstuff-ng: %s\n", mb);
        return shellcore_fpkg_fail("fpkg scope: wrapper mmap failed");
    }
    if(remote_syscall(pid, SYS_mlock, wrapper_base,
                      SHELLCORE_FPKG_WRAPPER_MAP_SIZE, 0, 0, 0, 0))
    {
        remote_syscall(pid, SYS_munmap, wrapper_base,
                       SHELLCORE_FPKG_WRAPPER_MAP_SIZE, 0, 0, 0, 0);
        return shellcore_fpkg_fail("fpkg scope: wrapper mlock failed");
    }
    if(phys_copyin(wrapper_base, prepared_blob, blob_size, dmap, cr3)
    || verify_shellcore_blob(wrapper_base, prepared_blob, blob_size,
                             dmap, cr3))
    {
        remote_syscall(pid, SYS_munmap, wrapper_base,
                       SHELLCORE_FPKG_WRAPPER_MAP_SIZE, 0, 0, 0, 0);
        return shellcore_fpkg_fail("fpkg scope: wrapper write verification failed");
    }
    if(remote_syscall(pid, SYS_mprotect, wrapper_base,
                      SHELLCORE_FPKG_WRAPPER_MAP_SIZE,
                      PROT_READ | PROT_EXEC, 0, 0, 0))
    {
        remote_syscall(pid, SYS_munmap, wrapper_base,
                       SHELLCORE_FPKG_WRAPPER_MAP_SIZE, 0, 0, 0, 0);
        return shellcore_fpkg_fail("fpkg scope: wrapper mprotect failed");
    }

    api_wrapper[0] = wrapper_base + game_mount_entry;
    api_wrapper[1] = wrapper_base + game_umount_entry;
    api_wrapper[2] = wrapper_base;
    api_wrapper[3] = wrapper_base + fpkg_umount_entry;
    size_t installed = 0;
    size_t touched = 0;
    for(; installed < api_count; installed++)
    {
        uint64_t current;
        if(phys_copyout(&current, api_got[installed], sizeof(current),
                        dmap, cr3)
        || current != api_original_got[installed])
            break;
        touched = installed + 1;
        if(phys_copyin(api_got[installed], &api_wrapper[installed],
                       sizeof(api_wrapper[installed]), dmap, cr3))
            break;
        if(phys_copyout(&current, api_got[installed], sizeof(current),
                        dmap, cr3)
        || current != api_wrapper[installed])
            break;
    }
    if(installed == api_count)
        for(size_t i = 0; i < api_count; i++)
        {
            uint64_t current;
            if(phys_copyout(&current, api_got[i], sizeof(current), dmap, cr3)
            || current != api_wrapper[i])
            {
                installed = i;
                break;
            }
        }
    if(installed != api_count)
    {
        int rollback_failed = 0;
        for(size_t i = 0; i < touched; i++)
        {
            uint64_t current = 0;
            if(phys_copyin(api_got[i], &api_original_got[i],
                           sizeof(api_original_got[i]), dmap, cr3)
            || phys_copyout(&current, api_got[i], sizeof(current), dmap, cr3)
            || current != api_original_got[i])
                rollback_failed = 1;
        }
        /* A thread may already be executing a wrapper even after its GOT
         * entry is restored. Keep the mapping once any entry was touched. */
        if(!touched && !rollback_failed)
            remote_syscall(pid, SYS_munmap, wrapper_base,
                           SHELLCORE_FPKG_WRAPPER_MAP_SIZE, 0, 0, 0, 0);
        return shellcore_fpkg_fail(
            rollback_failed ? "fpkg scope: API GOT rollback failed"
                            : "fpkg scope: API GOT install failed");
    }
    return 0;
}

#define SHELLCORE_RESUME_WRAPPER_MAP_SIZE 0x4000

extern const unsigned char fpkg_resume_blob_start[];
extern const unsigned char fpkg_resume_blob_end[];

static int install_shellcore_power_hooks(
    int pid, uint64_t base, uint64_t text_end,
    uint64_t dmap, uint64_t cr3,
    struct shellcore_locked_pages* locked)
{
    static const unsigned char original_prologue[] = {
        0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41,
        0x56, 0x41, 0x55, 0x41, 0x54, 0x53
    };
    static const unsigned char frame[] = {0x48, 0x83, 0xec, 0x38};
    static const uint64_t placeholders[] = {
        0x314e45504f564552ull, 0x31524c4346564552ull,
        0x3154455346564552ull, 0x3154494157564552ull,
        0x3145534f4c564552ull
    };
    const struct fpkg_firmware_profile* profile = fpkg_firmware_profile_for(
        r0gdb_get_fw_version() >> 16);
    if(!profile)
        return 0;
    uint32_t shell_site = profile->shell_site;
    uint32_t shell_call = profile->shell_call;
    uint32_t shell_suspend_call = profile->shell_suspend_call;
    enum kit_type kit = get_kit_type();
    if(kit != KIT_RETAIL)
    {
        static const struct {
            uint16_t firmware;
            enum kit_type kit;
            uint32_t site, call, suspend_call;
        } kit_profiles[] = {
#include "fpkg-kit-shellcore-profiles.inc"
        };
        size_t i;
        for(i = 0; i < sizeof(kit_profiles) / sizeof(kit_profiles[0]); i++)
            if(kit_profiles[i].firmware == profile->firmware &&
               kit_profiles[i].kit == kit)
            {
                shell_site = kit_profiles[i].site;
                shell_call = kit_profiles[i].call;
                shell_suspend_call = kit_profiles[i].suspend_call;
                break;
            }
        if(i == sizeof(kit_profiles) / sizeof(kit_profiles[0]))
            return 0;
    }
    const uint64_t site = base + shell_site;
    const uint64_t call_site = base + shell_call;
    const size_t blob_size = (size_t)((uintptr_t)fpkg_resume_blob_end
                                    - (uintptr_t)fpkg_resume_blob_start);
    unsigned char readback[sizeof(original_prologue)];
    unsigned char prepared_blob[1024];
    unsigned char jump[sizeof(original_prologue)];
    uint64_t suspend_original, suspend_target, suspend_lazy;
    size_t suspend_entry = 0;

    if(!blob_size || blob_size > sizeof(prepared_blob)
    || !kstuff_shellcore_imports)
        return shellcore_fpkg_fail("FPKG resume: invalid blob/resolver");
    if(text_end <= base || text_end - base < 17
    || shell_site > text_end - base - 17
    || shell_call > text_end - base - 8
    || shell_suspend_call > text_end - base - 9)
        return shellcore_fpkg_fail("FPKG power: callsites outside ShellCore text");
    if(lock_shellcore_range(pid, site,
                            sizeof(original_prologue) + sizeof(frame), locked)
    || phys_copyout(readback, site, sizeof(readback), dmap, cr3)
    || !shellcore_bytes_equal(readback, original_prologue,
                              sizeof(original_prologue)))
        return shellcore_fpkg_fail(
            "FPKG resume: forceResumeAllApps prologue mismatch");

    unsigned char verify[5];
    int32_t displacement;
    if(phys_copyout(verify, site + sizeof(original_prologue),
                    sizeof(frame), dmap, cr3)
    || !shellcore_bytes_equal(verify, frame, sizeof(frame))
    || lock_shellcore_range(pid, call_site, sizeof(verify) + 3, locked)
    || phys_copyout(verify, call_site, sizeof(verify), dmap, cr3))
        return shellcore_fpkg_fail(
            "FPKG resume: system-resume callsite mismatch");
    memcpy(&displacement, verify + 1, sizeof(displacement));
    if(verify[0] != 0xe8 ||
       call_site + sizeof(verify) + displacement != site)
        return shellcore_fpkg_fail(
            "FPKG resume: system-resume call target mismatch");
    if(phys_copyout(verify, call_site + 5, 3, dmap, cr3) ||
       verify[0] != 0x48 || verify[1] != 0x8d || verify[2] != 0x35)
        return shellcore_fpkg_fail(
            "FPKG resume: system-resume continuation mismatch");

    memcpy(prepared_blob, fpkg_resume_blob_start, blob_size);
    uint64_t got[SHELLCORE_IMPORT_COUNT];
    uint32_t mask = 0;
    for(size_t i = SHELLCORE_IMPORT_EVF_OPEN;
        i <= SHELLCORE_IMPORT_EVF_CLOSE; i++)
        mask |= SHELLCORE_IMPORT_BIT(i);
    mask |= SHELLCORE_IMPORT_BIT(SHELLCORE_IMPORT_SYSTEM_SUSPEND);
    if(kstuff_shellcore_imports(pid, base, mask, got))
        return shellcore_fpkg_fail(
            "FPKG resume: event flag imports unavailable");
    for(size_t i = 0; i < sizeof(placeholders)
                           / sizeof(placeholders[0]); i++)
    {
        uint64_t target, lazy;
        if(read_shellcore_import(pid, base, text_end,
                                 got[SHELLCORE_IMPORT_EVF_OPEN + i],
                                 dmap, cr3, locked, &target, &lazy))
            return shellcore_fpkg_fail(
                "FPKG resume: event flag import mismatch");
        if(lazy)
            target = lazy;
        if(lock_shellcore_range(pid, target, 32, locked)
        || replace_shellcore_blob_u64(prepared_blob, blob_size,
                                      placeholders[i], target,
                                      i == 2 || i == 3 ? 2 : 1))
            return shellcore_fpkg_fail(
                "FPKG resume: event flag target unavailable");
    }
    if(replace_shellcore_blob_u64(prepared_blob, blob_size,
                                  0x314e525554455252ull,
                                  site + sizeof(original_prologue), 1))
        return shellcore_fpkg_fail(
            "FPKG resume: return placeholder mismatch");

    uint64_t suspend_got = got[SHELLCORE_IMPORT_SYSTEM_SUSPEND];
    uint64_t suspend_call = base + shell_suspend_call;
    unsigned char suspend_code[9], plt[6];
    if(read_shellcore_import(pid, base, text_end, suspend_got, dmap, cr3,
                             locked, &suspend_original, &suspend_lazy)
    || lock_shellcore_range(pid, suspend_call, sizeof(suspend_code), locked)
    || phys_copyout(suspend_code, suspend_call, sizeof(suspend_code), dmap, cr3))
        return shellcore_fpkg_fail("FPKG suspend: import/callsite unavailable");
    memcpy(&displacement, suspend_code + 1, sizeof(displacement));
    uint64_t suspend_plt = suspend_call + 5 + displacement;
    if(suspend_code[0] != 0xe8 || suspend_code[5] != 0x85
    || suspend_code[6] != 0xc0
    || (suspend_code[7] != 0x78 &&
        (suspend_code[7] != 0x0f || suspend_code[8] != 0x88))
    || suspend_plt < base || suspend_plt > text_end - sizeof(plt)
    || lock_shellcore_range(pid, suspend_plt, sizeof(plt), locked)
    || phys_copyout(plt, suspend_plt, sizeof(plt), dmap, cr3)
    || plt[0] != 0xff || plt[1] != 0x25)
        return shellcore_fpkg_fail("FPKG suspend: native callsite mismatch");
    memcpy(&displacement, plt + 2, sizeof(displacement));
    if(suspend_plt + sizeof(plt) + displacement != suspend_got)
        return shellcore_fpkg_fail("FPKG suspend: native call target mismatch");
    suspend_target = suspend_original;
    if(suspend_lazy)
    {
        uint32_t handle;
        if(!kstuff_dynlib_handle || !kstuff_dynlib_resolve
        || kstuff_dynlib_handle(pid, "libSceSysCore.prx", &handle))
            return shellcore_fpkg_fail("FPKG suspend: SysCore module unavailable");
        suspend_target = kstuff_dynlib_resolve(pid, handle,
            shellcore_import_nids[SHELLCORE_IMPORT_SYSTEM_SUSPEND]);
    }
    if(suspend_target < 0x10000
    || suspend_target >= 0x0000800000000000ull
    || lock_shellcore_range(pid, suspend_target, 32, locked)
    || replace_shellcore_blob_u64(prepared_blob, blob_size,
                                  0x3150535553595350ull, suspend_target, 1)
    || replace_shellcore_blob_u64(prepared_blob, blob_size,
                                  0x3154455253555350ull, suspend_call + 5, 1)
    || find_shellcore_blob_entry(prepared_blob, blob_size,
                                 0x3152544e45505350ull, &suspend_entry))
        return shellcore_fpkg_fail("FPKG suspend: wrapper preparation failed");

    uint64_t mapping = remote_syscall(
        pid, SYS_mmap, 0, SHELLCORE_RESUME_WRAPPER_MAP_SIZE,
        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON,
        (uint64_t)-1, 0);
    if(mapping < 0x10000 || mapping >= 0x0000800000000000ull)
        return shellcore_fpkg_fail("FPKG resume: mmap failed");
    if(remote_syscall(pid, SYS_mlock, mapping,
                      SHELLCORE_RESUME_WRAPPER_MAP_SIZE, 0, 0, 0, 0)
    || phys_copyin(mapping, prepared_blob, blob_size, dmap, cr3)
    || verify_shellcore_blob(mapping, prepared_blob, blob_size, dmap, cr3)
    || remote_syscall(pid, SYS_mprotect, mapping,
                      SHELLCORE_RESUME_WRAPPER_MAP_SIZE,
                      PROT_READ | PROT_EXEC, 0, 0, 0))
    {
        remote_syscall(pid, SYS_munmap, mapping,
                       SHELLCORE_RESUME_WRAPPER_MAP_SIZE, 0, 0, 0, 0);
        return shellcore_fpkg_fail(
            "FPKG resume: RX mapping verification failed");
    }

    /* movabs r11,mapping; jmp r11. No RIP data reads from execute-only text. */
    jump[0] = 0x49;
    jump[1] = 0xbb;
    memcpy(jump + 2, &mapping, sizeof(mapping));
    jump[10] = 0x41;
    jump[11] = 0xff;
    jump[12] = 0xe3;
    uint64_t current_got = 0;
    if(phys_copyout(&current_got, suspend_got, sizeof(current_got), dmap, cr3)
    || current_got != suspend_original)
    {
        remote_syscall(pid, SYS_munmap, mapping,
                       SHELLCORE_RESUME_WRAPPER_MAP_SIZE, 0, 0, 0, 0);
        return shellcore_fpkg_fail("FPKG suspend: import changed before install");
    }
    if(phys_copyin(site, jump, sizeof(jump), dmap, cr3)
    || phys_copyout(readback, site, sizeof(readback), dmap, cr3)
    || !shellcore_bytes_equal(readback, jump, sizeof(jump)))
    {
        int restored = !phys_copyin(site, original_prologue,
                                    sizeof(original_prologue), dmap, cr3)
            && !phys_copyout(readback, site, sizeof(readback), dmap, cr3)
            && shellcore_bytes_equal(readback, original_prologue,
                                     sizeof(original_prologue));
        /* Keep the mapping: another thread could already have entered it. */
        return shellcore_fpkg_fail(
            restored ? "FPKG resume: hook install failed"
                     : "FPKG resume: hook rollback failed");
    }
    uint64_t suspend_wrapper = mapping + suspend_entry;
    if(phys_copyin(suspend_got, &suspend_wrapper, sizeof(suspend_wrapper), dmap, cr3)
    || phys_copyout(&current_got, suspend_got, sizeof(current_got), dmap, cr3)
    || current_got != suspend_wrapper)
    {
        int got_restored = !phys_copyin(suspend_got, &suspend_original,
                                        sizeof(suspend_original), dmap, cr3)
            && !phys_copyout(&current_got, suspend_got, sizeof(current_got), dmap, cr3)
            && current_got == suspend_original;
        int site_restored = !phys_copyin(site, original_prologue,
                                         sizeof(original_prologue), dmap, cr3)
            && !phys_copyout(readback, site, sizeof(readback), dmap, cr3)
            && shellcore_bytes_equal(readback, original_prologue, sizeof(readback));
        /* Either wrapper may already be executing; retain its mapping. */
        return shellcore_fpkg_fail(got_restored && site_restored
            ? "FPKG suspend: hook install failed"
            : "FPKG suspend: hook rollback failed");
    }
    klog_printf("kstuff-ng: fpkg-resume: ShellCore suspend/resume gates installed\n");
    return 0;
}

static const struct shellcore_patch* get_shellcore_patches(size_t* n_patches)
{
enum kit_type kit = get_kit_type();
	
#define FW(x) \
    case 0x ## x:\
        switch (kit) { \
            case KIT_DEVKIT: \
                *n_patches = sizeof(shellcore_patches_##x##_devkit) / sizeof(*shellcore_patches_##x##_devkit);\
                patches = shellcore_patches_##x##_devkit;\
                break; \
            case KIT_TESTKIT: \
                *n_patches = sizeof(shellcore_patches_##x##_testkit) / sizeof(*shellcore_patches_##x##_testkit);\
                patches = shellcore_patches_##x##_testkit;\
                break; \
            case KIT_RETAIL: \
                *n_patches = sizeof(shellcore_patches_##x##_retail) / sizeof(*shellcore_patches_##x##_retail);\
                patches = shellcore_patches_##x##_retail;\
                break; \
        } \
        break
		
    uint32_t ver = r0gdb_get_fw_version() >> 16;
    struct shellcore_patch* patches;
    switch(ver)
    {
    /* TODO(FW_PORT): add FW(<version>) after including its verified table. */
    FW(100);
    FW(101);
    FW(102);
    FW(105);
    FW(110);
    FW(111);
    FW(112);
    FW(113);
    FW(114);
    FW(200);
    FW(220);
    FW(225);
    FW(226);
    FW(230);
    FW(250);
    FW(270);
    FW(300);
    FW(310);
    FW(320);
    FW(321);
    FW(400);
    FW(402);
    FW(403);
    FW(450);
    FW(451);
    FW(500);
    FW(502);
    FW(510);
    FW(550);
    FW(600);
    FW(602);
    FW(650);
    FW(700);
    FW(701);
    FW(720);
    FW(740);
    FW(760);
    FW(761);
    FW(800);
    FW(820);
    FW(840);
    FW(860);
    FW(900);
    FW(905);
    FW(920);
    FW(940);
    FW(960);
    FW(1000);
    FW(1001);
    FW(1020);
    FW(1040);
    FW(1060);
    FW(1100);
    FW(1120);
    FW(1140);
    FW(1160);
    FW(1200);
    FW(1202);
    FW(1220);
    FW(1240);
    FW(1260);
    FW(1270);
    FW(1300);
    FW(1320);
    FW(1340);
    FW(1342);
    FW(1360);
    FW(1400);
    FW(1410);
	FW(1420);
	FW(1422);
	FW(1423);
	FW(1440);
	FW(1442);

    default:
        *n_patches = 1;
        return 0;
    }
#undef FW
    relocate_shellcore_patches(patches, *n_patches);
    return patches;
}

/* In kit ShellCore text, find `mov r8d, 0x8094000b` near a preceding
 * `call rel32`, then locate its `test eax, eax` followed by a short or
 * near `je`. Replace only the test's two bytes (85 C0) with `xor eax, eax`
 * (31 C0): this sets eax to zero and makes the following je take its
 * zero-result branch. The scan is bounded to the text segment; the target
 * page is locked before the physical write. No match leaves code untouched. */
static int scan_and_patch_sbl_deact_expired2(
    int pid, uint64_t shellcore_base, uint64_t text_end,
    uint64_t dmap, uint64_t cr3, struct shellcore_locked_pages* locked)
{
    const size_t CHUNK = 64 * 1024, CALL_LOOKBACK = 96;
    if(text_end <= shellcore_base)
        return -1;
    size_t scan_size = text_end - shellcore_base;
    if(scan_size > 32 * 1024 * 1024)
        scan_size = 32 * 1024 * 1024;
    unsigned char* buf = mmap(0, CHUNK,
                              PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANON, -1, 0);
    if (buf == MAP_FAILED) return -1;

    uint64_t target = 0;
    for (size_t off = 0; off < scan_size && !target; off += CHUNK) {
        size_t length = scan_size - off;
        if(length > CHUNK)
            length = CHUNK;
        if(phys_copyout(buf, shellcore_base + off, length, dmap, cr3))
            continue;

        for (size_t i = 0; i + 5 < length; i++) {

            if (buf[i] != 0x41 || buf[i+1] != 0xB8 || buf[i+2] != 0x0B ||
                buf[i+3] != 0x00 || buf[i+4] != 0x94 || buf[i+5] != 0x80)
                continue;

            for (size_t j = (i > CALL_LOOKBACK ? i - CALL_LOOKBACK : 0);
                 j < i; j++) {
                if (buf[j] != 0xE8) continue;
                for (size_t k = 5; k < 24 && j + k + 2 < i; k++) {
                    size_t at = j + k;
                    if(buf[at] == 0x85 && buf[at + 1] == 0xC0 &&
                       ((at + 4 <= i && buf[at + 2] == 0x74) ||
                        (at + 8 <= i && buf[at + 2] == 0x0F &&
                         buf[at + 3] == 0x84))) {
                        target = shellcore_base + off + at;
                        break;
                    }
                }
                if(target) break;
            }
            if (target) break;
        }
    }
    munmap(buf, CHUNK);
    if (!target) return 0;

    uint8_t cur[2];
    if (phys_copyout(cur, target, 2, dmap, cr3)) return -1;
    if (cur[0] == 0x31 && cur[1] == 0xC0) return 0;
    if (cur[0] != 0x85 || cur[1] != 0xC0) return 0;

    const uint8_t patch[2] = { 0x31, 0xC0 };
    if(lock_shellcore_range(pid, target, sizeof(patch), locked) ||
       phys_copyin(target, patch, sizeof(patch), dmap, cr3))
        return -1;
    return 0;
}

static int patch_shellcore(const struct shellcore_patch* patches, size_t n_patches)
{
    shellcore_patch_failure = 0;
    if(n_patches && !patches)
        return -1;
    int install_fpkg_hook = patches != 0;
    if(install_fpkg_hook && (!kstuff_dynlib_handle || !kstuff_dynlib_resolve
                         || !kstuff_shellcore_imports))
        return shellcore_fpkg_fail("fpkg scope: SDK resolver unavailable");
    int pid = find_proc("SceShellCore");
    if(pid <= 0)
        return -1;
    struct module_info_ex mod_info;
    mod_info.st_size = sizeof(mod_info);
    if (remote_syscall(pid, SYS_dynlib_get_info_ex, 0, 0,
                       (uint64_t)&mod_info, 0, 0, 0))
        return -1;
    if(!mod_info.segment_count)
        return shellcore_fpkg_fail("fpkg scope: missing ShellCore text segment");
    uint64_t shellcore_base = mod_info.segments[0].addr;
    if(install_fpkg_hook && (shellcore_base < 0x10000
    || shellcore_base >= 0x0000800000000000ull
    || mod_info.segments[0].size < 6
    || mod_info.segments[0].size >= 0x0000800000000000ull
                                  - shellcore_base))
        return shellcore_fpkg_fail("fpkg scope: invalid ShellCore text segment");
    uint64_t text_end = shellcore_base + mod_info.segments[0].size;
    LOAD_LOG("kstuff-ng: DIAG S1 shellcore pid=%d base=0x%lx size=0x%lx\n", pid,
        (unsigned long)shellcore_base, (unsigned long)mod_info.segments[0].size); diag_settle(120000);
    uint64_t cr3, dmap;
    if(get_proc_cr3(pid, &cr3, &dmap))
        return -1;
    LOAD_LOG("kstuff-ng: DIAG S2 shellcore cr3=0x%lx\n", (unsigned long)cr3); diag_settle(120000);

    struct shellcore_locked_pages locked = {0};

    if(get_kit_type() != KIT_RETAIL &&
       scan_and_patch_sbl_deact_expired2(pid, shellcore_base, text_end,
                                         dmap, cr3, &locked))
        return shellcore_fpkg_fail("kit ShellCore patch failed");

    for(size_t i = 0; i < n_patches; i++)
    {
        if(patches[i].expected)
        {
            unsigned char original[16];
            if(patches[i].expected_sz > sizeof(original)
            || lock_shellcore_range(pid, shellcore_base + patches[i].offset,
                                    patches[i].expected_sz, &locked)
            || phys_copyout(original, shellcore_base + patches[i].offset,
                            patches[i].expected_sz, dmap, cr3))
                return -1;
            if(!shellcore_bytes_equal(original,
                                      (const unsigned char*)patches[i].expected,
                                      patches[i].expected_sz))
            {
                klog_printf("kstuff-ng: ShellCore patch %lu off=0x%lx skipped: original bytes differ\n",
                    (unsigned long)i, (unsigned long)patches[i].offset);
                continue;
            }
        }
        if(lock_shellcore_range(pid, shellcore_base + patches[i].offset,
                                patches[i].sz, &locked))
            return -1;
        LOAD_LOG("kstuff-ng: DIAG S3 patch %lu off=0x%lx sz=%lu\n", (unsigned long)i,
            (unsigned long)patches[i].offset, (unsigned long)patches[i].sz); diag_settle(60000);
        if(phys_copyin(shellcore_base + patches[i].offset, patches[i].data, patches[i].sz, dmap, cr3))
            return -1;
    }
    LOAD_LOG("kstuff-ng: DIAG S4 %lu inline patches written; fpkg hook next\n", (unsigned long)n_patches); diag_settle(120000);
    if(install_fpkg_hook
    && install_shellcore_fpkg_hook(pid, shellcore_base, text_end,
                                  dmap, cr3, &locked))
        return -1;
    LOAD_LOG("kstuff-ng: DIAG S5 fpkg hook installed; power hooks next\n"); diag_settle(120000);
    if(install_shellcore_power_hooks(pid, shellcore_base, text_end, dmap, cr3, &locked))
        return -1;
    LOAD_LOG("kstuff-ng: DIAG S6 power hooks installed\n"); diag_settle(120000);
    return 0;
}

static inline uint64_t rdtsc(void)
{
    uint32_t eax, edx;
    asm volatile("rdtsc":"=a"(eax),"=d"(edx)::"memory");
    return (uint64_t)edx << 32 | eax;
}

//without kstuff = 2308259098
//with kstuff and in-kelf checks = 86633419408 (37.5 times slower)
//with kstuff and no in-kelf checks = 68129284331 (39.5 times slower)
uint64_t bench(void)
{
    uint64_t start = rdtsc();
    for(int i = 0; i < 1000000; i++)
        getpid();
    return rdtsc() - start;
}

#define USE_INT3_SYSCALL_HOOK 1
#define INT13_IST_INDEX 3
#define INT1_IST_INDEX 4
#define INT3_IST_INDEX 7

static volatile int kelf_test_traps;
static void kelf_test_trap(int sig)
{
    (void)sig;
    kelf_test_traps++;
}

int core_main(void* ds, int a, int b, uintptr_t c, uintptr_t d)
{
    klog_printf("kstuff-ng: core_main entry\n");
    if(r0gdb_init(ds, a, b, c, d))
    {
        notify("your firmware is not supported (prosper0gdb)");
        klog_printf("kstuff-ng: r0gdb_init failed\n");
        return 1;
    }
    klog_printf("kstuff-ng: r0gdb_init ok, kekcall check\n");
    p_kekcall = libkernel_getpid_trampoline();
    if(!p_kekcall)
    {
        klog_printf("kstuff-ng: invalid getpid syscall trampoline\n");
        return 1;
    }
    sdk_dynlib_init();
    klog_printf("kstuff-ng: libkernel kekcall gate=%p\n", p_kekcall);
    if(!kekcall(0, 0, 0, 0, 0, 0, 0xffffffff00000027))
    {
        notify("ps5-kstuff is already loaded");
        klog_printf("kstuff-ng: already loaded\n");
        return 1;
    }
    klog_printf("kstuff-ng: kekcall ok\n");

    size_t n_shellcore_patches;
    const struct shellcore_patch* shellcore_patches = get_shellcore_patches(&n_shellcore_patches);
    LOAD_LOG("kstuff-ng: DIAG shellcore_patches n=%zu ptr=%p\n", n_shellcore_patches, (void*)shellcore_patches);
    diag_settle(120000);
    if(n_shellcore_patches && !shellcore_patches)
    {
        notify("your firmware is not supported (shellcore)");
        return 1;
    }

    LOAD_LOG("kstuff-ng: DIAG TSS read start: TSS(0)=0x%lx read_addr=0x%lx\n", (unsigned long)TSS(0), (unsigned long)(TSS(0)+28+4*8));
    diag_settle(120000);
    uint64_t percpu_ist4[NCPUS];
    for(int cpu = 0; cpu < NCPUS; cpu++)
        if(copyout(&percpu_ist4[cpu], TSS(cpu)+28+4*8, 8) != 8)
            die();
    LOAD_LOG("kstuff-ng: DIAG TSS read ok; IDT read start: IDT=0x%lx\n", (unsigned long)IDT);
    diag_settle(120000);
    uint64_t int1_handler;
    if(copyout(&int1_handler, IDT+16*1, 2) != 2 ||
       copyout((char*)&int1_handler + 2, IDT+16*1+6, 6) != 6)
        die();
    LOAD_LOG("kstuff-ng: DIAG IDT int1 ok\n");
    diag_settle(120000);
    uint64_t int3_handler;
    LOAD_LOG("kstuff-ng: DIAG int3 read start addr=0x%lx\n", (unsigned long)(IDT+16*3)); diag_settle(120000);
    if(copyout(&int3_handler, IDT+16*3, 2) != 2 ||
       copyout((char*)&int3_handler + 2, IDT+16*3+6, 6) != 6)
        die();
    LOAD_LOG("kstuff-ng: DIAG int3 ok\n"); diag_settle(120000);
    uint64_t int13_handler;
    LOAD_LOG("kstuff-ng: DIAG int13 read start addr=0x%lx\n", (unsigned long)(IDT+16*13)); diag_settle(120000);
    if(copyout(&int13_handler, IDT+16*13, 2) != 2 ||
       copyout((char*)&int13_handler + 2, IDT+16*13+6, 6) != 6)
        die();
    LOAD_LOG("kstuff-ng: DIAG int13 ok\n"); diag_settle(120000);
    LOAD_LOG("kstuff-ng: DIAG IDT int1/3/13 read ok; getting fwver\n");
    uint64_t fwver = r0gdb_get_fw_version() >> 16;
    if(!fwver)
        die();
    const int no_tf = r0gdb_rop_mode();
    LOAD_LOG("kstuff-ng: DIAG fwver got (mode=%s)\n", no_tf ? "no-TF" : "TF"); diag_settle(120000);

    LOAD_LOG("kstuff-ng: DIAG fwver=0x%lx; entering CFI/int3-hook setup\n", (unsigned long)fwver);
    LOAD_LOG("kstuff-ng: DIAG H1 past-fwver (pipe fix held)\n"); diag_settle(120000);

#if defined(USE_INT3_SYSCALL_HOOK)
if (fwver < 0x1400) {
    int is_kit = sceKernelIsTestKit() || sceKernelIsDevKit();
    // this jmp to int3 exists because sony fills certain functions with int3 depending on the console type
    // retails have the most of these redacted functions, testkits less, devkits even less, presumably "DevKit Intdev" has none
    // the built in offsets are mostly from retail firmwares so for kits we need to find them again
    if (offsets.syscall_cfi_table_jmp_int3 == kdata_base || is_kit) {
        // kcfi was added at fw 2.00, `r0gdb_find_syscall_cfi_table_jmp_int3_addr` wouldnt work on 1.xx so bail
        // NOTE: since there is no cfi check, on 1.xx `syscall_cfi_table_jmp_int3` can/should point to any 0xCC byte in kernel .text
        if (fwver < 0x200)
            die();
        offsets.syscall_cfi_table_jmp_int3 = r0gdb_find_syscall_cfi_table_jmp_int3_addr();
        if (offsets.syscall_cfi_table_jmp_int3 == 0 || offsets.syscall_cfi_table_jmp_int3 == kdata_base)
            die();
        // from the 1 fw i checked, everything redacted on kits is also redacted on retails
        // so kit offsets should work on retails, but to be safe, in case this changes in the future
        // only report the offset if from a retail console
        if (!is_kit) {
            uint64_t delta = (offsets.syscall_cfi_table_jmp_int3 >= kdata_base)
                ? (offsets.syscall_cfi_table_jmp_int3 - kdata_base)
                : (kdata_base - offsets.syscall_cfi_table_jmp_int3);
            notify("syscall_cfi_table_jmp_int3 offset missing.\nPlease contribute this offset: %s0x%llx",
                   (offsets.syscall_cfi_table_jmp_int3 > kdata_base) ? "+" : "-",
                   (unsigned long long)delta);
        }
    }
}
#endif

#if KSTUFF_RIK_PROBE
    klog_printf("kstuff-ng: RIK probe start\n"); diag_settle(150000);
    int rik = r0gdb_rik_probe();
    klog_printf("kstuff-ng: RIK probe done rc=%d, exiting early\n", rik); diag_settle(150000);
    return 1;
#endif

    /* H2 kmalloc loop is the FIRST r0gdb_kfncall: it also installs r0gdb's
       debug-IDT handler + set_trace + a getpid trampoline, so a crash here can
       be malloc's address OR the trace/sysent path. Print the absolutized
       offsets and isolate the first call from the rest. */
    LOAD_LOG("kstuff-ng: DIAG H2 kmalloc loop start; kdata_base=0x%lx malloc=0x%lx M_something=0x%lx sysents=0x%lx idt=0x%lx\n",
        (unsigned long)kdata_base, (unsigned long)offsets.malloc, (unsigned long)offsets.M_something,
        (unsigned long)offsets.sysents, (unsigned long)offsets.idt); diag_settle(150000);
    LOAD_LOG("kstuff-ng: DIAG H2a calling first r0gdb_kmalloc(0x100)\n"); diag_settle(150000);
    uint64_t first_kmalloc = r0gdb_kmalloc(0x100);
    LOAD_LOG("kstuff-ng: DIAG H2b first r0gdb_kmalloc returned 0x%lx\n", (unsigned long)first_kmalloc); diag_settle(150000);
    for(int i = 2; i < 0x300; i += 2)
    {
        r0gdb_kmalloc(0x100);
        if((i % 64) == 0) { LOAD_LOG("kstuff-ng: DIAG H2loop i=%d ok\n", i); diag_settle(20000); }
    }
    LOAD_LOG("kstuff-ng: DIAG H3 kmalloc loop done\n"); diag_settle(120000);
    load_stamp("kernel allocator warm");
    kmalloc_add_block(KMALLOC_CHUNK_SIZE);
    uint64_t comparison_table_base = (uint64_t)kmalloc(131072);
    LOAD_LOG("kstuff-ng: DIAG H4 comparison_table alloc ok\n"); diag_settle(120000);
    uint64_t comparison_table = ((comparison_table_base - 1) | 65535) + 1;
    uint8_t* comparison_table_data = mmap(0, 65536, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
    if(comparison_table_data == MAP_FAILED)
        die();
    for(size_t i = 0; i < 256; i++)
        for(size_t j = 0; j < 256; j++)
            comparison_table_data[256*i+j] = 8*(1+(i>j)-(i<j));
    /* Keep each write within the known working 4 KiB pipe transfer limit. */
    copyin_chunks_or_die(comparison_table, comparison_table_data, 65536, 0x1000);
    LOAD_LOG("kstuff-ng: DIAG H5 comparison_table copyin ok\n"); diag_settle(120000);
    munmap(comparison_table_data, 65536);
    _Static_assert(SHARED_AREA_SIZE <= 32768,
                   "shared_area_kernel must fit in comparison_table alignment slack");
    uint64_t shared_area_kernel;
    if(comparison_table - comparison_table_base > SHARED_AREA_SIZE)
        shared_area_kernel = comparison_table - SHARED_AREA_SIZE;
    else
        shared_area_kernel = comparison_table + 65536;
    kmemzero((void*)shared_area_kernel, SHARED_AREA_SIZE);
    kstuff_shared_area_kernel = shared_area_kernel;
    const size_t shadow_size = KSTUFF_FPKG_RESUME_MAX_CONTEXTS
                            * KSTUFF_FPKG_RESUME_CONTEXT_SIZE;
    uint64_t shadow_kernel = (uint64_t)kmalloc(shadow_size);
    for(size_t offset = 0; offset < shadow_size; offset += 0x4000)
    {
        size_t size = shadow_size - offset;
        if(size > 0x4000)
            size = 0x4000;
        kmemzero((void*)(shadow_kernel + offset), size);
    }
    uint64_t shadow_slot = (uint64_t)
        &((struct shared_area_layout*)shared_area_kernel)->fpkg_resume_shadow_kernel;
    if(copyin(shadow_slot, &shadow_kernel, sizeof(shadow_kernel)) != sizeof(shadow_kernel))
        die();
    uint64_t kernel_dmap = get_dmap_base();
    uint64_t kernel_cr3 = r0gdb_read_cr3();
    LOAD_LOG("kstuff-ng: DIAG H6 dmap=0x%lx cr3=0x%lx\n", (unsigned long)kernel_dmap, (unsigned long)kernel_cr3); diag_settle(120000);
    uint64_t uelf_pml4 = find_empty_pml4_index(0);
    uint64_t dmem_pml4 = find_empty_pml4_index(1);
    if(uelf_pml4 == UINT64_MAX || dmem_pml4 == UINT64_MAX)
        die();
    LOAD_LOG("kstuff-ng: DIAG H7 pml4 slots uelf=%lu dmem=%lu\n", (unsigned long)uelf_pml4, (unsigned long)dmem_pml4); diag_settle(120000);
    uint64_t uelf_virt_base = (uelf_pml4 << 39) | (-1ull << 48);
    uint64_t dmem_virt_base = (dmem_pml4 << 39) | (-1ull << 48);
    uint64_t shared_area_user = uelf_virt_base + UELF_SHARED_AREA_OFFSET;

    volatile int zero = 0; //hack to force runtime calculation of string pointers
    const char* symbols[] = {
        "comparison_table"+zero,
        "dmem"+zero,
        "int1_handler"+zero,
        "int3_handler"+zero,
        "int13_handler"+zero,
        ".ist_errc"+zero,
        ".ist_noerrc"+zero,
        ".ist4"+zero,
        ".pcpu"+zero,
        "shared_area"+zero,
        ".tss"+zero,
        ".uelf_cr3"+zero,
        ".uelf_entry"+zero,
        ".fwver"+zero,
        "savectx_cr0"+zero,
        "resumectx_cr3"+zero,
#define KDATA_OFFSET(x) (#x)+zero,
#define ABSOLUTE_OFFSET(x) (#x)+zero,
#define OPTIONAL_KDATA_OFFSET(x) (#x)+zero,
#include "offsets/offset_list.txt"
#undef KDATA_OFFSET
#undef ABSOLUTE_OFFSET
#undef OPTIONAL_KDATA_OFFSET
        0,
    };

    uint64_t values[] = {
        comparison_table,      // comparison_table
        dmem_virt_base,        // dmem
        int1_handler,          // int1_handler
        int3_handler,          // int3_handler
        int13_handler,         // int13_handler
        0x1237,                // .ist_errc
        0x1238,                // .ist_noerrc
        0x1239,                // .ist4
        0x1234,                // .pcpu
        shared_area_user,      // shared_area
        0x123a,                // .tss
        0x1235,                // .uelf_cr3
        0x1236,                // .uelf_entry
        fwver,                 // .fwver
        // savectx/resumectx sit in the entry region whose layout matches across 14.xx (unused on <14.00).
        no_tf ? kdata_base - 0xa95c0d : 0, // savectx_cr0
        no_tf ? kdata_base - 0xa95a28 : 0, // resumectx_cr3
#define KDATA_OFFSET(x) offsets.x,
#define ABSOLUTE_OFFSET(x) offsets.x,
#define OPTIONAL_KDATA_OFFSET(x) offsets.x,
#include "offsets/offset_list.txt"
#undef KDATA_OFFSET
#undef ABSOLUTE_OFFSET
#undef OPTIONAL_KDATA_OFFSET
        0,
    };
    size_t pcpu_idx, uelf_cr3_idx, uelf_entry_idx, ist_errc_idx, ist_noerrc_idx, ist4_idx, tss_idx;
    for(size_t i = 0; symbols[i]; i++)
        switch(values[i])
        {
        case 0x1234: pcpu_idx = i; break;
        case 0x1235: uelf_cr3_idx = i; break;
        case 0x1236: uelf_entry_idx = i; break;
        case 0x1237: ist_errc_idx = i; break;
        case 0x1238: ist_noerrc_idx = i; break;
        case 0x1239: ist4_idx = i; break;
        case 0x123a: tss_idx = i; break;
        }
    load_stamp("kernel tables ready");
    uint64_t uelf_bases[NCPUS];
    uint64_t kelf_bases[NCPUS];
    uint64_t kelf_entries[NCPUS];
    uint64_t uelf_cr3s[NCPUS];
    for(int cpu = 0; cpu < NCPUS; cpu++)
    {
        values[pcpu_idx] = PCPU(cpu, fwver);
        values[uelf_cr3_idx] = 0;
        values[uelf_entry_idx] = 0;
        values[ist_errc_idx] = TSS(cpu)+28+INT13_IST_INDEX*8;
        values[ist_noerrc_idx] = TSS(cpu)+28+INT1_IST_INDEX*8;
        values[ist4_idx] = percpu_ist4[cpu];
        values[tss_idx] = TSS(cpu);
        void* uelf_entry = 0;
        void* uelf_base[2] = {0};
        char* uelf = load_kelf(uek, symbols, values, uelf_base, &uelf_entry, uelf_virt_base);
        uintptr_t uelf_cr3 = (uintptr_t)kmalloc(24576);
        uelf_cr3 = ((uelf_cr3 + 4095) | 4095) - 4095;
        uelf_cr3s[cpu] = uelf_cr3;
        values[uelf_cr3_idx] = virt2phys_or_die(uelf_cr3, 0, kernel_dmap, kernel_cr3);
        values[uelf_entry_idx] = (uintptr_t)uelf_entry - (uintptr_t)uelf_base[0] + uelf_virt_base;
        void* entry = 0;
        void* base[2] = {0};
        char* kelf = load_kelf(no_tf ? kek_notf : kek, symbols, values, base, &entry, 0);
        build_uelf_cr3(uelf_cr3, uelf_base, uelf_virt_base, dmem_virt_base,
                       shared_area_kernel, shared_area_user,
                       kernel_dmap, kernel_cr3);
        uelf_bases[cpu] = (uintptr_t)uelf;
        kelf_bases[cpu] = (uint64_t)kelf;
        kelf_entries[cpu] = (uint64_t)entry;
    }
    LOAD_LOG("kstuff-ng: DIAG H8 kelf/uelf built for all cpus; installing IDT/TSS hooks\n"); diag_settle(120000);
    load_stamp("per-cpu images built");
    {
        // Sysent copies and the ShellCore sysentvec are allocated after IDT/TSS
        // handover (which overwrites r0gdb's IST3/IST4 gates on all firmwares);
        // ensure one pool block already has headroom and freeze further growth.
        int room = 0;
        for(int i = 0; i < KMALLOC_SLOTS; i += 2)
            if(mem_blocks[i + 1] - mem_blocks[i] >= KMALLOC_CHUNK_SIZE / 2)
                room = 1;
        if(!room)
            kmalloc_add_block(KMALLOC_CHUNK_SIZE);
        kmalloc_pool_frozen = 1;
    }
    if(!no_tf)
        r0gdb_wrmsr(0xc0000084, r0gdb_rdmsr(0xc0000084) | 0x100);

    uint64_t iret = offsets.doreti_iret;
    kmemcpy((char*)(IDT+16*2), (char*)&iret, 2);
    kmemcpy((char*)(IDT+16*2+6), (char*)&iret+2, 6);

    // Install the per-CPU IST stack pointers BEFORE repointing the global IDT
    // gates. The IDT is global, so a gate flip takes effect on every CPU at
    // once, but each CPU's IST stacks are written one at a time; flipping the
    // gates first opens a window where a #GP on another CPU vectors into KELF
    // while that CPU's TSS IST3 still holds r0gdb's gadget stack -> KELF runs
    // on the wrong stack -> panic (hit intermittently on a busy/HEN console).
    // Loading the KELF stacks early is inert: stock #GP does not use IST3 (an
    // earlier r0gdb_setup already repointed TSS IST3 and the system kept
    // running), and #DB/#BP cannot fire in-kernel during this window. Once
    // every CPU's IST is set, the gate flip has no stale-stack window.
    for(int cpu = 0; cpu < NCPUS; cpu++)
    {
        uint64_t entry = kelf_entries[cpu];
        kmemcpy((char*)TSS(cpu)+28+INT13_IST_INDEX*8, (char*)entry+8, 8);
        kmemcpy((char*)TSS(cpu)+28+INT1_IST_INDEX*8, (char*)entry+24, 8);
#ifdef USE_INT3_SYSCALL_HOOK
        kmemcpy((char*)TSS(cpu)+28+INT3_IST_INDEX*8, (char*)entry+40, 8);
#endif
    }

    uint64_t entry0 = kelf_entries[0];
    kmemcpy((char*)IDT+16*13, (char*)entry0, 2);
    kmemcpy((char*)IDT+16*13+6, (char*)entry0+2, 6);
    kmemcpy((char*)IDT+16*13+4, &(uint8_t){INT13_IST_INDEX}, 1);
    kmemcpy((char*)IDT+16*1, (char*)entry0+16, 2);
    kmemcpy((char*)IDT+16*1+6, (char*)entry0+18, 6);
    kmemcpy((char*)IDT+16*1+4, &(uint8_t){INT1_IST_INDEX}, 1);

#ifdef USE_INT3_SYSCALL_HOOK
    kmemcpy((char*)IDT+16*3, (char*)entry0+32, 2);
    kmemcpy((char*)IDT+16*3+6, (char*)entry0+34, 6);
    kmemcpy((char*)IDT+16*3+4, &(uint8_t){INT3_IST_INDEX}, 1);
#endif

    LOAD_LOG("kstuff-ng: DIAG H9 IDT/TSS hooks installed (int1/int13%s)\n",
#ifdef USE_INT3_SYSCALL_HOOK
        "/int3"
#else
        ""
#endif
    ); diag_settle(120000);

    if(no_tf)
    {
        // A user int3 goes through KELF (CR3 swaps) and UELF without touching the syscall-table hook, so it splits a KELF fault from a bad jmp_int3.
        struct sigaction trap_sa = {0};
        trap_sa.sa_handler = kelf_test_trap;
        sigaction(SIGTRAP, &trap_sa, 0);
        LOAD_LOG("kstuff-ng: DIAG H9a user int3 through kelf/uelf\n"); diag_settle(120000);
        __asm__ volatile("int3");
        LOAD_LOG("kstuff-ng: DIAG H9b user int3 came back, SIGTRAP seen=%d\n", kelf_test_traps); diag_settle(120000);
    }

    //kmemzero((char*)(IDT+16*1), 16);

#ifdef USE_INT3_SYSCALL_HOOK
    // On 14.xx no-TF, hooks that arm kernel debug-register breakpoints cannot be used (kernel #DB never returns).
    // Only getppid (kekcall), mprotect (max_prot), execve (no-TF ASLR 0x400000 on 14.22-14.42),
    // and ShellCore's nmount/unmount/ioctl (P2/userland) run there.
    static const int syscalls_to_hook_for_ps4_notf[] = {
        SYS_execve,
        SYS_getppid,
        SYS_mprotect
    };
    static const int syscalls_to_hook_for_ps5_notf[] = {
        SYS_execve,
        SYS_getppid,
        SYS_mprotect
    };
    static const int extra_syscalls_to_hook_for_shellcore_notf[] = {
        SYS_nmount,
        SYS_unmount,
        SYS_ioctl
    };

    static const int syscalls_to_hook_for_ps4_tf[] = {
        SYS_execve,
        SYS_dynlib_load_prx,
        SYS_get_self_auth_info,
        SYS_get_sdk_compiled_version,
        SYS_getppid,
        SYS_mprotect
    };
    static const int syscalls_to_hook_for_ps5_tf[] = {
        SYS_execve,
        SYS_dynlib_load_prx,
        SYS_get_self_auth_info,
        SYS_get_sdk_compiled_version,
        SYS_get_fpkg_sdk_compiled_version,
        SYS_getppid,
        SYS_mprotect,
        SYS_mdbg_call
    };
    // Package mount interception is scoped to ShellCore. The four public
    // sceFs*GamePkg/sceFs*PprPkg wrappers further gate the individual calls.
    // ioctl is likewise only used by ShellCore's npdrm hook.
    static const int extra_syscalls_to_hook_for_shellcore_tf[] = {
        SYS_ioctl,
        SYS_nmount,
        SYS_unmount
    };

    const int* syscalls_to_hook_for_ps4 = no_tf ? syscalls_to_hook_for_ps4_notf : syscalls_to_hook_for_ps4_tf;
    const int num_syscalls_to_hook_for_ps4 = no_tf
        ? (int)(sizeof(syscalls_to_hook_for_ps4_notf) / sizeof(syscalls_to_hook_for_ps4_notf[0]))
        : (int)(sizeof(syscalls_to_hook_for_ps4_tf) / sizeof(syscalls_to_hook_for_ps4_tf[0]));
    const int* syscalls_to_hook_for_ps5 = no_tf ? syscalls_to_hook_for_ps5_notf : syscalls_to_hook_for_ps5_tf;
    const int num_syscalls_to_hook_for_ps5 = no_tf
        ? (int)(sizeof(syscalls_to_hook_for_ps5_notf) / sizeof(syscalls_to_hook_for_ps5_notf[0]))
        : (int)(sizeof(syscalls_to_hook_for_ps5_tf) / sizeof(syscalls_to_hook_for_ps5_tf[0]));
    const int* extra_syscalls_to_hook_for_shellcore = no_tf
        ? extra_syscalls_to_hook_for_shellcore_notf
        : extra_syscalls_to_hook_for_shellcore_tf;
    const int num_extra_syscalls_to_hook_for_shellcore = no_tf
        ? (int)(sizeof(extra_syscalls_to_hook_for_shellcore_notf) / sizeof(extra_syscalls_to_hook_for_shellcore_notf[0]))
        : (int)(sizeof(extra_syscalls_to_hook_for_shellcore_tf) / sizeof(extra_syscalls_to_hook_for_shellcore_tf[0]));

    int ps4_sv_table_size = ((int)kread8(offsets.sysentvec_ps4)) * sizeof(struct sysent);
    int ps5_sv_count = (int)kread8(offsets.sysentvec);
    int ps5_sv_table_size = ps5_sv_count * sizeof(struct sysent);
        
    // avoid writing to sysents directly, make copies and set those in the sysentvec
    // the uelf needs the og values anyway and this also saves us from needing a primitive to write to rodata
    char* ps4_sv_table = mmap(0, ps4_sv_table_size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
    char* ps5_sv_table = mmap(0, ps5_sv_table_size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
    char* shellcore_ps5_sv_table = mmap(0, ps5_sv_table_size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
    char* sud_ps5_sv_table = mmap(0, ps5_sv_table_size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
    if (ps4_sv_table == MAP_FAILED || ps5_sv_table == MAP_FAILED
        || shellcore_ps5_sv_table == MAP_FAILED || sud_ps5_sv_table == MAP_FAILED)
        die();

    if(copyout(ps4_sv_table, offsets.sysents_ps4, ps4_sv_table_size) != ps4_sv_table_size ||
       copyout(ps5_sv_table, offsets.sysents, ps5_sv_table_size) != ps5_sv_table_size)
        die();
    
    for (int i = 0; i < num_syscalls_to_hook_for_ps4; i++)
    {
        int syscall = syscalls_to_hook_for_ps4[i];
        *((uint64_t*)(ps4_sv_table + sizeof(struct sysent) * syscall + __builtin_offsetof(struct sysent, sy_call))) = offsets.syscall_cfi_table_jmp_int3;
    }

    for (int i = 0; i < num_syscalls_to_hook_for_ps5; i++)
    {
        int syscall = syscalls_to_hook_for_ps5[i];
        *((uint64_t*)(ps5_sv_table + sizeof(struct sysent) * syscall + __builtin_offsetof(struct sysent, sy_call))) = offsets.syscall_cfi_table_jmp_int3;
    }

    // Dedicated sysent table used only by processes that opt into SUD.
    // Inherit kstuff's PS5 hooks, and hook [0..0x1ff] where Windows NT syscall
    // numbers overlap with FreeBSD/PS5 syscalls (entry 0 also catches >= sv_size
    // such as win32u 0x1000+), leaving PS5-private syscalls >= 0x200 unhooked.
    enum { SUD_SYSCALL_LIMIT = 0x200 };
    memcpy(sud_ps5_sv_table, ps5_sv_table, ps5_sv_table_size);
    for (int i = 0; i < ps5_sv_count && i < SUD_SYSCALL_LIMIT; i++)
    {
        uint64_t *sy_call = (uint64_t*)(sud_ps5_sv_table + sizeof(struct sysent) * i + __builtin_offsetof(struct sysent, sy_call));
        uint32_t *sy_thrcnt = (uint32_t*)(sud_ps5_sv_table + sizeof(struct sysent) * i + __builtin_offsetof(struct sysent, sy_thrcnt));
        if (*sy_call)
        {
            *sy_call = offsets.syscall_cfi_table_jmp_int3;
            if ((*sy_thrcnt & SY_THR_ABSENT) != 0)
                *sy_thrcnt = SY_THR_STATIC;
        }
    }

    memcpy(shellcore_ps5_sv_table, ps5_sv_table, ps5_sv_table_size);
    for (int i = 0; i < num_extra_syscalls_to_hook_for_shellcore; i++)
    {
        int syscall = extra_syscalls_to_hook_for_shellcore[i];
        *((uint64_t*)(shellcore_ps5_sv_table + sizeof(struct sysent) * syscall + __builtin_offsetof(struct sysent, sy_call))) = offsets.syscall_cfi_table_jmp_int3;
    }

    LOAD_LOG("kstuff-ng: DIAG H10 sysent tables copied+patched (ps4=%d ps5=%d bytes, jmp_int3=0x%lx)\n",
        ps4_sv_table_size, ps5_sv_table_size, (unsigned long)offsets.syscall_cfi_table_jmp_int3); diag_settle(120000);

    uint64_t fake_ps4_sv_table = (uint64_t)kmalloc(ps4_sv_table_size);
    uint64_t fake_ps5_sv_table = (uint64_t)kmalloc(ps5_sv_table_size);
    uint64_t fake_shellcore_ps5_sv_table = (uint64_t)kmalloc(ps5_sv_table_size);
    uint64_t fake_sud_ps5_sv_table = (uint64_t)kmalloc(ps5_sv_table_size);
    if (!fake_sud_ps5_sv_table)
        die();

    // this locks up if copied in 1 go
    copyin_chunks_or_die(fake_ps4_sv_table, ps4_sv_table,
                         ps4_sv_table_size, 0x1000);
    copyin_chunks_or_die(fake_ps5_sv_table, ps5_sv_table,
                         ps5_sv_table_size, 0x1000);
    copyin_chunks_or_die(fake_shellcore_ps5_sv_table, shellcore_ps5_sv_table,
                         ps5_sv_table_size, 0x1000);
    copyin_chunks_or_die(fake_sud_ps5_sv_table, sud_ps5_sv_table,
                         ps5_sv_table_size, 0x1000);

    munmap(ps4_sv_table, ps4_sv_table_size);
    munmap(ps5_sv_table, ps5_sv_table_size);
    munmap(shellcore_ps5_sv_table, ps5_sv_table_size);
    munmap(sud_ps5_sv_table, ps5_sv_table_size);

    LOAD_LOG("kstuff-ng: DIAG H11 fake sysent tables in kernel; swapping sysentvec (hooks go live)\n"); diag_settle(120000);
    if(copyin(offsets.sysentvec_ps4 + sv_table, &fake_ps4_sv_table, 8) != 8 ||
       copyin(offsets.sysentvec + sv_table, &fake_ps5_sv_table, 8) != 8)
        die();
    LOAD_LOG("kstuff-ng: DIAG H12 sysentvec swapped; calling hooked getppid\n"); diag_settle(120000);
    // getppid is hooked, so this drives our own syscall through jmp_int3 -> kelf int3 -> uelf and back.
    int hooked_ppid = getppid();
    LOAD_LOG("kstuff-ng: DIAG H13 hooked getppid returned %d\n", hooked_ppid); diag_settle(120000);

    char* fake_shellcore_sysentvec = mmap(0, 0x500, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0); // not actual size
    char* fake_sud_sysentvec = mmap(0, 0x500, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
    if (fake_shellcore_sysentvec == MAP_FAILED || fake_sud_sysentvec == MAP_FAILED)
        die();

    if(copyout(fake_shellcore_sysentvec, offsets.sysentvec, 0x500) != 0x500)
        die();
    memcpy(fake_sud_sysentvec, fake_shellcore_sysentvec, 0x500);
    *((uint64_t*)(fake_shellcore_sysentvec + sv_table)) = fake_shellcore_ps5_sv_table;
    *((uint64_t*)(fake_sud_sysentvec + sv_table)) = fake_sud_ps5_sv_table;

    uint64_t fake_sysentvec_for_shellcore = (uint64_t)kmalloc(0x500);
    uint64_t fake_sysentvec_for_sud = (uint64_t)kmalloc(0x500);
    if (!fake_sysentvec_for_sud)
        die();
    if(copyin(fake_sysentvec_for_shellcore, fake_shellcore_sysentvec, 0x500) != 0x500)
        die();
    if(copyin(fake_sysentvec_for_sud, fake_sud_sysentvec, 0x500) != 0x500)
        die();

    uint64_t sud_sv_slot = (uint64_t)&((struct shared_area_layout*)shared_area_kernel)->sud_sysentvec;
    if (copyin(sud_sv_slot, &fake_sysentvec_for_sud,
               sizeof(fake_sysentvec_for_sud)) != sizeof(fake_sysentvec_for_sud))
        die();
    munmap(fake_shellcore_sysentvec, 0x500);
    munmap(fake_sud_sysentvec, 0x500);

    int shellcore_pid = find_proc("SceShellCore");
    if (shellcore_pid <= 0)
        die();

    uint64_t shellcore_proc = kernel_get_proc(shellcore_pid);
    if (!shellcore_proc)
        die();

    if(copyin(shellcore_proc + offsets.p_sysent, &fake_sysentvec_for_shellcore, 8) != 8)
        die();
    LOAD_LOG("kstuff-ng: DIAG H14 shellcore sysentvec swapped (pid %d)\n", shellcore_pid); diag_settle(120000);
#else
    copyin(offsets.sysentvec + 14, &(const uint16_t[1]){0xdeb7}, 2); //native sysentvec
    copyin(offsets.sysentvec_ps4 + 14, &(const uint16_t[1]){0xdeb7}, 2); //ps4 sysentvec
#endif
    if(no_tf)
    {
        // no-TF now has a ret-terminated CR0/FPU chain (the same one verifySuperBlock's key derivation already uses), so the FPKG crypto #GP hook can be armed here too.
        uint64_t xts_slot = offsets.crypt_singleton_array + 11*8 + 2*8;
        uint64_t hmac_slot = offsets.crypt_singleton_array + 11*8 + 9*8;
        uint64_t xts = kread8(xts_slot);
        uint64_t hmac = kread8(hmac_slot);
        int crypt_ok = (xts >> 48) == 0xffff && (hmac >> 48) == 0xffff;
        if(crypt_ok)
        {
            copyin(xts_slot + 6, &(const uint16_t[1]){0xdeb7}, 2); //crypt xts
            copyin(hmac_slot + 6, &(const uint16_t[1]){0xdeb7}, 2); //crypt hmac
            LOAD_LOG("kstuff-ng: DIAG H15 crypt singletons poisoned (no-TF) xts=0x%lx hmac=0x%lx\n",
                        (unsigned long)xts, (unsigned long)hmac);
        }
        else
            LOAD_LOG("kstuff-ng: DIAG H15 crypt poison skipped (no-TF) unexpected slots xts=0x%lx hmac=0x%lx\n",
                        (unsigned long)xts, (unsigned long)hmac);
        diag_settle(120000);
    }
    else
    {
        copyin(offsets.crypt_singleton_array + 11*8 + 2*8 + 6, &(const uint16_t[1]){0xdeb7}, 2); //crypt xts
        copyin(offsets.crypt_singleton_array + 11*8 + 9*8 + 6, &(const uint16_t[1]){0xdeb7}, 2); //crypt hmac
        LOAD_LOG("kstuff-ng: DIAG H15 crypt singletons poisoned (#GP hooks live)\n"); diag_settle(120000);
    }

    // Restore the regular SIGTRAP handler after r0gdb tracing.
    struct sigaction sa;
    sigaction(SIGBUS, 0, &sa);
    sigaction(SIGTRAP, &sa, 0);

    copyin(IDT+16*9+5, "\x8e", 1);
    copyin(IDT+16*179+5, "\x8e", 1);
    LOAD_LOG("kstuff-ng: DIAG H16 int9/int179 gates closed to userland; shellcore patches next\n"); diag_settle(120000);

    load_stamp("kernel hooks live");
#if KSTUFF_DIAG_SKIP_SHELLCORE
    // Leaves only the kernel hooks live, to measure their stability apart from the ShellCore patch set.
    LOAD_LOG("kstuff-ng: DIAG H17 skipping shellcore patches; hooks live, exiting\n"); diag_settle(120000);
    shellcore_patches = 0;
#endif
    if (shellcore_patches)
    {
        if (patch_shellcore(shellcore_patches, n_shellcore_patches))
        {
            notify("%s", shellcore_patch_failure ? shellcore_patch_failure
                                           : "failed to patch shellcore");
            if(fwver == 0x940 && get_kit_type() == KIT_RETAIL)
                return 1;
        }
    }

    load_stamp("shellcore patched");
    const char *console_type = sceKernelIsDevKit() ? "Devkit" : 
                               sceKernelIsTestKit() ? "Testkit" : 
                               "Retail";

    if(no_tf)
    {
        {
            // SblPfs:sx guards every PFS key call (verifyImage, SetKeys, ClearKey); same .data offset on 14.00 and 14.22.
            uint64_t lock = kdata_base + 0x2091250;
            uint64_t word = kread8(lock + 0x18);
            uint64_t gp_lock = shared_area_kernel + __builtin_offsetof(struct shared_area_layout, gp_probe.lock);
            // The offset comes from the 14.00 dump; on a firmware with a different .data layout this word belongs to something else, so prove it is the adaptive "SblPfs:sx".
            uint64_t name = kread8(lock);
            int lock_ok = name >= kdata_base && name < kdata_base + 0x2800000
                       && kread8(name) == 0x733a7366506c6253ull /* "SblPfs:s" */
                       && (kread8(name + 8) & 0xffff) == 0x0078 /* "x\0" */
                       && !(kread8(lock + 8) & 0x10)
                       && (word == 1 || (word >> 48) == 0xffff);
            if(!lock_ok)
            {
                klog_printf("kstuff-ng: DIAG SblPfs:sx not found at kdata+0x2091250 (name=0x%lx word=0x%lx); P2 hooks off\n",
                    (unsigned long)name, (unsigned long)word);
                lock = 0;
            }
            // P2 plants the poison only while an FPKG nmount is in flight, so just publish the lock to UELF.
            if(lock)
            {
                if(copyin(gp_lock, &lock, 8) == 8)
                    klog_printf("kstuff-ng: DIAG FPKG P2 lock SblPfs:sx 0x%lx (armed per nmount)\n", (unsigned long)lock);
                else
                    klog_printf("kstuff-ng: DIAG FPKG P2 lock publish failed\n");
            }
            // get_xts_index/get_cmac_index allocate from the bitmap at "kms"+0x88 under this sx; the 14.00 .data dump has it 0x10 below 14.22's lea target.
            static const uint64_t kms_offsets[] = { 0x2821968, 0x2821978 };
            uint64_t kms = 0;
            for(size_t i = 0; i < sizeof(kms_offsets) / sizeof(kms_offsets[0]) && !kms; i++)
            {
                uint64_t candidate = kdata_base + kms_offsets[i];
                uint64_t cand_name = kread8(candidate);
                uint64_t owner = kread8(candidate + 0x18);
                // Indices 0..0x6f are never free (put rejects them), which pins the bitmap offset too.
                // 14.22 keeps the "kms" literal at kdata+0x642289; staying inside the image never reads an unmapped page.
                if(cand_name >= kdata_base && cand_name < kdata_base + 0x2800000
                && (kread8(cand_name) & 0xffffffff) == 0x00736d6b /* "kms\0" */
                && !(kread8(candidate + 8) & 0x10) /* adaptive: owner-spin reads the poisoned owner */
                && (owner == 1 || (owner >> 48) == 0xffff)
                && kread8(candidate + 0x88) == 0
                && !(kread8(candidate + 0x90) & 0xffffffffffffull))
                    kms = candidate;
            }
            uint64_t idx_lock = shared_area_kernel + __builtin_offsetof(struct shared_area_layout, gp_probe.idx_lock);
            if(kms && copyin(idx_lock, &kms, 8) == 8)
                klog_printf("kstuff-ng: DIAG FPKG P2 index lock kms 0x%lx (kdata+0x%lx) bitmap[3]=0x%lx [4]=0x%lx\n",
                            (unsigned long)kms, (unsigned long)(kms - kdata_base),
                            (unsigned long)kread8(kms + 0xa0), (unsigned long)kread8(kms + 0xa8));
            else
                klog_printf("kstuff-ng: DIAG FPKG P2 index lock not found; get/put index hooks off\n");
        }
        {
            // "auth sm sx" brackets every authmgr SAMU call; same .data offset on 14.00 and 14.22, so prove name and class before UELF trusts it.
            uint64_t lock = kdata_base + 0x20a4648;
            uint64_t name = kread8(lock);
            uint64_t word = kread8(lock + 0x18);
            uint64_t p3 = shared_area_kernel + __builtin_offsetof(struct shared_area_layout, fself_p3);
            // fake_state is zero (TDS_INACTIVE): an owner whose td_state sits there is "not running", so sx_xlock sleeps on it instead of spinning.
            uint64_t fake_state = (p3 + __builtin_offsetof(struct kstuff_fself_p3, fake_state) + 15) & ~15ull;
            // Mailbox handle loaded by every authmgr call site, stack-protector guard sx_xlock copies to [rbp-0x30], shadow sx, fake owner.
            uint64_t addrs[4] = { kdata_base + 0xdec490, kdata_base + 0x2c6c310,
                                  p3 + __builtin_offsetof(struct kstuff_fself_p3, shadow), fake_state - 0x400 };
            uint64_t handle = kread8(addrs[0]);
            // Same name and class as the real lock (adaptive, recursion 0), and open (1) until UELF first takes the real one.
            struct kstuff_fself_p3_sx shadow = { name, (uint32_t)kread8(lock + 8), 0, 0, 1 };
            int lock_ok = fwver >= 0x1400
                       && name >= kdata_base && name < kdata_base + 0x2800000
                       && kread8(name) == 0x206d732068747561ull /* "auth sm " */
                       && (kread8(name + 8) & 0xffffff) == 0x007873 /* "sx\0" */
                       && (uint32_t)kread8(lock + 8) == 0x2330000
                       && (word == 1 || (word >> 48) == 0xffff)
                       && handle && handle < 0x100 && kread8(addrs[1]);
            if(lock_ok
            && copyin(addrs[2], &shadow, sizeof(shadow)) == sizeof(shadow)
            && copyin(p3 + __builtin_offsetof(struct kstuff_fself_p3, mailbox_handle), addrs, sizeof(addrs)) == sizeof(addrs)
            && copyin(p3 + __builtin_offsetof(struct kstuff_fself_p3, lock), &lock, 8) == 8)
            {
                // Every UELF entry plants the poison on a free word, and getppid is hooked.
                (void)getppid();
                klog_printf("kstuff-ng: DIAG FSELF P3 lock auth sm sx 0x%lx handle=%lu word=0x%lx (always armed)\n",
                            (unsigned long)lock, (unsigned long)handle, (unsigned long)kread8(lock + 0x18));
                // UELF watchdog clock: two UELF entries (getppid) 50 ms apart stamp the TSC; a failed stamp leaves the watchdog off.
                const uint64_t cal_req = p3 + __builtin_offsetof(struct kstuff_fself_p3, cal_req);
                const uint64_t cal_tsc = p3 + __builtin_offsetof(struct kstuff_fself_p3, cal_tsc);
                uint64_t tsc[2] = {0, 0};
                struct timespec ts[2];
                for(int i = 0; i < 2; i++)
                {
                    uint64_t one = 1;
                    if(i)
                        usleep(50000);
                    if(copyin(cal_req, &one, 8) != 8)
                        break;
                    clock_gettime(CLOCK_MONOTONIC, &ts[i]);
                    (void)getppid();
                    if(!kread8(cal_req))
                        tsc[i] = kread8(cal_tsc);
                }
                const uint64_t ns = tsc[1] ? (uint64_t)(ts[1].tv_sec - ts[0].tv_sec) * 1000000000ull
                                             + (uint64_t)ts[1].tv_nsec - (uint64_t)ts[0].tv_nsec : 0;
                uint64_t per_ms = tsc[0] && tsc[1] > tsc[0] && ns >= 1000000 ? (tsc[1] - tsc[0]) * 1000000ull / ns : 0;
                if(per_ms && copyin(p3 + __builtin_offsetof(struct kstuff_fself_p3, tsc_per_ms), &per_ms, 8) != 8)
                    per_ms = 0;
                klog_printf("kstuff-ng: DIAG FSELF P3 watchdog tsc_per_ms=%lu stuck_ms=%d watch_va=0x%lx (%s)\n",
                            (unsigned long)per_ms, KSTUFF_FSELF_P3_STUCK_MS,
                            (unsigned long)(p3 + __builtin_offsetof(struct kstuff_fself_p3, holder_tsc)),
                            per_ms ? "armed" : "off");
            }
            else
                klog_printf("kstuff-ng: DIAG FSELF P3 auth sm sx not found at kdata+0x20a4648 (name=0x%lx word=0x%lx handle=0x%lx); FSELF hooks off\n",
                            (unsigned long)name, (unsigned long)word, (unsigned long)handle);
        }
        {
            // No-TF ASLR disable across 14.00-14.42:
            // - 14.00-14.20: "rtld stats lock" mtx in dynlib_obj_create (before self_parse_phdrs)
            // - 14.22-14.42: "application lock" sx in exec_self_imgact's pre-ASLR helper (before VOP_UNLOCK)
            uint64_t lock = 0, vop_fn = 0, vop_str = 0;
            int is_mtx = 0;
            switch(fwver)
            {
            case 0x1400:
            case 0x1410: lock = kdata_base + 0x3070a18; vop_fn = kdata_base - 0x95a5d0; vop_str = kdata_base + 0xde67a0; is_mtx = 1; break;
            case 0x1420: lock = kdata_base + 0x3071828; vop_fn = kdata_base - 0x95a590; vop_str = kdata_base + 0xde67a0; is_mtx = 1; break;
            case 0x1422: lock = kdata_base + 0x2efdfd0; vop_fn = kdata_base - 0x634150; vop_str = kdata_base + 0x602e4e; break;
            case 0x1423: lock = kdata_base + 0x2efdfd0; vop_fn = kdata_base - 0x634150; vop_str = kdata_base + 0x5d9f79; break;
            case 0x1440: lock = kdata_base + 0x2efdfd0; vop_fn = kdata_base - 0x633120; vop_str = kdata_base + 0x5da5f1; break;
            case 0x1442: lock = kdata_base + 0x2efdfd0; vop_fn = kdata_base - 0x633120; vop_str = kdata_base + 0x6e08d6; break;
            }
            if(lock && vop_fn && vop_str)
            {
                uint64_t name = kread8(lock);
                uint64_t flags = kread8(lock + 8);
                uint64_t word = kread8(lock + 0x18);
                uint64_t guard = kdata_base + 0x2c6c310;
                uint64_t guard_val = kread8(guard);
                uint64_t vop_str_head = kread8(vop_str);
                int name_ok = name >= kdata_base && name < kdata_base + 0x2800000
                           && (is_mtx
                               ? (kread8(name) == 0x61747320646c7472ull /* "rtld sta" */
                               && kread8(name + 8) == 0x006b636f6c207374ull /* "ts lock\0" */)
                               : (kread8(name) == 0x746163696c707061ull /* "applicat" */
                               && kread8(name + 8) == 0x6b636f6c206e6f69ull /* "ion lock" */
                               && !(kread8(name + 16) & 0xff)));
                int aux_ok = is_mtx
                           ? ((uint32_t)vop_str_head <= 3)
                           : (vop_str_head == 0x646c6975422f3a57ull /* "W:/Build" */);
                int lock_ok = name_ok
                           && (flags & 0x10010) == 0x10000
                           && (word == (is_mtx ? 4ull : 1ull) || (word >> 48) == 0xffff)
                           && aux_ok
                           && guard_val;
                uint64_t aslr = shared_area_kernel + __builtin_offsetof(struct shared_area_layout, aslr_notf);
                uint64_t cfg[3] = { guard, vop_fn, vop_str };
                if(lock_ok
                && copyin(aslr + __builtin_offsetof(struct kstuff_aslr_notf, guard), cfg, sizeof(cfg)) == sizeof(cfg)
                && copyin(aslr + __builtin_offsetof(struct kstuff_aslr_notf, lock), &lock, sizeof(lock)) == sizeof(lock))
                    klog_printf("kstuff-ng: DIAG ASLR no-TF armed on %s 0x%lx (fn=0x%lx)\n",
                                is_mtx ? "rtld stats lock" : "application lock",
                                (unsigned long)lock, (unsigned long)vop_fn);
                else
                    klog_printf("kstuff-ng: DIAG ASLR no-TF skipped (name=0x%lx flags=0x%lx word=0x%lx guard=0x%lx aux=0x%lx)\n",
                                (unsigned long)name, (unsigned long)flags, (unsigned long)word,
                                (unsigned long)guard_val, (unsigned long)vop_str_head);
            }
            else
                klog_printf("kstuff-ng: DIAG ASLR no-TF unsupported on fw 0x%lx\n", (unsigned long)fwver);
        }
#if KSTUFF_KLOGK
        {
            // kern.msgbuf is Sony's "nanobug:PRIVLOG" ring in kdata .bss, not msgbufp (14.22 sysctl 0x806ba270 -> 0x809c02f0, appender
            // 0x809bfda0); its offsets are the same in the 14.00 .data dump.  Each check sets its own bit so a refusal says which
            // assumption broke.  Appenders run concurrently, so a torn snapshot (bits 0x80-0x800) is retried a few times.
            uint64_t base = kdata_base;
            uint64_t name = 0, flags = 0, owner = 0, total = 0, recidx = 0, wrap = 0, meta = 0;
            uint32_t fail = fwver >= 0x1400 && fwver <= 0x1442 ? 0 : 0x1;
            for(int attempt = 0; !(fail & 0x1) && attempt < 8; attempt++)
            {
                name = kread8(base + KLOGK_PL_MTX);
                flags = kread8(base + KLOGK_PL_MTX + 8);
                owner = kread8(base + KLOGK_PL_MTX + KLOGK_MTX_WORD);
                total = kread8(base + KLOGK_PL_TOTAL);
                recidx = kread8(base + KLOGK_PL_TOTAL + 8);
                wrap = kread8(base + KLOGK_PL_META);
                meta = kread8(base + KLOGK_PL_META + 8);
                const uint32_t pos = (uint32_t)(meta >> 32);
                const int name_in_range = name >= base && name < base + 0x2800000;
                uint32_t rec_fail = 0x200 | 0x400 | 0x800;
                if(recidx && !(recidx % KLOGK_PL_REC_LEN))
                {
                    // Last record: b0 12 00, len:24, tid:32, tsc:64, old_total:16, and its start bit in the bitmap.
                    const uint64_t r = recidx - KLOGK_PL_REC_LEN;
                    uint8_t rec[KLOGK_PL_REC_LEN];
                    for(int i = 0; i < KLOGK_PL_REC_LEN; i++)
                        rec[i] = (uint8_t)kread8(base + KLOGK_PL_REC + (r + i) % KLOGK_PL_REC_SIZE);
                    const uint32_t bitmap = (uint32_t)kread8(base + KLOGK_PL_BITMAP + r % KLOGK_PL_REC_SIZE / 32 * 4);
                    const uint32_t len = rec[3] | rec[4] << 8 | rec[5] << 16;
                    rec_fail = (rec[0] == 0xb0 && rec[1] == 0x12 && !rec[2] ? 0 : 0x200)
                             | (bitmap >> (r % 32) & 1 ? 0 : 0x400)
                             | (((rec[18] | rec[19] << 8) + len - total) & 0xffff ? 0x800 : 0);
                }
                else if(!recidx && !total)
                    rec_fail = 0;
                fail = (name_in_range ? 0 : 0x2)
                     | (name_in_range && kread8(name) == KLOGK_PL_NAME0 && kread8(name + 8) == KLOGK_PL_NAME1 ? 0 : 0x4)
                     // lock_classes[0] is mtx_spin; LO_INITIALIZED 0x10000 (14.00 reads 0x30100).
                     | (((uint32_t)flags >> 24 & 0xf) == 0 && (flags & 0x10000) ? 0 : 0x8)
                     | (owner == KLOGK_MTX_UNOWNED || (owner >> 48) == 0xffff ? 0 : 0x10)
                     | ((uint32_t)meta ? 0 : 0x20)
                     | (pos <= KLOGK_PL_TEXT_SIZE ? 0 : 0x40)
                     | (total == wrap * KLOGK_PL_TEXT_SIZE + pos ? 0 : 0x80)
                     | (recidx % KLOGK_PL_REC_LEN ? 0x100 : 0)
                     | rec_fail;
                if(!(fail & 0xf80))
                    break;
            }
            uint64_t slot = shared_area_kernel + __builtin_offsetof(struct shared_area_layout, klogk.kdata);
            if(!fail && copyin(slot, &base, 8) == 8)
                klog_printf("kstuff-ng: DIAG klogk privlog kdata+0x%x pos=0x%x wrap=%lu total=0x%lx rec=0x%lx (UELF lines: kstuff-k:)\n",
                            (unsigned int)KLOGK_PL_TEXT, (unsigned int)(meta >> 32), (unsigned long)wrap,
                            (unsigned long)total, (unsigned long)recidx);
            else
                klog_printf("kstuff-ng: DIAG klogk privlog refused fail=0x%x name=0x%lx flags=0x%lx owner=0x%lx meta=0x%lx wrap=%lu total=0x%lx rec=0x%lx; UELF lines off\n",
                            (unsigned int)fail, (unsigned long)name, (unsigned long)flags, (unsigned long)owner,
                            (unsigned long)meta, (unsigned long)wrap, (unsigned long)total, (unsigned long)recidx);
        }
#endif
    }
    r0gdb_restore_affinity();
    notify("Welcome To Kstuff NG 1.06 + SUD (Test by youss17x)\nPlayStation 5 FW: %x.%02x (%s) | Unofficial SUD Test\nBy EchoStretch, Drakmor, Pharaoh2k, Mart, ArkSama and Fuuko",
           (unsigned int)(fwver >> 8), (unsigned int)(fwver & 0xFF), console_type);
    return 0;
}
