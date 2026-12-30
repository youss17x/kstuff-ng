#include <string.h>
#include <errno.h>
#include <sys/syscall.h>
#include "fself.h"
#include "utils.h"
#include "structs.h"
#include "traps.h"
#include "log.h"
#include "syscall_fixes.h"
#include "klogk.h"

#ifndef FREEBSD

static uint64_t s_auth_info_for_dynlib[17] = {0x4900000000000002, 0x0000000000000000, 0x800000000000ff00, 0x0000000000000000, 0x0000000000000000, 0x7000700080000000, 0x8000000000000000, 0x0000000000000000, 0xf0000000ffff4000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000};
static uint64_t s_auth_info_for_exec[17] = {0x4400001084c2052d, 0x2000038000000000, 0x000000000000ff00, 0x0000000000000000, 0x0000000000000000, 0x4000400040000000, 0x4000000000000000, 0x0080000000000002, 0xf0000000ffff4000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000};

static uint64_t s_auth_info_for_dynlib_ps4[17] = {0x3100000000000002, 0x0000000000000000, 0x000000000000ff00, 0x0000000000000000, 0x0000000000000000, 0x3000300040000000, 0x4000000000000000, 0x0080000000000000, 0xf0000000ffff4000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000};
static uint64_t s_auth_info_for_exec_ps4[17] = {0x3100000000000001, 0x2000038000000000, 0x000000000000ff00, 0x0000000000000000, 0x0000000000000000, 0x4000400040000000, 0x4000000000000000, 0x0080000000000002, 0xf0000000ffff4000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000};

enum { SELF_BLOCK_SIZE = 16384 };

static int copy_decrypted_self_blocks(char* dmem, const uint64_t* src, const uint64_t* dst,
                                      uint64_t src_list, uint64_t dst_list, uint32_t count)
{
    uint64_t list_size = (uint64_t)count * sizeof(uint64_t);
    for(uint32_t i = 0; i < count; i++)
    {
        if(!uelf_dmem_range_valid(src[i], SELF_BLOCK_SIZE) ||
           !uelf_dmem_range_valid(dst[i], SELF_BLOCK_SIZE))
            return -1;
        /* Copying a block must not change descriptors needed by later blocks. */
        uint64_t dst_end = dst[i] + SELF_BLOCK_SIZE;
        if((dst[i] < src_list + list_size && src_list < dst_end) ||
           (dst[i] < dst_list + list_size && dst_list < dst_end))
            return -1;
    }

    for(uint32_t i = 0; i < count;)
    {
        uint64_t run_src = src[i];
        uint64_t run_dst = dst[i];
        size_t run_size = SELF_BLOCK_SIZE;

        if(run_src == run_dst)
        {
            while(i + 1 < count
               && src[i + 1] == run_src + run_size
               && dst[i + 1] == run_dst + run_size)
            {
                i++;
                run_size += SELF_BLOCK_SIZE;
            }
            i++;
            continue;
        }

        while(i + 1 < count
           && src[i + 1] == run_src + run_size
           && dst[i + 1] == run_dst + run_size)
        {
            i++;
            run_size += SELF_BLOCK_SIZE;
        }

        memmove(dmem + run_dst, dmem + run_src, run_size);
        i++;
    }
    return 0;
}

struct fself_header_info
{
    int is_fself;
    uint16_t e_type;
    int is_ps4;
    int authinfo_loaded;
    int have_authinfo;
    uint64_t authinfo_offset;
    uint64_t authinfo[17];
};

static struct
{
    uint64_t header;
    uint64_t cr3;
    uint32_t size;
    int valid;
    struct fself_header_info info;
} s_header_cache;

static struct
{
    uint64_t ctx;
    uint64_t cr3;
    uint64_t header;
    uint32_t size;
    uint64_t snapshot[8];
    int valid;
} s_context_cache;

static int copy_from_kernel_buffer(void* dst, uint64_t src, uint64_t src_end, uint64_t offset, size_t sz)
{
    if(src + offset < src || src + offset > src_end)
        return EFAULT;
    if(src + offset + sz < src + offset || src + offset + sz > src_end)
        return EFAULT;
    return copy_from_kernel(dst, src + offset, sz);
}

static int parse_header_fself(uint64_t header, uint32_t size, struct fself_header_info* info)
{
    uint64_t header_end = header + size;
    uint16_t header_size;
    uint16_t n_entries;
    memset(info, 0, sizeof(*info));
    if(header_end < header)
    {
        METRIC_INC(fself_header_parse_failures);
        return 0;
    }
    if(copy_from_kernel_buffer(&header_size, header, header_end, 12, sizeof(header_size))
    || copy_from_kernel_buffer(&n_entries, header, header_end, 24, sizeof(n_entries)))
    {
        METRIC_INC(fself_header_parse_failures);
        return 0;
    }
    uint64_t elf_offset = 32 + 32 * n_entries;
    uint64_t elf[8];
    if(copy_from_kernel_buffer(elf, header, header_end, elf_offset, sizeof(elf)))
    {
        METRIC_INC(fself_header_parse_failures);
        return 0;
    }
    info->e_type = elf[2];
    info->is_ps4 = (uint8_t)elf[1] < 2;
    uint64_t e_phoff = elf[4];
    uint16_t e_phnum = elf[7];
    uint64_t ph_size = 56ull * e_phnum;
    if(elf_offset > size || e_phoff > size - elf_offset
    || ph_size > size - elf_offset - e_phoff)
    {
        METRIC_INC(fself_header_parse_failures);
        return 0;
    }
    uint64_t ex_offset = elf_offset + e_phoff + ph_size;
    ex_offset = ((ex_offset - 1) | 15) + 1;
    uint64_t ex[4];
    if(copy_from_kernel_buffer(ex, header, header_end, ex_offset, sizeof(ex)))
    {
        METRIC_INC(fself_header_parse_failures);
        return 0;
    }
    if(ex[1] != 1) //not fself
    {
        METRIC_INC(fself_header_parse_not_fself);
        return 0;
    }
    info->is_fself = 1;
    /* Use SELF header_size (offset 12) so both NPDRM (+48) and non-NPDRM (+0)
     * FSELFs locate the embedded signature/authinfo block accurately. */
    uint64_t meta_offset = (header_size >= ex_offset + 64)
                         ? (uint64_t)header_size
                         : (ex_offset + 64 + 48);
    info->authinfo_offset = meta_offset + (uint64_t)n_entries * 80 + 80;
    METRIC_INC(fself_header_parse_fself);
    return info->is_fself;
}

static void load_header_fself_authinfo(uint64_t header, uint32_t size, struct fself_header_info* info)
{
    uint64_t header_end = header + size;
    uint64_t signature[18] = {0};

    METRIC_INC(fself_authinfo_loads);
    if(!copy_from_kernel_buffer(signature, header, header_end, info->authinfo_offset, sizeof(signature))
    && signature[0] == 0x88)
    {
        memcpy(info->authinfo, signature+1, 0x88);
        info->have_authinfo = 1;
        METRIC_INC(fself_authinfo_found);
    }
    info->authinfo_loaded = 1;
}

static struct fself_header_info* get_header_fself_info(uint64_t header, uint32_t size)
{
    if(!s_header_cache.valid || s_header_cache.header != header
       || s_header_cache.cr3 != cr3_phys || s_header_cache.size != size)
    {
        METRIC_INC(fself_header_cache_misses);
        s_header_cache.header = header;
        s_header_cache.cr3 = cr3_phys;
        s_header_cache.size = size;
        s_header_cache.valid = 1;
        parse_header_fself(header, size, &s_header_cache.info);
    }
    else
        METRIC_INC(fself_header_cache_hits);
    return &s_header_cache.info;
}

static int is_header_fself(uint64_t header, uint32_t size, uint16_t* e_type, int* is_ps4, uint64_t* authinfo, int* have_authinfo)
{
    struct fself_header_info* info = get_header_fself_info(header, size);
    if(!info->is_fself)
        return 0;
    if((authinfo || have_authinfo) && !info->authinfo_loaded)
        load_header_fself_authinfo(header, size, info);
    if(e_type)
        *e_type = info->e_type;
    if(is_ps4)
        *is_ps4 = info->is_ps4;
    if(authinfo)
        memcpy(authinfo, info->authinfo, sizeof(info->authinfo));
    if(have_authinfo)
        *have_authinfo = info->have_authinfo;
    return 1;
}

static int same_context_fself_info(uint64_t ctx, const uint64_t snapshot[8])
{
    return s_context_cache.valid
        && s_context_cache.ctx == ctx
        && s_context_cache.cr3 == cr3_phys
        && !memcmp(s_context_cache.snapshot, snapshot, sizeof(s_context_cache.snapshot));
}

static void remember_context_fself_info(uint64_t ctx, uint64_t header, uint32_t size,
                                        const uint64_t snapshot[8])
{
    s_context_cache.ctx = ctx;
    s_context_cache.cr3 = cr3_phys;
    s_context_cache.header = header;
    s_context_cache.size = size;
    memcpy(s_context_cache.snapshot, snapshot, sizeof(s_context_cache.snapshot));
    s_context_cache.valid = 1;
}

static int get_context_fself_info(uint64_t ctx, uint16_t* e_type, int* is_ps4, uint64_t* authinfo, int* have_authinfo)
{
    uint64_t ctx_data[8];
    if(!ctx)
        return 0;
    /* The kernel can reuse a context VA while changing its backing page. */
    if(copy_from_kernel(ctx_data, ctx, sizeof(ctx_data)))
        return 0;
    if(!same_context_fself_info(ctx, ctx_data))
    {
        METRIC_INC(fself_context_cache_misses);
        s_header_cache.valid = 0;
        remember_context_fself_info(ctx, ctx_data[7], (uint32_t)ctx_data[1], ctx_data);
    }
    else
        METRIC_INC(fself_context_cache_hits);
    return is_header_fself(s_context_cache.header, s_context_cache.size, e_type, is_ps4, authinfo, have_authinfo);
}

extern char doreti_iret[];
extern char sceSblAuthMgrSmIsLoadable2[];
extern char sceSblServiceMailbox[];
extern char sceSblServiceMailbox_lr_verifyHeader[];
extern char sceSblServiceMailbox_lr_loadSelfSegment[];
extern char sceSblServiceMailbox_lr_decryptSelfBlock[];
extern char sceSblServiceMailbox_lr_decryptMultipleSelfBlocks[];
extern char loadSelfSegment_watchpoint[];
extern char loadSelfSegment_watchpoint_lr[];
extern char loadSelfSegment_epilogue[];
extern char decryptSelfBlock_watchpoint_lr[];
extern char decryptSelfBlock_epilogue[];
extern char decryptMultipleSelfBlocks_watchpoint_lr[];
extern char decryptMultipleSelfBlocks_epilogue[];
extern char mini_syscore_header[];

enum
{
    WATCHPOINT_ARG_SCRATCH_QWORDS = 5,
    WATCHPOINT_DBGREGS_QWORDS = 7,
    WATCHPOINT_SAVE_QWORDS = WATCHPOINT_ARG_SCRATCH_QWORDS + WATCHPOINT_DBGREGS_QWORDS,
    WATCHPOINT_MAX_FRAME_QWORDS = 6,
};

static int set_dbgregs_for_watchpoint(uint64_t* regs, const uint64_t* dbgregs, size_t frame_size)
{
    uint64_t buf[WATCHPOINT_MAX_FRAME_QWORDS + WATCHPOINT_SAVE_QWORDS];
    size_t frame_qwords = frame_size / sizeof(uint64_t);
    size_t total_size = frame_size + WATCHPOINT_SAVE_QWORDS * sizeof(uint64_t);
    uint64_t new_rsp;
    struct dbgregs_snapshot snapshot;
    if(frame_qwords > WATCHPOINT_MAX_FRAME_QWORDS)
        return 0;
    if(peek_stack_checked(regs, buf, frame_size))
        return 0;
    if(snapshot_current_dbgregs_checked(&snapshot))
        return 0;
    /*
     * Leave outgoing-argument scratch below the saved debug registers so
     * callers that pass stack arguments via [rsp+...] (such as
     * decryptMultipleSelfBlocks) do not overwrite saved DR0..DR2, while
     * keeping the 96-byte shift 16-byte aligned.
     */
    memset(buf + frame_qwords, 0, WATCHPOINT_ARG_SCRATCH_QWORDS * sizeof(uint64_t));
    memcpy(buf + frame_qwords + WATCHPOINT_ARG_SCRATCH_QWORDS, snapshot.dr, sizeof(snapshot.dr));
    buf[frame_qwords + WATCHPOINT_ARG_SCRATCH_QWORDS + 6] = snapshot.had_dbregs;
    new_rsp = regs[RSP] - WATCHPOINT_SAVE_QWORDS * sizeof(uint64_t);
    if(copy_to_kernel(new_rsp, buf, total_size))
        return 0;
    if(install_dbgregs_checked(dbgregs, &snapshot))
    {
        /* The shifted frame overlaps the live frame at the old RSP. */
        (void)copy_to_kernel(regs[RSP], buf, frame_size);
        return 0;
    }
    regs[RSP] = new_rsp;
    return 1;
}

static int unset_dbgregs_for_watchpoint(uint64_t* regs)
{
    uint64_t dbgregs[WATCHPOINT_DBGREGS_QWORDS];
    if(peek_stack_tail_checked(regs, dbgregs,
                               WATCHPOINT_SAVE_QWORDS * sizeof(uint64_t),
                               WATCHPOINT_ARG_SCRATCH_QWORDS * sizeof(uint64_t),
                               sizeof(dbgregs)))
        return 0;
    if(restore_dbgregs_state_checked(dbgregs, dbgregs[6]))
        return 0;
    regs[RSP] += WATCHPOINT_SAVE_QWORDS * sizeof(uint64_t);
    return 1;
}

static uint64_t dbgregs_for_fself[6] = {
    (uint64_t)sceSblServiceMailbox, (uint64_t)sceSblAuthMgrSmIsLoadable2,
    (uint64_t) aslr_fix_start, 0,
    0, 0x415,
};

static uint64_t dbgregs_for_loadSelfSegment[6] = {
    (uint64_t)sceSblServiceMailbox, (uint64_t)loadSelfSegment_epilogue, 0, 0,
    0, 0x405,
};

static uint64_t dbgregs_for_decryptSelfBlock[6] = {
    (uint64_t)sceSblServiceMailbox, (uint64_t)decryptSelfBlock_epilogue, 0, 0,
    0, 0x405,
};

static uint64_t dbgregs_for_decryptMultipleSelfBlocks[6] = {
    (uint64_t)sceSblServiceMailbox, (uint64_t)decryptMultipleSelfBlocks_epilogue, 0, 0,
    0, 0x405,
};

void handle_fself_syscall(uint64_t* regs)
{
    if(uelf_is_no_tf())
        return;
    s_header_cache.valid = 0;
    s_context_cache.valid = 0;
	start_syscall_with_dbgregs(regs, dbgregs_for_fself);
}

void handle_fself_trap(uint64_t* regs, uint32_t trapno)
{
    if (trapno == 1)
    {
        char fself_header_backup[(48 + mini_syscore_header_size + 15) & -16];
        uint64_t self_header;
        if(peek_stack_checked(regs, fself_header_backup, sizeof(fself_header_backup)))
            return;
        /* TODO(FW_PORT): verify the SELF context register at this trap RIP. */
        if(kpeek64_checked(regs[(FWVER >= 0x800) ? RBX : R14] + 56, &self_header))
            return;
        if(copy_to_kernel(self_header, fself_header_backup + 40, mini_syscore_header_size))
            return;
        regs[RSP] += sizeof(fself_header_backup);
        regs[RIP] = *(uint64_t*)(fself_header_backup + sizeof(fself_header_backup) - 8);
    }
    else if(uelf_is_no_tf() && trapno == FSELF_P3_TRAP_RETURN)
        fself_p3_handle_return(regs);
}


int try_handle_fself_mailbox(uint64_t* regs, uint64_t lr)
{
    METRIC_TIME_START(start_cycles);
    int emulated = 0;
#define RETURN_FSELF_MAILBOX(value) do { METRIC_TIME(fself_mailbox_cycles_total, fself_mailbox_cycles_max, start_cycles); return (value); } while(0)
    /*
     * Telemetry shows the mailbox hot order is decryptSelfBlock, decryptMultipleSelfBlocks,
     * verifyHeader, then loadSelfSegment. Keep the common cases first and leave the logic unchanged.
     */
    if(lr == (uint64_t)sceSblServiceMailbox_lr_decryptSelfBlock)
    {
        METRIC_INC(fself_mailbox_decrypt_self_block);
        uint64_t ctx;
        /*
         * TODO(FW_PORT): recover ctx from the new mailbox caller at this LR.
         * Use the decompiler plus stack-frame disassembly to identify the
         * context argument; do not extend a version range by proximity.
         */
        if(FWVER >= 0x800)
            ctx = regs[R12];
        else if(FWVER >= 0x500 && FWVER <= 0x761)
        {
            if(kpeek64_checked(regs[RBP] - 192, &ctx))
                RETURN_FSELF_MAILBOX(0);
        }
        else if(kpeek64_checked(regs[RBP] - sceSblServiceMailbox_decryptSelfBlock_rsp_to_rbp +
                                sceSblServiceMailbox_decryptSelfBlock_rsp_to_self_context, &ctx))
            RETURN_FSELF_MAILBOX(0);
        if(get_context_fself_info(ctx, 0, 0, 0, 0))
        {
            uint64_t request[8];
            if(copy_from_kernel(request, regs[RDX], sizeof(request)))
                RETURN_FSELF_MAILBOX(0);
            uint32_t size = (uint32_t)request[6];
            if(size &&
               (!uelf_dmem_range_valid(request[1], size) ||
                !uelf_dmem_range_valid(request[2], size)))
                RETURN_FSELF_MAILBOX(0);
            if(size)
                memmove(DMEM+request[1], DMEM+request[2], size);
            regs[RSP] += sizeof(uint64_t);
            regs[RIP] = lr;
            regs[RAX] = 0;
            METRIC_INC(fself_mailbox_decrypt_self_block_emulated);
            emulated = 1;
        }
    }
    else if(lr == (uint64_t)sceSblServiceMailbox_lr_decryptMultipleSelfBlocks)
    {
        METRIC_INC(fself_mailbox_decrypt_multiple_self_blocks);
        uint64_t ctx;
        /* TODO(FW_PORT): verify the ctx register/stack slot at this exact LR. */
        if(FWVER >= 0x600)
        {
            if(kpeek64_checked(regs[RBP] - 208, &ctx))
                RETURN_FSELF_MAILBOX(0);
        }
        else if(FWVER >= 0x500 && FWVER <= 0x550)
        {
            if(kpeek64_checked(regs[RBP] - 216, &ctx))
                RETURN_FSELF_MAILBOX(0);
        }
        else
            ctx = regs[R13];
        if(get_context_fself_info(ctx, 0, 0, 0, 0))
        {
            uint64_t request[8];
            if(copy_from_kernel(request, regs[RDX], sizeof(request)))
                RETURN_FSELF_MAILBOX(0);
            uint32_t count = (uint32_t)request[5];
            uint64_t list_size = (uint64_t)count * sizeof(uint64_t);
            if(count &&
               (!uelf_dmem_range_valid(request[1], list_size) ||
                !uelf_dmem_range_valid(request[2], list_size)))
                RETURN_FSELF_MAILBOX(0);
            if(count)
            {
                uint64_t* src = (uint64_t*)(DMEM + request[1]);
                uint64_t* dst = (uint64_t*)(DMEM + request[2]);
                if(copy_decrypted_self_blocks(DMEM, src, dst, request[1], request[2],
                                              count))
                    RETURN_FSELF_MAILBOX(0);
            }
            regs[RSP] += sizeof(uint64_t);
            regs[RIP] = lr;
            regs[RAX] = 0;
            METRIC_INC(fself_mailbox_decrypt_multiple_self_blocks_emulated);
            emulated = 1;
        }
    }
    else if(lr == (uint64_t)sceSblServiceMailbox_lr_verifyHeader)
    {
        METRIC_INC(fself_mailbox_verify_header);
        /* TODO(FW_PORT): verify which preserved register owns self_context. */
        uint64_t self_context = regs[(FWVER >= 0x800) ? RBX : R14];
        uint64_t ctx_data[8];
        uint64_t self_header;
        uint32_t size;
        if(copy_u32_from_kernel(&size, regs[RDX] + 16))
            RETURN_FSELF_MAILBOX(0);
        if(kpeek64_checked(self_context + 56, &self_header))
            RETURN_FSELF_MAILBOX(0);
        s_header_cache.valid = 0;
        if(!is_header_fself(self_header, size, 0, 0, 0, 0))
            RETURN_FSELF_MAILBOX(FSELF_HANDLE_HANDLED);
        if(copy_from_kernel(ctx_data, self_context, sizeof(ctx_data)))
            RETURN_FSELF_MAILBOX(0);
        if(ctx_data[7] != self_header)
        {
            self_header = ctx_data[7];
            if(!is_header_fself(self_header, size, 0, 0, 0, 0))
                RETURN_FSELF_MAILBOX(FSELF_HANDLE_HANDLED);
        }
        remember_context_fself_info(self_context, self_header, size, ctx_data);
        char fself_header_backup[(48 + mini_syscore_header_size + 15) & -16];
        char mini_header[(mini_syscore_header_size + 15) & -16];
        uint32_t original_size = size;
        uint64_t trap_frame[6] = {
            (uint64_t)doreti_iret,
            MKTRAP(TRAP_FSELF, 1), 0, 0, 0, 0,
        };
        memcpy(fself_header_backup, trap_frame, 48);
        if(copy_from_kernel(fself_header_backup+48, self_header, mini_syscore_header_size))
            RETURN_FSELF_MAILBOX(0);
        if(copy_from_kernel(mini_header, (uint64_t)mini_syscore_header, mini_syscore_header_size))
            RETURN_FSELF_MAILBOX(0);
        if(copy_to_kernel(self_header, mini_header, mini_syscore_header_size))
            RETURN_FSELF_MAILBOX(0);
        size = mini_syscore_header_size;
        if(copy_u32_to_kernel(regs[RDX] + 16, size))
        {
            copy_to_kernel(self_header, fself_header_backup+48, mini_syscore_header_size);
            RETURN_FSELF_MAILBOX(0);
        }
        if(push_stack_checked(regs, fself_header_backup, sizeof(fself_header_backup)))
        {
            copy_to_kernel(self_header, fself_header_backup+48, mini_syscore_header_size);
            copy_u32_to_kernel(regs[RDX] + 16, original_size);
            RETURN_FSELF_MAILBOX(0);
        }
        METRIC_INC(fself_mailbox_verify_header_emulated);
        emulated = 1;
    }
    else if(lr == (uint64_t)sceSblServiceMailbox_lr_loadSelfSegment)
    {
        METRIC_INC(fself_mailbox_load_self_segment);
        uint64_t ctx;
        /*
         * TODO(FW_PORT): derive the loadSelfSegment context location from the
         * new caller at sceSblServiceMailbox_lr_loadSelfSegment.
         */
        if(FWVER >= 0x1000)
        {
            if(kpeek64_checked(regs[RBP] - 232, &ctx))
                RETURN_FSELF_MAILBOX(0);
        }
        else if(FWVER >= 0x900 && FWVER <= 0x960)
            ctx = regs[R14];
        else if(FWVER >= 0x800 && FWVER <= 0x860)
        {
            if(kpeek64_checked(regs[RBP] - 240, &ctx))
                RETURN_FSELF_MAILBOX(0);
        }
        else
            ctx = regs[RBX];
        if(get_context_fself_info(ctx, 0, 0, 0, 0))
        {
            regs[RSP] += sizeof(uint64_t);
            regs[RIP] = lr;
            regs[RAX] = 0;
            METRIC_INC(fself_mailbox_load_self_segment_emulated);
            emulated = 1;
        }
    }
    else
        RETURN_FSELF_MAILBOX(0);

    RETURN_FSELF_MAILBOX(FSELF_HANDLE_HANDLED | (emulated ? FSELF_HANDLE_EMULATED : 0));
#undef RETURN_FSELF_MAILBOX
}

/*
 * self_pager only retains 4 active sceSblAuthMgr contexts in its LRU cache.
 * When an unwired process (such as a system daemon with proc->appinfo == NULL)
 * loads more than 4 fake .sprx modules, earlier modules are evicted and a
 * later demand fault re-enters self_pager_activate -> sceSblAuthMgrAuthHeader
 * outside any hooked syscall. Setting the vm_map wire bit (0x4) during
 * dynlib_load_prx makes the kernel call vm_map_wire() on the fake .sprx
 * segments while kstuff's syscall hooks are armed, without affecting mmap().
 */
static void wire_dynlib_vm_map(void)
{
    uint64_t fw = FWVER;
    if(fw < 0x100 || fw >= 0x1400)
        return;

    /* Derived from sys_mlockall (proc->p_vmspace) and
     * application_on_exec_switched_vmspace (vm_map wire flag byte). */
    const uint64_t proc_vmspace_offset = 0x200;
    const uint64_t vm_map_wire_offset = fw < 0x105 ? 0x22c :
                                        fw < 0x600 ? 0x23c : 0x244;
    uint64_t td, frame, sysno, proc, vmspace;
    uint8_t flags;
    if(copy_current_thread_from_pcpu_cached(&td) || !td
    || copy_u64_from_kernel(&frame, td + td_frame) || !frame
    || copy_u64_from_kernel(&sysno, frame + iret_rax)
    || (uint32_t)sysno != SYS_dynlib_load_prx)
        return;
    if(copy_u64_from_kernel(&proc, td + td_proc) || !proc
    || copy_u64_from_kernel(&vmspace, proc + proc_vmspace_offset) || !vmspace
    || copy_from_kernel(&flags, vmspace + vm_map_wire_offset, sizeof(flags)))
        return;
    if(!(flags & 0x4))
    {
        flags |= 0x4;
        (void)copy_to_kernel(vmspace + vm_map_wire_offset, &flags, sizeof(flags));
    }
}

int try_handle_fself_trap(uint64_t* regs)
{
    METRIC_TIME_START(start_cycles);
    int emulated = 0;
#define RETURN_FSELF_TRAP(value) do { METRIC_TIME(fself_trap_cycles_total, fself_trap_cycles_max, start_cycles); return (value); } while(0)
    /*
     * The hot trap order is watchpoint, epilogue, then SmIsLoadable2.
     * Keep the common exact-RIP matches first.
     */
    if(regs[RIP] == (uint64_t)loadSelfSegment_watchpoint)
    {
        METRIC_INC(fself_trap_watchpoint);
        /*
         * TODO(FW_PORT): verify the watchpoint helper prologue push count and
         * destination register. 1.00-10.60 push 3 registers (frame[4], LR at
         * frame[3]); 11.00+ push 5 registers (frame[6], LR at frame[5]).
         */
        size_t frame_qwords = (FWVER >= 0x1100) ? 6 : 4;
        size_t frame_size = frame_qwords * sizeof(uint64_t);
        uint64_t frame[6];
        if(copy_from_kernel(frame, regs[RSP], frame_size))
            RETURN_FSELF_TRAP(FSELF_HANDLE_HANDLED);
        regs[(FWVER >= 0x800) ? RAX : R10] |= 0xffffull << 48;
        uint64_t lr = frame[frame_qwords - 1];
        if(lr == (uint64_t)loadSelfSegment_watchpoint_lr)
        {
            if(set_dbgregs_for_watchpoint(regs, dbgregs_for_loadSelfSegment, frame_size))
                emulated = 1;
            else
                RETURN_FSELF_TRAP(FSELF_HANDLE_HANDLED);
        }
        else if(lr == (uint64_t)decryptSelfBlock_watchpoint_lr)
        {
            if(set_dbgregs_for_watchpoint(regs, dbgregs_for_decryptSelfBlock, frame_size))
                emulated = 1;
            else
                RETURN_FSELF_TRAP(FSELF_HANDLE_HANDLED);
        }
        else if(lr == (uint64_t)decryptMultipleSelfBlocks_watchpoint_lr)
        {
            if(set_dbgregs_for_watchpoint(regs, dbgregs_for_decryptMultipleSelfBlocks, frame_size))
                emulated = 1;
            else
                RETURN_FSELF_TRAP(FSELF_HANDLE_HANDLED);
        }
        if(emulated)
            METRIC_INC(fself_trap_watchpoint_emulated);
    }
    else if(regs[RIP] == (uint64_t)loadSelfSegment_epilogue
         || regs[RIP] == (uint64_t)decryptSelfBlock_epilogue
         || regs[RIP] == (uint64_t)decryptMultipleSelfBlocks_epilogue)
    {
         METRIC_INC(fself_trap_epilogue);
         if(!unset_dbgregs_for_watchpoint(regs))
             RETURN_FSELF_TRAP(FSELF_HANDLE_HANDLED);
         METRIC_INC(fself_trap_epilogue_emulated);
         emulated = 1;
    }
    else if(regs[RIP] == (uint64_t)sceSblAuthMgrSmIsLoadable2)
    {
        METRIC_INC(fself_trap_is_loadable2);
        uint16_t e_type;
        int have_authinfo;
        uint64_t authinfo[17];
        int is_ps4;
        if(get_context_fself_info(regs[RDI], &e_type, &is_ps4, authinfo, &have_authinfo))
        {
            uint64_t ret_addr;
            uint64_t* p_authinfo;
            if(have_authinfo)
                p_authinfo = authinfo;
            else if(is_ps4)
            {
                if(e_type == 0xfe18)
                    p_authinfo = s_auth_info_for_dynlib_ps4;
                else
                    p_authinfo = s_auth_info_for_exec_ps4;
            }
            else
            {
                if(e_type == 0xfe18)
                    p_authinfo = s_auth_info_for_dynlib;
                else
                    p_authinfo = s_auth_info_for_exec;
            }
            if(copy_u64_from_kernel(&ret_addr, regs[RSP]))
                RETURN_FSELF_TRAP(FSELF_HANDLE_HANDLED);
            if(copy_to_kernel(regs[R8], p_authinfo, 0x88))
                RETURN_FSELF_TRAP(FSELF_HANDLE_HANDLED);
            if(copy_u16_to_kernel(regs[RDI] + 62, 0xdeb7))
                RETURN_FSELF_TRAP(FSELF_HANDLE_HANDLED);
            if(e_type == 0xfe18)
                wire_dynlib_vm_map();
            regs[RSP] += 8;
            regs[RIP] = ret_addr;
            regs[RAX] = 0;
            METRIC_INC(fself_trap_is_loadable2_emulated);
            emulated = 1;
        }
    }
    else
        RETURN_FSELF_TRAP(0);
    RETURN_FSELF_TRAP(FSELF_HANDLE_HANDLED | (emulated ? FSELF_HANDLE_EMULATED : 0));
#undef RETURN_FSELF_TRAP
}

/*
 * No-TF FSELF: every authmgr SAMU call is `sx_xlock(auth sm sx); mailbox;
 * sx_xunlock`.  The free lock word carries KSTUFF_FSELF_P3_FREE, so each
 * acquirer faults in sx_xlock; UELF takes the lock itself (HELD), unwinds to
 * the caller and either emulates the call or runs the real mailbox under a
 * return frame, then releases and resumes after the caller's unlock.  The
 * word is never left free while armed, so no FSELF call can slip past.
 * Contenders of a HELD lock are moved onto a shadow sx in the shared area
 * and sleep natively on its sleepqueue; a release that finds sleepers wakes
 * them through the caller's own `call sx_xunlock` aimed at the shadow, so the
 * real word is never natively unlocked.
 * Evidence and addresses: 14.22/fself-notf-14.00.md.
 */
extern char sceSblServiceMailbox_lr_sceSblAuthMgrSmFinalize[];

enum {
    FSELF_P3_BARRIER,
    FSELF_P3_FINALIZE,
    FSELF_P3_LOADABLE,
    FSELF_P3_VERIFY_HEADER,
    FSELF_P3_LOAD_SEGMENT,
    FSELF_P3_DECRYPT_BLOCK,
    FSELF_P3_DECRYPT_MULTI,
    FSELF_P3_OTHER,
};

enum {
    FSELF_P3_FAIL_WORD = 1 << 0,
    FSELF_P3_FAIL_PUSH = 1 << 1,
    FSELF_P3_FAIL_RETURN = 1 << 2,
    FSELF_P3_FAIL_HEADER = 1 << 3,
    FSELF_P3_FAIL_HEADER_PA = 1 << 4,
    FSELF_P3_FAIL_TABLE = 1 << 5,
    FSELF_P3_FAIL_BLOCK = 1 << 6,
    FSELF_P3_FAIL_AUTHINFO = 1 << 7,
    FSELF_P3_FAIL_FRAME = 1 << 8,
    FSELF_P3_FAIL_HANDOFF = 1 << 9,
    FSELF_P3_FAIL_WOKEN = 1 << 10,
    FSELF_P3_FAIL_XO = 1 << 11,
};

enum {
    /* sx_xlock frame: guard copy at rbp-0x30 below rbx/r12/r13/r14/r15, saved rbp, return address. */
    FSELF_P3_SX_GUARD = -0x30,
    /* sx_xlock's curthread copy: reloaded into r15 after every sleep and spin exit, CASed in as owner, and read for td_locks++ on success. */
    FSELF_P3_SX_OWNER = -0x50,
    /* td_locks (int16): sx_xlock's success path increments it, sx_xunlock decrements it and panics below zero. */
    FSELF_P3_TD_LOCKS = 0x112,
    /* Every site's sx_xlock and sx_xunlock calls are direct `call rel32`. */
    FSELF_P3_CALL_SIZE = 5,
    /* The barrier's lock return is `mov rdi,rbx` (3 bytes), then esi/edx zeroing and a tail jmp to sx_xunlock. */
    FSELF_P3_BARRIER_UNLOCK = 3,
    /* Only exclusive waiters: a healed word of 1|SHARED_WAITERS has no acquire path, and nothing takes this lock shared. */
    FSELF_P3_SX_WAITERS = 0x4,
    /* Return frame: doreti_iret, iret frame (MKTRAP, cs, rflags, site, td), swapped flag. */
    FSELF_P3_RET_FRAME = 7 * sizeof(uint64_t),
    FSELF_P3_MAX_BLOCKS = 8,
    /* Mailbox status a failed setup reports, so the caller takes its normal error path. */
    FSELF_P3_EIO = -5,
};

struct fself_p3_site
{
    /* Deltas from sceSblAuthMgrSmIsLoadable2 (14.22 0x80540360). */
    int16_t lock_ret;
    int16_t after_unlock;
    /* Request pointer: a register index, or a negative rbp offset. */
    int16_t request;
    uint8_t result;
    uint8_t kind;
};

static const struct fself_p3_site s_p3_sites[] = {
    { -0x105, 0, 0, 0, FSELF_P3_BARRIER },
    { -0x8a, -0x6a, R15, RBX, FSELF_P3_FINALIZE },
    { 0xfa, 0x11f, -0xb0, R15, FSELF_P3_LOADABLE },
    { 0x306, 0x32b, -0xb0, R14, FSELF_P3_VERIFY_HEADER },
    { 0x685, 0x6a5, R15, RBX, FSELF_P3_LOAD_SEGMENT },
    { 0xbfc, 0xc21, -0xb0, R13, FSELF_P3_DECRYPT_BLOCK },
    { 0x13bc, 0x13dd, R12, R14, FSELF_P3_DECRYPT_MULTI },
    { 0x1806, 0x182b, -0xf0, R12, FSELF_P3_OTHER },
    { 0x1927, 0x194c, -0xf0, R15, FSELF_P3_OTHER },
    { 0x1b20, 0x1b41, R12, R12, FSELF_P3_OTHER },
    { 0x1c50, 0x1c70, RBX, RBX, FSELF_P3_OTHER },
    { 0x1e18, 0x1e3d, -0xb0, R15, FSELF_P3_OTHER },
};

enum { FSELF_P3_SITES = sizeof(s_p3_sites) / sizeof(s_p3_sites[0]) };

#if KSTUFF_KLOGK
/* Same names as kstuff's relay ("kstuff-ng: DIAG P3 ev"), so kstuff-k lines read alike. */
static const char* const s_p3_site_names[] = { "barrier", "finalize", "loadable", "verify", "segment", "block",
                                               "multi", "x400", "x401", "x600", "x601", "x700" };
_Static_assert(sizeof(s_p3_site_names) / sizeof(s_p3_site_names[0]) == FSELF_P3_SITES, "one name per site");
static const char* const s_p3_outcome_names[] = { "native", "emulated", "denied", "swapped", "return", "xo",
                                                   "stuck", "strand" };

/* Counters with their own kstuff-k line; `every` = 0 logs only n = 1, 2, 4, ... (they can storm). */
static const struct
{
    uint16_t offset;
    uint8_t every;
    char name[9];
} s_p3_klog_counters[] = {
    { __builtin_offsetof(struct kstuff_fself_p3, sleeps), 1, "sleep" },
    { __builtin_offsetof(struct kstuff_fself_p3, wakes), 1, "wake" },
    { __builtin_offsetof(struct kstuff_fself_p3, restarts), 1, "restart" },
    { __builtin_offsetof(struct kstuff_fself_p3, handoffs), 1, "handoff" },
    { __builtin_offsetof(struct kstuff_fself_p3, heals), 1, "heal" },
    { __builtin_offsetof(struct kstuff_fself_p3, ctx_alias), 1, "alias" },
    { __builtin_offsetof(struct kstuff_fself_p3, woken_giant), 1, "giant" },
    { __builtin_offsetof(struct kstuff_fself_p3, handovers), 0, "handover" },
    { __builtin_offsetof(struct kstuff_fself_p3, rearms), 0, "rearm" },
    { __builtin_offsetof(struct kstuff_fself_p3, spins), 0, "spin" },
    { __builtin_offsetof(struct kstuff_fself_p3, acquired), 0, "acquired" },
    { __builtin_offsetof(struct kstuff_fself_p3, copy_tries), 0, "copy" },
};

static void fself_p3_klog_count(const uint64_t* counter, uint64_t n)
{
    const uint64_t offset = (uint64_t)((const char*)counter - (const char*)&shared_area.fself_p3);
    for(size_t i = 0; i < sizeof(s_p3_klog_counters) / sizeof(s_p3_klog_counters[0]); i++)
        if(s_p3_klog_counters[i].offset == offset)
        {
            if(s_p3_klog_counters[i].every || klogk_sampled(n))
                KLOGK(KLOGK_ROUTINE, "P3 %s n=%lu holder=%lx", s_p3_klog_counters[i].name, n,
                      __atomic_load_n(&shared_area.fself_p3.holder, __ATOMIC_RELAXED));
            return;
        }
}
#endif

static int fself_p3_layout_ok(void)
{
    const uint64_t base = (uint64_t)sceSblAuthMgrSmIsLoadable2;
    // The five mailbox returns kstuff already knows must sit at the 14.22 deltas, or no site address is trusted.
    return FWVER >= 0x1400 && FWVER <= 0x1442
        && (uint64_t)sceSblServiceMailbox_lr_sceSblAuthMgrSmFinalize == base - 0x78
        && (uint64_t)sceSblServiceMailbox_lr_verifyHeader == base + 0x31c
        && (uint64_t)sceSblServiceMailbox_lr_loadSelfSegment == base + 0x697
        && (uint64_t)sceSblServiceMailbox_lr_decryptSelfBlock == base + 0xc12
        && (uint64_t)sceSblServiceMailbox_lr_decryptMultipleSelfBlocks == base + 0x13ce;
}

static uint64_t* fself_p3_word(void)
{
    uint64_t pa = __atomic_load_n(&shared_area.fself_p3.word_pa, __ATOMIC_ACQUIRE);
    if(!pa)
    {
        uint64_t lock = __atomic_load_n(&shared_area.fself_p3.lock, __ATOMIC_ACQUIRE);
        uint64_t limit;
        if(!lock || !fself_p3_layout_ok()
        || !virt2phys(lock + 0x18, &pa, &limit) || limit - pa < 8)
            return NULL;
        __atomic_store_n(&shared_area.fself_p3.word_pa, pa, __ATOMIC_RELEASE);
    }
    return (uint64_t*)__builtin_assume_aligned(DMEM + pa, 8);
}

static void fself_p3_fail(uint64_t failure)
{
    __atomic_store_n(&shared_area.fself_p3.last_failure, failure, __ATOMIC_RELEASE);
    KLOGK(KLOGK_URGENT, "P3 fail 0x%lx", failure);
}

static void fself_p3_count(uint64_t* counter)
{
#if KSTUFF_KLOGK
    fself_p3_klog_count(counter, __atomic_add_fetch(counter, 1, __ATOMIC_RELAXED));
#else
    __atomic_fetch_add(counter, 1, __ATOMIC_RELAXED);
#endif
}

/* Trace outcomes; the relay (and kstuff-k) print them by name, in this order. */
enum {
    FSELF_P3_EV_NATIVE,
    FSELF_P3_EV_EMULATED,
    FSELF_P3_EV_DENIED,
    FSELF_P3_EV_SWAPPED,
    FSELF_P3_EV_RETURN,
    FSELF_P3_EV_XO,
    /* Watchdog: HELD past the limit (id = holder td low bits, value = age ms), shadow sleepers with no holder (value = age ms). */
    FSELF_P3_EV_STUCK,
    FSELF_P3_EV_STRAND,
    FSELF_P3_EV_COUNT,
};

/* Site recorded for watchdog events that belong to no call site. */
enum { FSELF_P3_SITE_NONE = 0xff };

#if KSTUFF_KLOGK
_Static_assert(sizeof(s_p3_outcome_names) / sizeof(s_p3_outcome_names[0]) == FSELF_P3_EV_COUNT,
               "one name per trace outcome");

static const char* fself_p3_site_name(uint8_t site)
{
    return site < FSELF_P3_SITES ? s_p3_site_names[site] : "-";
}
#endif

static void fself_p3_trace(uint8_t site, uint8_t outcome, uint32_t id, uint16_t count, uint32_t value)
{
    uint64_t seq = __atomic_fetch_add(&shared_area.fself_p3.trace_seq, 1, __ATOMIC_ACQ_REL);
    struct kstuff_fself_p3_event* ev = &shared_area.fself_p3.trace[seq % SHARED_FSELF_P3_TRACE_SLOTS];
    ev->tsc = (uint32_t)(uelf_rdtsc() >> 16);
    ev->site = site;
    ev->outcome = outcome;
    ev->count = count;
    ev->id = id;
    ev->value = value;
    // A refused request, a nonzero SAMU status or a watchdog report is what a hang/denial post-mortem looks for first.
    KLOGK(outcome == FSELF_P3_EV_DENIED || outcome == FSELF_P3_EV_STUCK || outcome == FSELF_P3_EV_STRAND
          || (outcome == FSELF_P3_EV_RETURN && value) ? KLOGK_URGENT : KLOGK_ROUTINE,
          "P3 %s %s id=%u n=%u v=0x%x", fself_p3_site_name(site),
          outcome < FSELF_P3_EV_COUNT ? s_p3_outcome_names[outcome] : "?", id, (unsigned int)count, value);
}

/* UELF took the real lock for td at site index: the watchdog times the hold from here. */
static void fself_p3_note_holder(uint64_t td, int index)
{
    __atomic_store_n(&shared_area.fself_p3.holder, td, __ATOMIC_RELEASE);
    __atomic_store_n(&shared_area.fself_p3.holder_site, (uint64_t)index, __ATOMIC_RELAXED);
    __atomic_store_n(&shared_area.fself_p3.holder_tsc, uelf_rdtsc() | 1, __ATOMIC_RELEASE);
}

/*
 * Runs on every UELF entry.  A HELD real lock older than KSTUFF_FSELF_P3_STUCK_MS
 * means its holder never came back (every later authmgr call, system ones too,
 * then parks forever); flagged shadow sleepers while the real lock is not HELD
 * have nobody to wake them.  Each is counted once and traced, and the stuck age
 * keeps growing in the shared area for the relay.
 */
#if KSTUFF_KLOGK
/* kstuff-k line when a watchdog age reaches 1, 2, 4, 8 ... s, once however many CPUs see it: the relay is not scheduled during a game. */
static int fself_p3_watch_due(uint64_t* logged, uint64_t age_ms)
{
    const uint64_t age_s = age_ms / 1000;
    uint64_t last = __atomic_load_n(logged, __ATOMIC_RELAXED);
    return age_s > last && klogk_sampled(age_s)
        && __atomic_compare_exchange_n(logged, &last, age_s, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}
#endif

static void fself_p3_watchdog(uint64_t real)
{
    struct kstuff_fself_p3* p3 = &shared_area.fself_p3;
    const uint64_t per_ms = __atomic_load_n(&p3->tsc_per_ms, __ATOMIC_RELAXED);
    if(!per_ms)
        return;
    const uint64_t now = uelf_rdtsc();
    const uint64_t limit = KSTUFF_FSELF_P3_STUCK_MS * per_ms;
    const int held = (real & ~0xfull) == KSTUFF_FSELF_P3_HELD;
    const uint64_t since = held ? __atomic_load_n(&p3->holder_tsc, __ATOMIC_ACQUIRE) : 0;
    /* Another CPU can stamp holder_tsc after now was read, so now - since would wrap. */
    if(since && now > since && now - since > limit)
    {
        const uint64_t age = (now - since) / per_ms;
        __atomic_store_n(&p3->stuck_age_ms, age, __ATOMIC_RELAXED);
        uint64_t reported = __atomic_load_n(&p3->stuck_reported, __ATOMIC_RELAXED);
        if(reported != since
        && __atomic_compare_exchange_n(&p3->stuck_reported, &reported, since, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        {
            const uint64_t td = __atomic_load_n(&p3->holder, __ATOMIC_ACQUIRE);
            const uint64_t site = __atomic_load_n(&p3->holder_site, __ATOMIC_RELAXED);
            __atomic_store_n(&p3->stuck_td, td, __ATOMIC_RELAXED);
            __atomic_store_n(&p3->stuck_site, site, __ATOMIC_RELAXED);
            __atomic_store_n(&p3->stuck_logged_s, 0, __ATOMIC_RELAXED);
            fself_p3_count(&p3->stuck_holds);
            fself_p3_trace((uint8_t)site, FSELF_P3_EV_STUCK, (uint32_t)td, 0, (uint32_t)age);
        }
#if KSTUFF_KLOGK
        if(fself_p3_watch_due(&p3->stuck_logged_s, age))
            KLOGK(KLOGK_URGENT, "P3 watchdog stuck td=%lx site=%s age_ms=%lu word=%lx shadow=%lx holds=%lu",
                  __atomic_load_n(&p3->holder, __ATOMIC_RELAXED),
                  fself_p3_site_name((uint8_t)__atomic_load_n(&p3->holder_site, __ATOMIC_RELAXED)), age, real,
                  __atomic_load_n(&p3->shadow.word, __ATOMIC_RELAXED),
                  __atomic_load_n(&p3->stuck_holds, __ATOMIC_RELAXED));
#endif
    }
    const uint64_t s = __atomic_load_n(&p3->shadow.word, __ATOMIC_RELAXED);
    uint64_t first = __atomic_load_n(&p3->strand_since, __ATOMIC_RELAXED);
    if(!(s & FSELF_P3_SX_WAITERS) || held)
    {
        if(first)
            __atomic_store_n(&p3->strand_since, 0, __ATOMIC_RELAXED);
        return;
    }
    if(!first)
    {
        __atomic_compare_exchange_n(&p3->strand_since, &first, now | 1, 0,
                                    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        return;
    }
    /* strand_since has the same race. */
    if(now <= first)
        return;
    uint64_t reported = __atomic_load_n(&p3->strand_reported, __ATOMIC_RELAXED);
    if(now - first > limit && reported != first
    && __atomic_compare_exchange_n(&p3->strand_reported, &reported, first, 0,
                                   __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
    {
        __atomic_store_n(&p3->strand_shadow, s, __ATOMIC_RELAXED);
        __atomic_store_n(&p3->strand_word, real, __ATOMIC_RELAXED);
        __atomic_store_n(&p3->strand_logged_s, 0, __ATOMIC_RELAXED);
        fself_p3_count(&p3->strands);
        fself_p3_trace(FSELF_P3_SITE_NONE, FSELF_P3_EV_STRAND, 0, 0, (uint32_t)((now - first) / per_ms));
    }
#if KSTUFF_KLOGK
    if(now - first > limit && fself_p3_watch_due(&p3->strand_logged_s, (now - first) / per_ms))
        KLOGK(KLOGK_URGENT, "P3 watchdog strand age_ms=%lu shadow=%lx word=%lx holder=%lx strands=%lu",
              (now - first) / per_ms, s, real, __atomic_load_n(&p3->holder, __ATOMIC_RELAXED),
              __atomic_load_n(&p3->strands, __ATOMIC_RELAXED));
#endif
}

/* TSC calibration handshake with kstuff: it sets cal_req and enters UELF; the first entry that sees it stamps cal_tsc. */
static void fself_p3_calibrate(void)
{
    uint64_t req = 1;
    if(__atomic_load_n(&shared_area.fself_p3.cal_req, __ATOMIC_RELAXED) == 1)
    {
        const uint64_t now = uelf_rdtsc();
        if(__atomic_compare_exchange_n(&shared_area.fself_p3.cal_req, &req, 0, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            __atomic_store_n(&shared_area.fself_p3.cal_tsc, now, __ATOMIC_RELEASE);
    }
}

void fself_p3_rearm(void)
{
    fself_p3_calibrate();
    uint64_t* word = fself_p3_word();
    if(!word)
        return;
    uint64_t expected = 1;
    const uint64_t real = __atomic_load_n(word, __ATOMIC_RELAXED);
    // Only a native free word is re-poisoned; HELD, FREE and real owners are left alone.
    if(real == 1
    && __atomic_compare_exchange_n(word, &expected, KSTUFF_FSELF_P3_FREE, 0,
                                   __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        fself_p3_count(&shared_area.fself_p3.rearms);
    fself_p3_watchdog(real);
}

/*
 * Shadow sx protocol (contenders of a HELD real lock sleep natively on it):
 *   1          real lock free (or about to be); a parked thread takes it and is trapped as woken
 *   fake[|4]   real lock HELD; sleepers present when bit 2 is set
 *   td|4       a releasing holder owns it for the native sx_xunlock that wakes the sleepers
 *   WOKEN[|4]  a woken contender took it; UELF moves it on at its td_locks++ fault
 * Sleepers only ever flag a fake or td owner, and every release that sees a flagged fake owner
 * wakes them, so no sleeper is stranded while the real lock is HELD.
 */
static uint64_t* fself_p3_shadow_word(void)
{
    return &shared_area.fself_p3.shadow.word;
}

/*
 * Frees the real lock, then the shadow.  With sleepers on the shadow and a
 * thread `td` that will run the native unlock, `td` becomes the shadow's
 * exclusive owner (td_locks++ to pair with sx_xunlock's td_locks--) and 1 is
 * returned; the caller must then resume `td` at an sx_xunlock(shadow) call.
 */
static int fself_p3_release_locks(uint64_t td)
{
    uint64_t* word = fself_p3_word();
    const uint64_t since = __atomic_exchange_n(&shared_area.fself_p3.holder_tsc, 0, __ATOMIC_ACQ_REL);
    if(since)
    {
        // Only the holder releases, so this read-compare-store has no competing writer.
        const uint64_t held = uelf_rdtsc() - since;
        if(held > __atomic_load_n(&shared_area.fself_p3.max_hold_ticks, __ATOMIC_RELAXED))
        {
            __atomic_store_n(&shared_area.fself_p3.max_hold_ticks, held, __ATOMIC_RELAXED);
            __atomic_store_n(&shared_area.fself_p3.max_hold_site,
                             __atomic_load_n(&shared_area.fself_p3.holder_site, __ATOMIC_RELAXED),
                             __ATOMIC_RELAXED);
        }
    }
    __atomic_store_n(&shared_area.fself_p3.holder, 0, __ATOMIC_RELEASE);
    if(word)
    {
        uint64_t old = __atomic_load_n(word, __ATOMIC_ACQUIRE);
        for(;;)
        {
            if((old & ~0xfull) != KSTUFF_FSELF_P3_HELD)
            {
                fself_p3_fail(FSELF_P3_FAIL_WORD);
                break;
            }
            // Contenders park on the shadow, so bits here come only from native-owner periods; the next native owner's unlock wakes them.
            uint64_t next = (old & FSELF_P3_SX_WAITERS)
                          ? 1 | (old & FSELF_P3_SX_WAITERS) : KSTUFF_FSELF_P3_FREE;
            if(__atomic_compare_exchange_n(word, &old, next, 0,
                                           __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            {
                if(next != KSTUFF_FSELF_P3_FREE)
                    fself_p3_count(&shared_area.fself_p3.heals);
                break;
            }
        }
    }
    else
        fself_p3_fail(FSELF_P3_FAIL_WORD);
    const uint64_t fake = shared_area.fself_p3.fake_owner;
    uint64_t* shadow = fself_p3_shadow_word();
    uint16_t locks;
    // Read before committing, so a handoff never fails after the shadow names td as owner.
    if(td && copy_u16_from_kernel(&locks, td + FSELF_P3_TD_LOCKS))
        td = 0;
    uint64_t s = __atomic_load_n(shadow, __ATOMIC_ACQUIRE);
    for(;;)
    {
        if((s & ~0xfull) != fake)
            return 0;
        // Without a thread to run the wakeup, flagged sleepers stay parked until the next release sees them.
        if((s & FSELF_P3_SX_WAITERS) && !td)
            return 0;
        uint64_t next = (s & FSELF_P3_SX_WAITERS) ? td | (s & FSELF_P3_SX_WAITERS) : 1;
        if(__atomic_compare_exchange_n(shadow, &s, next, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        {
            if(next == 1)
                return 0;
            if(copy_u16_to_kernel(td + FSELF_P3_TD_LOCKS, (uint16_t)(locks + 1)))
            {
                // Undo, keeping any flag a sleeper added meanwhile; the next release wakes them.
                uint64_t owned = next;
                while(!__atomic_compare_exchange_n(shadow, &owned, fake | (owned & 0xf), 0,
                                                   __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)
                   && (owned & ~0xfull) == td)
                    ;
                fself_p3_fail(FSELF_P3_FAIL_HANDOFF);
                return 0;
            }
            fself_p3_count(&shared_area.fself_p3.handoffs);
            return 1;
        }
    }
}

/* Resumes the holder at a `call sx_xunlock` whose rdi load is behind it, pointed at the shadow. */
static void fself_p3_resume_shadow_unlock(uint64_t* regs, uint64_t call)
{
    regs[RIP] = call;
    regs[RDI] = shared_area.fself_p3.shadow_va;
    regs[RSI] = 0;
    regs[RDX] = 0;
}

/* Give-up path: frees a HELD this thread still owns; sleepers stay parked until the next normal release. */
static void fself_p3_release_if_holder(void)
{
    uint64_t current;
    if(!copy_current_thread_from_pcpu_cached(&current) && current
    && __atomic_load_n(&shared_area.fself_p3.holder, __ATOMIC_ACQUIRE) == current)
        (void)fself_p3_release_locks(0);
}

static int fself_p3_site_for(uint64_t ret)
{
    const uint64_t base = (uint64_t)sceSblAuthMgrSmIsLoadable2;
    for(int i = 0; i < FSELF_P3_SITES; i++)
        if(ret == base + s_p3_sites[i].lock_ret)
            return i;
    return -1;
}

static uint64_t fself_p3_request(const uint64_t* regs, const struct fself_p3_site* site)
{
    if(site->request < 0)
        return regs[RBP] + site->request;
    return regs[site->request];
}

static uint64_t fself_p3_after_unlock(const struct fself_p3_site* site)
{
    return (uint64_t)sceSblAuthMgrSmIsLoadable2 + site->after_unlock;
}

static struct kstuff_fself_p3_ctx* fself_p3_find(uint64_t id)
{
    for(int i = 0; i < SHARED_FSELF_P3_CTX_SLOTS; i++)
        if(shared_area.fself_p3.ctxs[i].ctx && shared_area.fself_p3.ctxs[i].id == id)
            return &shared_area.fself_p3.ctxs[i];
    return NULL;
}

/*
 * The SAMU context id alone marks an FSELF context: SAMU only issued it for a
 * swapped mini-syscore header, so it cannot serve any load or decrypt of the
 * real file.  The pager's context struct need not be the one verifyHeader
 * saw (fself3: IsLoadable2, keyed by id, matched the eboot while every load,
 * keyed by pointer too, went to SAMU), so a different pointer is only counted.
 */
static int fself_p3_is_fself_ctx(uint64_t ctx, uint64_t id)
{
    struct kstuff_fself_p3_ctx* entry = fself_p3_find(id);
    if(entry && entry->ctx != ctx)
        fself_p3_count(&shared_area.fself_p3.ctx_alias);
    return entry != NULL;
}

static int fself_p3_forget(uint64_t id)
{
    struct kstuff_fself_p3_ctx* entry = fself_p3_find(id);
    if(!entry)
        return 0;
    entry->ctx = 0;
    __atomic_fetch_sub(&shared_area.fself_p3.live_ctx, 1, __ATOMIC_RELAXED);
    return 1;
}

static void fself_p3_remember(uint64_t ctx, uint64_t id)
{
    for(int i = 0; i < SHARED_FSELF_P3_CTX_SLOTS; i++)
    {
        if(!shared_area.fself_p3.ctxs[i].ctx)
        {
            shared_area.fself_p3.ctxs[i].id = id;
            shared_area.fself_p3.ctxs[i].ctx = ctx;
            fself_p3_count(&shared_area.fself_p3.live_ctx);
            return;
        }
    }
    fself_p3_fail(FSELF_P3_FAIL_TABLE);
}

/*
 * Normal release of a site call: regs are the caller's state with the result
 * register set and rip at after_unlock.  Shadow sleepers are woken by running
 * the caller's own `call sx_xunlock` (after_unlock - 5; rdi/esi/edx are
 * loaded before it) on the shadow instead of the real lock.
 */
static void fself_p3_release(uint64_t* regs, const struct fself_p3_site* site, uint64_t td)
{
    if(fself_p3_release_locks(td))
        fself_p3_resume_shadow_unlock(regs, fself_p3_after_unlock(site) - FSELF_P3_CALL_SIZE);
}

/* Skips the mailbox call and the caller's unlock, as if SAMU had returned `status`. */
static void fself_p3_finish(uint64_t* regs, const struct fself_p3_site* site, uint32_t status,
                            uint64_t td)
{
    regs[site->result] = status;
    regs[RIP] = fself_p3_after_unlock(site);
    fself_p3_release(regs, site, td);
}

_Static_assert(SHARED_FSELF_P3_HDR_BACKUP == mini_syscore_header_size,
               "header backup must hold the mini-syscore header");

/* Runs the real mailbox; its `ret` lands on doreti_iret's iretq with CS=0, whose #GP reaches fself_p3_handle_return. */
static int fself_p3_call_mailbox(uint64_t* regs, int index, uint64_t td, uint64_t request,
                                 int swapped)
{
    uint64_t handle;
    if(kpeek64_checked(shared_area.fself_p3.mailbox_handle, &handle))
        return 0;
    const uint64_t frame[FSELF_P3_RET_FRAME / sizeof(uint64_t)] = {
        (uint64_t)doreti_iret,
        MKTRAP(TRAP_FSELF, FSELF_P3_TRAP_RETURN), 0, 0, index, td,
        swapped,
    };
    // 56 bytes keep rsp at 8 mod 16 on mailbox entry, as after a `call`; the header backup stays off this (page-fault-deep) stack.
    if(push_stack_checked(regs, frame, sizeof(frame)))
        return 0;
    regs[RDI] = handle;
    regs[RSI] = request;
    regs[RDX] = request;
    regs[RIP] = (uint64_t)sceSblServiceMailbox;
    fself_p3_count(&shared_area.fself_p3.passthrough);
    // Every SAMU call kstuff lets through (signed modules, swapped FSELF verifyHeader): the last one before a hang names the site.
#if KSTUFF_KLOGK
    uint64_t repeat = 0;
    if(!swapped)
    {
        // One idle system thread passes ~30 signed calls/s through; repeats of the same thread and site are logged at n = 1, 2, 4, ...
        const uint64_t key = td ^ (uint64_t)index;
        if(__atomic_exchange_n(&shared_area.klogk.bulk_last, key, __ATOMIC_RELAXED) == key)
            repeat = __atomic_add_fetch(&shared_area.klogk.bulk_repeats, 1, __ATOMIC_RELAXED);
        else
            __atomic_store_n(&shared_area.klogk.bulk_repeats, 0, __ATOMIC_RELAXED);
    }
    if(!repeat || klogk_sampled(repeat))
        KLOGK(swapped ? KLOGK_ROUTINE : KLOGK_BULK, "P3 %s mailbox%s td=%lx req=%lx repeat=%lu",
              s_p3_site_names[index], swapped ? " swapped" : "", td, request, repeat);
#endif
    return 1;
}

static void fself_p3_pass_through(uint64_t* regs, int index, uint64_t td, uint64_t request)
{
    if(fself_p3_call_mailbox(regs, index, td, request, 0))
        return;
    fself_p3_fail(FSELF_P3_FAIL_PUSH);
    fself_p3_finish(regs, &s_p3_sites[index], (uint32_t)FSELF_P3_EIO, td);
}

/* Outcome of an FSELF request: not an FSELF context (SAMU runs it), emulated, or failed in place. */
enum { FSELF_P3_NATIVE, FSELF_P3_EMULATED, FSELF_P3_DENIED };

/* IsLoadable2 holds kdata+0x20a4668 over its response buffer (r14); the stock tail copies r14+0x88 to the caller once +0x04 and +0x28 read 0. */
static int fself_p3_emulate_loadable(const uint64_t* regs, uint64_t request)
{
    uint32_t id;
    if(copy_u32_from_kernel(&id, request + 0x10))
        return FSELF_P3_NATIVE;
    struct kstuff_fself_p3_ctx* entry = fself_p3_find(id);
    if(!entry)
        return FSELF_P3_NATIVE;
    uint16_t e_type;
    int is_ps4, have_authinfo;
    uint64_t authinfo[17];
    // The caches are per-CPU UELF statics; authmgr's four context slots and recycled SAMU ids can make another
    // module's context read back byte-identical on a CPU that last served it, so parse this header fresh.
    s_context_cache.valid = 0;
    s_header_cache.valid = 0;
    // entry->ctx is one of authmgr's recycled context slots; if it now carries another id, its header is not this module's.
    // Falling through here could hand back the authinfo of whichever module recycled the slot.
    uint32_t slot_id = 0;
    if(copy_u32_from_kernel(&slot_id, entry->ctx + 0x1c) || slot_id != id)
    {
        fself_p3_count(&shared_area.fself_p3.ctx_alias);
        KLOGK(KLOGK_URGENT, "P3 loadable ctx alias id=%u slot=%u ctx=%lx",
              id, slot_id, entry->ctx);
        fself_p3_fail(FSELF_P3_FAIL_AUTHINFO);
        return FSELF_P3_DENIED;
    }
    if(!get_context_fself_info(entry->ctx, &e_type, &is_ps4, authinfo, &have_authinfo))
    {
        fself_p3_fail(FSELF_P3_FAIL_AUTHINFO);
        return FSELF_P3_DENIED;
    }
    const uint64_t* p_authinfo = authinfo;
    if(!have_authinfo && is_ps4)
        p_authinfo = e_type == 0xfe18 ? s_auth_info_for_dynlib_ps4 : s_auth_info_for_exec_ps4;
    else if(!have_authinfo)
        p_authinfo = e_type == 0xfe18 ? s_auth_info_for_dynlib : s_auth_info_for_exec;
    if(copy_to_kernel(regs[R14] + 0x88, p_authinfo, 0x88))
        return FSELF_P3_DENIED;
    fself_p3_count(&shared_area.fself_p3.loadable_emulated);
    return FSELF_P3_EMULATED;
}

/* Request +0x08 output page PA, +0x10 staged file bytes PA, +0x28 output size, +0x2c staged size, +0x3c context id. */
static int fself_p3_emulate_block(uint64_t ctx, uint64_t request)
{
    uint64_t r[8];
    if(copy_from_kernel(r, request, sizeof(r))
    || !fself_p3_is_fself_ctx(ctx, (uint32_t)(r[7] >> 32)))
        return FSELF_P3_NATIVE;
#if KSTUFF_FSELF_P3_DENY
    return FSELF_P3_DENIED;
#endif
    uint32_t out_size = (uint32_t)r[5];
    uint32_t size = (uint32_t)(r[5] >> 32);
    // Compressed blocks need SAMU's inflate, and SAMU cannot serve this context, so they fail here.
    if(size != out_size || !size || size > SELF_BLOCK_SIZE
    || !uelf_dmem_range_valid(r[1], size) || !uelf_dmem_range_valid(r[2], size))
    {
        KLOGK(KLOGK_URGENT, "P3 block refused id=%u out=%x staged=%x dst=%lx src=%lx",
              (uint32_t)(r[7] >> 32), out_size, size, r[1], r[2]);
        fself_p3_fail(FSELF_P3_FAIL_BLOCK);
        return FSELF_P3_DENIED;
    }
    // Counted before the copy: a write the hypervisor refuses hangs here, and the log then shows tries > blk + mblk.
    fself_p3_count(&shared_area.fself_p3.copy_tries);
    memmove(DMEM + r[1], DMEM + r[2], size);
    fself_p3_count(&shared_area.fself_p3.block_emulated);
    return FSELF_P3_EMULATED;
}

/* Request +0x08 input-PA list, +0x10 output-PA list (list buffer +0x40, so at most 8), +0x28 count, +0x2c context id. */
static int fself_p3_emulate_multi(uint64_t ctx, uint64_t request)
{
    uint64_t r[6];
    if(copy_from_kernel(r, request, sizeof(r))
    || !fself_p3_is_fself_ctx(ctx, (uint32_t)(r[5] >> 32)))
        return FSELF_P3_NATIVE;
#if KSTUFF_FSELF_P3_DENY
    return FSELF_P3_DENIED;
#endif
    uint32_t count = (uint32_t)r[5];
    uint64_t list_size = (uint64_t)count * sizeof(uint64_t);
    if(count > FSELF_P3_MAX_BLOCKS
    || (count && (!uelf_dmem_range_valid(r[1], list_size)
               || !uelf_dmem_range_valid(r[2], list_size))))
    {
        fself_p3_fail(FSELF_P3_FAIL_BLOCK);
        return FSELF_P3_DENIED;
    }
    fself_p3_count(&shared_area.fself_p3.copy_tries);
    if(count && copy_decrypted_self_blocks(DMEM, (uint64_t*)(DMEM + r[1]),
                                           (uint64_t*)(DMEM + r[2]), r[1], r[2], count))
    {
        fself_p3_fail(FSELF_P3_FAIL_BLOCK);
        return FSELF_P3_DENIED;
    }
    fself_p3_count(&shared_area.fself_p3.multi_emulated);
    return FSELF_P3_EMULATED;
}

#if KSTUFF_FSELF_P3_NOXO
enum {
    /* sceSblAuthMgrIsPS5Title's XO fallback list: u32 count, then up to 200 PAIDs from +8 (0x648 bytes, filled by SAMU cmd 0x700).
     * "auth sm sx" + 0x48 = kdata+0x20a4690 on 14.22, and the 14.00 .data dump holds count=10 there. */
    FSELF_P3_XO_LIST = 0x48,
    FSELF_P3_XO_LIST_MAX = 200,
};

/*
 * Every text wire (vm_fault_wire_range) and self-pager load picks the XO route through
 * sceSblAuthMgrIsPS5Title (14.22 0x8049b7d0): XO when ((w>>8)&0xf)+((w>>20)&0xf00) is 0x101/0x102
 * (w = header dword +8) and the PAID is not on the fallback list.  The XO route makes SAMU reserve the
 * load area and pin it execute-only, so an emulated (CPU) copy of FSELF text into it is never valid.
 * Listing the FSELF PAID makes the kernel take the plaintext-pager route that P3 emulates.
 */
static void fself_p3_deny_xo(int index, uint64_t header, uint32_t size)
{
    const uint64_t end = header + size;
    uint32_t word8;
    uint16_t n_entries, phnum;
    uint64_t paid;
    // Same PAID location as IsPS5Title: 16-aligned end of the program headers (extended info +0).
    if(size < 32 || copy_u32_from_kernel(&word8, header + 8)
    || copy_u16_from_kernel(&n_entries, header + 24))
        return;
    const uint64_t elf = header + 32 + 32ull * n_entries;
    if(elf + 0x3a > end || copy_u16_from_kernel(&phnum, elf + 0x38))
        return;
    const uint64_t paid_at = (elf + 64 + 56ull * phnum + 15) & ~15ull;
    if(paid_at + 8 > end || copy_u64_from_kernel(&paid, paid_at))
        return;
    uint32_t count = 0xffff;
    if(((word8 >> 8) & 0xf) + ((word8 >> 20) & 0xf00) - 0x101u <= 1)
    {
        fself_p3_count(&shared_area.fself_p3.xo_eligible);
        // UELF holds "auth sm sx" here, so neither another verifyHeader nor SAMU's list refresh (cmd 0x700, same lock) runs concurrently.
        const uint64_t list = shared_area.fself_p3.lock + FSELF_P3_XO_LIST;
        uint32_t i = 0;
        uint64_t entry = 0;
        if(copy_u32_from_kernel(&count, list) || count > FSELF_P3_XO_LIST_MAX)
        {
            fself_p3_fail(FSELF_P3_FAIL_XO);
            count = 0xffff;
        }
        else
        {
            for(; i < count; i++)
                if(copy_u64_from_kernel(&entry, list + 8 + 8ull * i) || entry == paid)
                    break;
            if(i < count && entry == paid)
                fself_p3_count(&shared_area.fself_p3.xo_present);
            // The PAID goes in before the count covers it, so a concurrent IsPS5Title never reads an unwritten slot.
            else if(i < count || count == FSELF_P3_XO_LIST_MAX
                 || copy_u64_to_kernel(list + 8 + 8ull * count, paid)
                 || copy_u32_to_kernel(list, count + 1))
                fself_p3_fail(FSELF_P3_FAIL_XO);
            else
            {
                count++;
                fself_p3_count(&shared_area.fself_p3.xo_listed);
            }
        }
    }
    // id = PAID low half, n = list count afterwards (0xffff: not XO-capable or list unusable), v = header dword +8.
    fself_p3_trace(index, FSELF_P3_EV_XO, (uint32_t)paid, (uint16_t)count, word8);
}
#endif

/*
 * verifyHeader (ctx = rbx, request +0x08 header PA, +0x10 size): an FSELF
 * header is swapped for the kernel's signed mini-syscore header so SAMU
 * creates a real context; the return trap restores it and records the id.
 */
static void fself_p3_verify_header(uint64_t* regs, int index, uint64_t td, uint64_t request)
{
    const uint64_t ctx = regs[RBX];
    uint64_t header, header_pa, phys, limit;
    uint32_t size;
    int fself = !kpeek64_checked(ctx + 0x38, &header)
             && !copy_u64_from_kernel(&header_pa, request + 8)
             && !copy_u32_from_kernel(&size, request + 0x10);
    if(fself)
    {
        s_header_cache.valid = 0;
        fself = is_header_fself(header, size, 0, 0, 0, 0);
    }
    // ctx+0x38 is trusted only if it maps the PA SAMU is about to read.
    if(fself && (!virt2phys(header, &phys, &limit) || phys != header_pa
              || limit - phys < mini_syscore_header_size))
    {
        fself_p3_fail(FSELF_P3_FAIL_HEADER_PA);
        fself = 0;
    }
#if KSTUFF_FSELF_P3_NOXO
    if(fself)
        fself_p3_deny_xo(index, header, size);
#endif
    uint8_t* backup = shared_area.fself_p3.hdr_backup;
    const size_t backup_size = sizeof(shared_area.fself_p3.hdr_backup);
    if(fself)
    {
        char mini_header[mini_syscore_header_size];
        // Nothing was written yet, so a failed read must not "restore" an uninitialized backup.
        if(copy_from_kernel(backup, header, backup_size)
        || copy_from_kernel(mini_header, (uint64_t)mini_syscore_header, sizeof(mini_header)))
        {
            fself_p3_fail(FSELF_P3_FAIL_HEADER);
            fself = 0;
        }
        else if(copy_to_kernel(header, mini_header, sizeof(mini_header))
             || copy_u32_to_kernel(request + 0x10, mini_syscore_header_size))
        {
            (void)copy_to_kernel(header, backup, backup_size);
            (void)copy_u32_to_kernel(request + 0x10, size);
            fself_p3_fail(FSELF_P3_FAIL_HEADER);
            fself = 0;
        }
    }
    if(fself && !fself_p3_call_mailbox(regs, index, td, request, 1))
    {
        (void)copy_to_kernel(header, backup, backup_size);
        (void)copy_u32_to_kernel(request + 0x10, size);
        fself_p3_fail(FSELF_P3_FAIL_PUSH);
        fself_p3_finish(regs, &s_p3_sites[index], (uint32_t)FSELF_P3_EIO, td);
        return;
    }
    // value = header size SAMU would have read: tells FSELF headers apart in the trace.
    fself_p3_trace(index, fself ? FSELF_P3_EV_SWAPPED : FSELF_P3_EV_NATIVE, 0, 0, size);
    if(fself)
        fself_p3_count(&shared_area.fself_p3.verify_swapped);
    else
        fself_p3_pass_through(regs, index, td, request);
}

/* SAMU context id a request names (request layouts in 14.22/fself-notf-14.00.md 2.3); 0 when not read. */
static uint32_t fself_p3_request_id(const struct fself_p3_site* site, uint64_t request)
{
    int64_t offset;
    switch(site->kind)
    {
    case FSELF_P3_FINALIZE: offset = 0x08; break;
    case FSELF_P3_LOADABLE: offset = 0x10; break;
    case FSELF_P3_VERIFY_HEADER: offset = 0x1c; break;
    case FSELF_P3_LOAD_SEGMENT: offset = 0x30; break;
    case FSELF_P3_DECRYPT_BLOCK: offset = 0x3c; break;
    case FSELF_P3_DECRYPT_MULTI: offset = 0x2c; break;
    default: return 0;
    }
    uint32_t id = 0;
    (void)copy_u32_from_kernel(&id, request + offset);
    return id;
}

/* Blocks a decrypt request covers (multi: list count, single: staged bytes), for the trace. */
static uint16_t fself_p3_request_count(const struct fself_p3_site* site, uint64_t request)
{
    uint32_t value = 0;
    if(site->kind == FSELF_P3_DECRYPT_MULTI)
        (void)copy_u32_from_kernel(&value, request + 0x28);
    else if(site->kind == FSELF_P3_DECRYPT_BLOCK)
        (void)copy_u32_from_kernel(&value, request + 0x2c);
    return (uint16_t)value;
}

/* regs are the authmgr caller's state at its sx_xlock return, with UELF holding the lock. */
static void fself_p3_dispatch(uint64_t* regs, int index, uint64_t td)
{
    const struct fself_p3_site* site = &s_p3_sites[index];
    if(site->kind == FSELF_P3_BARRIER)
    {
        // 0x80540240 (push rbp; push rbx; push rax) only waits for in-flight calls, so return from it.
        uint64_t frame[3];
        if(regs[RSP] + 0x10 != regs[RBP]
        || copy_from_kernel(frame, regs[RBP] - 8, sizeof(frame)))
        {
            // Its stock unlock then finds a word it does not own and frees it; the next UELF entry re-poisons.
            fself_p3_fail(FSELF_P3_FAIL_FRAME);
            (void)fself_p3_release_locks(0);
            return;
        }
        // With shadow sleepers its own tail (esi/edx zeroing, frame pop, jmp sx_xunlock) unlocks the shadow and returns.
        if(fself_p3_release_locks(td))
        {
            fself_p3_resume_shadow_unlock(regs, regs[RIP] + FSELF_P3_BARRIER_UNLOCK);
            return;
        }
        regs[RSP] = regs[RBP] + 16;
        regs[RBX] = frame[0];
        regs[RBP] = frame[1];
        regs[RIP] = frame[2];
        return;
    }
    const uint64_t request = fself_p3_request(regs, site);
    uint64_t ctx;
    int outcome = FSELF_P3_NATIVE;
    switch(site->kind)
    {
    case FSELF_P3_VERIFY_HEADER:
        fself_p3_verify_header(regs, index, td, request);
        return;
    case FSELF_P3_LOADABLE:
        outcome = fself_p3_emulate_loadable(regs, request);
        break;
    case FSELF_P3_LOAD_SEGMENT:
    {
        // ctx at rbp-0xe8, context id at +0x30; SAMU's segment check has nothing to do for plaintext.
        uint32_t id;
        if(!kpeek64_checked(regs[RBP] - 0xe8, &ctx)
        && !copy_u32_from_kernel(&id, request + 0x30)
        && fself_p3_is_fself_ctx(ctx, id))
        {
            outcome = KSTUFF_FSELF_P3_DENY ? FSELF_P3_DENIED : FSELF_P3_EMULATED;
            if(outcome == FSELF_P3_EMULATED)
                fself_p3_count(&shared_area.fself_p3.segment_emulated);
        }
        break;
    }
    case FSELF_P3_DECRYPT_BLOCK:
        outcome = fself_p3_emulate_block(regs[R12], request);
        break;
    case FSELF_P3_DECRYPT_MULTI:
        // An unreadable ctx slot still leaves the request's id to decide.
        if(kpeek64_checked(regs[RBP] - 0xd0, &ctx))
            ctx = 0;
        outcome = fself_p3_emulate_multi(ctx, request);
        break;
    }
    const int load_kind = site->kind == FSELF_P3_LOAD_SEGMENT || site->kind == FSELF_P3_DECRYPT_BLOCK
                       || site->kind == FSELF_P3_DECRYPT_MULTI;
    if(outcome == FSELF_P3_NATIVE && load_kind)
        fself_p3_count(&shared_area.fself_p3.native_loads);
    // Native loads are traced only while an FSELF context is live, where they show which id SAMU was asked to serve.
    if(outcome != FSELF_P3_NATIVE
    || ((load_kind || site->kind == FSELF_P3_LOADABLE)
        && __atomic_load_n(&shared_area.fself_p3.live_ctx, __ATOMIC_RELAXED)))
        fself_p3_trace(index, outcome, fself_p3_request_id(site, request),
                       fself_p3_request_count(site, request), 0);
    // The bzeroed request already reads status 0 at +0x04, which is all the stock success paths check.
    if(outcome == FSELF_P3_EMULATED)
        fself_p3_finish(regs, site, 0, td);
    else if(outcome == FSELF_P3_DENIED)
    {
        // An FSELF context must never reach SAMU: the caller takes its error path instead.
        fself_p3_count(&shared_area.fself_p3.denied);
        fself_p3_finish(regs, site, (uint32_t)FSELF_P3_EIO, td);
    }
    else
        fself_p3_pass_through(regs, index, td, request);
}

static int is_fself_p3_tag(uint64_t value)
{
    return value == KSTUFF_FSELF_P3_FREE || value == KSTUFF_FSELF_P3_HELD
        || value == KSTUFF_FSELF_P3_WOKEN;
}

/* sx_xlock saved every callee-saved register, so this is the caller's exact state at its lock return. */
static void fself_p3_unwind(uint64_t* regs, const uint64_t saved[8])
{
    const uint64_t frame = regs[RBP];
    // rax/rcx may still hold a tag (owner reads); they are dead after a void call, and a stale tag would make a later
    // unrelated #GP in this thread look like a lock fault (a handover of the real lock and a clobbered register).
    regs[RAX] = 0;
    regs[RCX] = 0;
    regs[RBX] = saved[1];
    regs[R12] = saved[2];
    regs[R13] = saved[3];
    regs[R14] = saved[4];
    regs[R15] = saved[5];
    regs[RBP] = saved[6];
    regs[RSP] = frame + 16;
    regs[RIP] = saved[7];
}

/* Reads sx_xlock's guard copy, saved registers, rbp and return address, and checks the guard. */
static int fself_p3_sx_frame(const uint64_t* regs, uint64_t saved[8])
{
    uint64_t guard;
    return !copy_from_kernel(saved, regs[RBP] + FSELF_P3_SX_GUARD, 8 * sizeof(uint64_t))
        && !kpeek64_checked(shared_area.fself_p3.guard, &guard)
        && saved[0] == guard;
}

/* Real lock FREE (UELF took it as HELD): the shadow goes from open to "HELD by a non-running owner". */
static void fself_p3_close_shadow(void)
{
    uint64_t open = 1;
    __atomic_compare_exchange_n(fself_p3_shadow_word(), &open, shared_area.fself_p3.fake_owner, 0,
                                __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

/*
 * A parked contender took the shadow and faulted at sx_xlock's
 * `inc word [[rbp-0x50]+0x112]` (rax = WOKEN).  It never returns from there:
 * it takes the real lock if FREE, otherwise its sx_xlock call is restarted
 * from the caller (which re-faults and parks it again).  Either way the
 * shadow goes back to the fake owner with any sleeper flag kept.
 */
static int fself_p3_handle_woken(uint64_t* regs, uint64_t td)
{
    uint64_t saved[8];
    uint64_t* word = fself_p3_word();
    if(!word || !fself_p3_sx_frame(regs, saved))
        return 0;
    const int index = fself_p3_site_for(saved[7]);
    // rbx is &Giant here when the contender dropped Giant to sleep (sx_xlock's re-take loop reloads rbx); only a
    // known site proves that case is ours, so anything else is left to the stock #GP path before the shadow is touched.
    if(regs[RBX] != shared_area.fself_p3.shadow_va)
    {
        if(index < 0)
            return 0;
        fself_p3_count(&shared_area.fself_p3.woken_giant);
    }
    fself_p3_count(&shared_area.fself_p3.wakes);
    uint64_t* shadow = fself_p3_shadow_word();
    const uint64_t fake = shared_area.fself_p3.fake_owner;
    int acquired = 0;
    uint64_t r = __atomic_load_n(word, __ATOMIC_ACQUIRE);
    if(index >= 0 && (r & ~0xfull) == KSTUFF_FSELF_P3_FREE)
        acquired = __atomic_compare_exchange_n(word, &r, KSTUFF_FSELF_P3_HELD | (r & 0xf), 0,
                                               __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    // The shadow is ours (WOKEN, or td if r15 was not yet reloaded); sleepers only add their flag.
    uint64_t s = __atomic_load_n(shadow, __ATOMIC_ACQUIRE);
    while(((s & ~0xfull) == KSTUFF_FSELF_P3_WOKEN || (s & ~0xfull) == td)
       && !__atomic_compare_exchange_n(shadow, &s, fake | (s & FSELF_P3_SX_WAITERS), 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        ;
    if((s & ~0xfull) != KSTUFF_FSELF_P3_WOKEN && (s & ~0xfull) != td)
        fself_p3_fail(FSELF_P3_FAIL_WOKEN);
    if(index < 0)
    {
        // Parking requires a known site, so this is unreachable; refault here until the shadow can be retaken.
        fself_p3_fail(FSELF_P3_FAIL_WOKEN);
        return 1;
    }
    fself_p3_unwind(regs, saved);
    if(acquired)
    {
        fself_p3_note_holder(td, index);
        fself_p3_count(&shared_area.fself_p3.acquired);
        fself_p3_dispatch(regs, index, td);
        return 1;
    }
    // Re-run the caller's `xor esi,esi; xor edx,edx; xor ecx,ecx; mov rdi,lock; call sx_xlock` from the call.
    regs[RIP] -= FSELF_P3_CALL_SIZE;
    regs[RDI] = shared_area.fself_p3.lock;
    regs[RSI] = 0;
    regs[RDX] = 0;
    regs[RCX] = 0;
    fself_p3_count(&shared_area.fself_p3.restarts);
    return 1;
}

int try_handle_fself_p3_gp(uint64_t* regs)
{
    // _sx_xlock_hard only dereferences the owner through r13 (spin), rcx (sleepq chain lock held),
    // or rax (td_locks++ with KSTUFF_FSELF_P3_WOKEN). Checking only those three registers avoids
    // hijacking an unrelated #GP that happens to carry a stale tag in another register.
    int reg = -1;
    if(is_fself_p3_tag(regs[R13]))
        reg = R13;
    else if(is_fself_p3_tag(regs[RCX]))
        reg = RCX;
    else if(is_fself_p3_tag(regs[RAX]))
        reg = RAX;
    if(reg < 0)
        return 0;
    uint64_t* word = fself_p3_word();
    uint64_t td;
    if(!word || copy_current_thread_from_pcpu_cached(&td))
        return 0;
    const uint64_t lock = __atomic_load_n(&shared_area.fself_p3.lock, __ATOMIC_ACQUIRE);
    const uint64_t shadow_va = shared_area.fself_p3.shadow_va;
    const uint64_t fake = shared_area.fself_p3.fake_owner;
    if(regs[RBX] == shadow_va && shadow_va && (reg == R13 || reg == RCX))
    {
        // Owner read of a shadow taken by a woken thread: a non-running owner sends this one to sleep.
        regs[reg] = fake;
        return 1;
    }
    // The success path's td_locks++ through rax = [rbp-0x50] = WOKEN; r13/r14 hold the guard address there, never a tag.
    // rbx is the shadow, or &Giant after the re-take loop, so the planted slot (and in handle_woken the frame) decides.
    uint64_t planted;
    if(regs[RAX] == KSTUFF_FSELF_P3_WOKEN && shadow_va
    && !kpeek64_checked(regs[RBP] + FSELF_P3_SX_OWNER, &planted) && planted == KSTUFF_FSELF_P3_WOKEN)
        return fself_p3_handle_woken(regs, td);
    if(regs[RBX] == shadow_va && shadow_va)
        return 0;
    uint64_t saved[8];
    // Data-only proof of sx_xlock on this lock (its .text is execute-only on 14.00): rbx = sx, r12 = curthread, guard copy.
    const int in_sx_xlock = regs[RBX] == lock && regs[R12] == td && fself_p3_sx_frame(regs, saved);
    if(in_sx_xlock && reg == RCX)
    {
        // Sleepq chain lock held on the real lock: retry, so the next round faults at the r13 read and parks or acquires.
        regs[reg] = td;
        return 1;
    }
    const int index = in_sx_xlock && reg == R13 ? fself_p3_site_for(saved[7]) : -1;
    if(regs[reg] == KSTUFF_FSELF_P3_HELD)
    {
        // Park: owner reads see a non-running thread, so it sleeps on the shadow; WOKEN makes taking it fault before td_locks++.
        if(index >= 0 && fake && shadow_va
        && !copy_u64_to_kernel(regs[RBP] + FSELF_P3_SX_OWNER, KSTUFF_FSELF_P3_WOKEN))
        {
            regs[RBX] = shadow_va;
            regs[R13] = fake;
            regs[R15] = KSTUFF_FSELF_P3_WOKEN;
            fself_p3_count(&shared_area.fself_p3.sleeps);
            return 1;
        }
        // No caller to restart (no lock site matched): spin on our own running thread until release.
        regs[reg] = td;
        fself_p3_count(&shared_area.fself_p3.spins);
        return 1;
    }
    // r14 counts Giant drops sx_xlock would re-take on success; unwinding would lose them.
    const int acquire_index = !regs[R14] ? index : -1;
    uint64_t old = __atomic_load_n(word, __ATOMIC_ACQUIRE);
    regs[reg] = td;
    if((old & ~0xfull) != KSTUFF_FSELF_P3_FREE)
        return 1;
    if(acquire_index < 0)
    {
        // Unknown caller or frame: let it take the lock natively; the next UELF entry re-poisons.
        if(__atomic_compare_exchange_n(word, &old, 1 | (old & 0xf), 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        {
            fself_p3_count(&shared_area.fself_p3.handovers);
            __atomic_store_n(&shared_area.fself_p3.handover_ret,
                             in_sx_xlock ? saved[7] : regs[RIP], __ATOMIC_RELAXED);
        }
        return 1;
    }
    if(!__atomic_compare_exchange_n(word, &old, KSTUFF_FSELF_P3_HELD | (old & 0xf), 0,
                                    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        return 1;
    fself_p3_note_holder(td, acquire_index);
    fself_p3_close_shadow();
    fself_p3_count(&shared_area.fself_p3.acquired);
    fself_p3_unwind(regs, saved);
    fself_p3_dispatch(regs, acquire_index, td);
    return 1;
}

void fself_p3_handle_return(uint64_t* regs)
{
    // rsp is past doreti_iret: MKTRAP, cs, rflags, site, td, swapped, then the header backup when swapped.
    uint64_t frame[6];
    // Returning without a resume would re-run the faulting iretq forever, so only an unreadable frame gives up.
    if(peek_stack_checked(regs, frame, sizeof(frame)) || frame[3] >= FSELF_P3_SITES)
    {
        fself_p3_fail(FSELF_P3_FAIL_RETURN);
        fself_p3_release_if_holder();
        return;
    }
    const uint64_t td = frame[4];
    const struct fself_p3_site* site = &s_p3_sites[frame[3]];
    const uint64_t request = fself_p3_request(regs, site);
    const int swapped = frame[5] != 0;
    uint32_t status = (uint32_t)regs[RAX];
    fself_p3_count(&shared_area.fself_p3.returns);
    int restored = 1;
    if(swapped)
    {
        uint64_t header;
        if(kpeek64_checked(regs[RBX] + 0x38, &header)
        || copy_to_kernel(header, shared_area.fself_p3.hdr_backup,
                          sizeof(shared_area.fself_p3.hdr_backup)))
        {
            // The buffer still holds mini-syscore's header, so the caller must take its error path rather than load it.
            fself_p3_fail(FSELF_P3_FAIL_HEADER);
            restored = 0;
            status = (uint32_t)FSELF_P3_EIO;
        }
    }
    // verifyHeader stores the id (+0x1c) only for status 0 (+0x04) and command word 1 (0x80540752).
    uint32_t response[8];
    if(site->kind == FSELF_P3_VERIFY_HEADER && !status
    && !copy_from_kernel(response, request, sizeof(response))
    && (uint16_t)response[0] == 1 && !response[1])
    {
        // SAMU reuses ids, so any fresh context drops a stale FSELF entry first.
        fself_p3_forget(response[7]);
        if(swapped && restored)
            fself_p3_remember(regs[RBX], response[7]);
    }
    if(site->kind == FSELF_P3_VERIFY_HEADER)
        fself_p3_trace(frame[3], FSELF_P3_EV_RETURN, fself_p3_request_id(site, request), swapped, status);
    if(site->kind == FSELF_P3_FINALIZE && !copy_u32_from_kernel(&response[0], request + 8)
    && fself_p3_forget(response[0]))
    {
        fself_p3_count(&shared_area.fself_p3.finalized);
        fself_p3_trace(frame[3], FSELF_P3_EV_RETURN, response[0], 0, status);
    }
    regs[RSP] += sizeof(frame);
    regs[site->result] = status;
    regs[RIP] = fself_p3_after_unlock(site);
    // The lock is released only by the thread UELF took it for, through its own unlock call, so sleepers are handed off.
    uint64_t current;
    if(!copy_current_thread_from_pcpu_cached(&current) && current
    && __atomic_load_n(&shared_area.fself_p3.holder, __ATOMIC_ACQUIRE) == current)
    {
        if(current != td)
            fself_p3_fail(FSELF_P3_FAIL_RETURN);
        fself_p3_release(regs, site, current);
    }
    else
        fself_p3_fail(FSELF_P3_FAIL_RETURN);
}

#endif
