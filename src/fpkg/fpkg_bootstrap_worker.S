/* Both bootstrap transports upload this worker. The GET_BACKTRACE request
 * carries the patch records and any live dispatch snapshot. */
#include "fpkg_bootstrap_layout.h"

.arch armv8-a
.section .text, "ax"
.balign 8
.global fpkg_write_blob_start
.global fpkg_msgbuf_blob_start
fpkg_write_blob_start:
fpkg_msgbuf_blob_start:
    stp x29, x30, [sp, #-0x30]!
    stp x19, x20, [sp, #0x10]
    str x21, [sp, #0x20]
    mov x29, sp
    mov w19, wzr
    mov w15, wzr               /* status */
    mov w16, wzr               /* current record */
    mov w13, wzr               /* response helper completed */
    mov x21, x0               /* Stock SDBGP handler context. */
    ldr x9, [x21, #40]        /* Current GET_BACKTRACE command. */
    cbz x9, .Lbad_request
    ldp w10, w11, [x9]
    cmp w10, #0x28
    b.ne .Lbad_request
    adr x8, .Lworker_config
    ldr w10, [x8]
    add w10, w10, #0x28
    cmp w11, w10
    b.ne .Lbad_request
    ldr w10, [x9, #8]
    movz w11, #0x30
    movk w11, #0x0105, lsl #16
    cmp w10, w11
    b.ne .Lbad_request
    add x20, x9, #0x28
    /* The DECI transport copies the request into its cacheable aperture.
     * Invalidate only the bounded payload, before the response builder runs. */
    adr x8, .Lworker_config
    ldr w10, [x8]
    add x10, x20, x10
    and x11, x20, #~63
.Linvalidate_request:
    dc ivac, x11
    add x11, x11, #64
    cmp x11, x10
    b.lo .Linvalidate_request
    dsb sy
    ldp w10, w11, [x20, #8]
    movz w9, #(FPKG_BOOTSTRAP_DECI_MAGIC & 0xffff)
    movk w9, #(FPKG_BOOTSTRAP_DECI_MAGIC >> 16), lsl #16
    cmp w10, w9
    b.ne .Lbad_request
    cmp w11, #FPKG_BOOTSTRAP_COUNT
    b.ne .Lbad_request
    mov x0, x21
    adr x9, .Lworker_config
    ldr x9, [x9, #16]
    blr x9
    cbnz w0, .Lresponse_failed
    mov w13, #1

    /* Check every non-cave word before writing either cave. A live hook
     * requires both caves to contain the complete replacement already. */
    mov w14, wzr
    add x12, x20, #FPKG_BOOTSTRAP_DECI_RECORDS_OFF
.Lpreflight:
    cmp w16, #FPKG_BOOTSTRAP_GUARDS
    b.lo .Lpreflight_full
    cmp w16, #FPKG_BOOTSTRAP_CAVES_END
    b.lo .Lpreflight_next
.Lpreflight_full:
    ldr x9, [x12]
    bl .Lresolve_word
    ldr w1, [x9]
    ldp w10, w11, [x12, #8]
    cmp w1, w10
    b.eq .Lpreflight_next
    cmp w1, w11
    b.ne .Lmismatch
    add w14, w14, #1
.Lpreflight_next:
    add w16, w16, #1
    add x12, x12, #FPKG_BOOTSTRAP_RECORD_SIZE
    cmp w16, #FPKG_BOOTSTRAP_COUNT
    b.ne .Lpreflight
    cbz w14, .Lpreflight_checked
    mov w16, #FPKG_BOOTSTRAP_GUARDS
    add x12, x20, #(FPKG_BOOTSTRAP_DECI_RECORDS_OFF + FPKG_BOOTSTRAP_GUARDS * FPKG_BOOTSTRAP_RECORD_SIZE)
.Lpreflight_cave:
    ldr x9, [x12]
    bl .Lresolve_word
    ldr w1, [x9]
    ldr w11, [x12, #12]
    cmp w1, w11
    b.ne .Lmismatch
    add x12, x12, #FPKG_BOOTSTRAP_RECORD_SIZE
    add w16, w16, #1
    cmp w16, #FPKG_BOOTSTRAP_CAVES_END
    b.ne .Lpreflight_cave
.Lpreflight_checked:
    mov w16, wzr
    mov w0, #1                 /* writing phase */
    add x12, x20, #FPKG_BOOTSTRAP_DECI_RECORDS_OFF
.Lpatch:
    ldr x9, [x12]
    ldp w10, w11, [x12, #8]
    add x12, x12, #FPKG_BOOTSTRAP_RECORD_SIZE
    bl .Lresolve_word
    ldr w1, [x9]
    cmp w1, w11
    b.eq .Lverified
    cmp w16, #FPKG_BOOTSTRAP_GUARDS
    b.lo .Lcheck_old
    cmp w16, #FPKG_BOOTSTRAP_CAVES_END
    b.lo .Lwrite
.Lcheck_old:
    cmp w1, w10
    b.ne .Lmismatch
.Lwrite:
    str w11, [x9]
    dc cvau, x9
    ldr w1, [x9]
    cmp w1, w11
    b.ne .Lreadback_failed
.Lverified:
    add w16, w16, #1
    cmp w16, #FPKG_BOOTSTRAP_CAVES_END
    b.eq .Lpublish
    cmp w16, #FPKG_BOOTSTRAP_INTERNAL_END
    b.ne .Lnext
.Lpublish:
    bl .Lsync
.Lnext:
    cmp w16, #FPKG_BOOTSTRAP_COUNT
    b.ne .Lpatch
    bl .Lsync
    b .Lfinish

.Lbad_request:
    mov w15, #6
    b .Lreturn_failed
.Lresponse_failed:
    mov w15, #6
    b .Lfinish
.Lunmapped:
    mov w15, #2
    b .Lfinish
.Lmismatch:
    mov w15, #3
    b .Lfinish
.Lreadback_failed:
    mov w15, #4

.Lfinish:
    mov w12, #2               /* No restore words: hook stays live. */
    adr x8, .Lworker_config
    ldr w6, [x8, #12]
    cbz w6, .Lreport
    ldr x5, [x8, #32]
    cbnz x5, .Lrestore_source_ready
    add x5, x20, #FPKG_BOOTSTRAP_DECI_RESTORE_OFF
.Lrestore_source_ready:
    ldr x7, [x8, #24]
    at s1e3w, x7
    isb
    mrs x2, par_el1
    tbnz x2, #0, .Lrestore_failed
.Lrestore_word:
    ldr x9, [x5], #8
    str x9, [x7]
    dc cvac, x7
    ldr x10, [x7]
    cmp x9, x10
    b.ne .Lrestore_failed
    add x7, x7, #8
    subs w6, w6, #1
    b.ne .Lrestore_word
    mov w12, #1               /* Dispatch table restored. */
    add w19, w19, #1
    b .Lreport
.Lrestore_failed:
    mov w12, wzr
    mov w15, #5

.Lreport:
    dsb ish
    ic ialluis
    dsb ish
    isb
    cbz w13, .Lreturn_failed
    ldr x8, [x21, #72]
    cbz x8, .Lreturn_failed
    ldr w9, [x8, #4]
    cmp w9, #0x28
    b.lo .Lreturn_failed
    cmp w0, #0
    csel w3, w16, wzr, ne
    ldr x9, [x20]
    str x9, [x8, #24]        /* DECI response payload: nonce. */
    movz w9, #0xc0de, lsl #16
    add w9, w9, w12
    str w9, [x8, #32]
    and w9, w15, #0xff
    bfi w9, w16, #8, #8
    bfi w9, w3, #16, #8
    bfi w9, w19, #24, #8
    str w9, [x8, #36]
    dc cvac, x8
    add x9, x8, #32
    dc cvac, x9
    dsb sy
    cmp w15, #6
    b.eq .Lreturn_failed
    mov w0, wzr
    b .Lreturn
.Lreturn_failed:
    mov w0, #-1
.Lreturn:
    ldr x21, [sp, #0x20]
    ldp x19, x20, [sp, #0x10]
    ldp x29, x30, [sp], #0x30
    ret

.Lsync:
    dsb ish
    ic ialluis
    dsb ish
    isb
    add w19, w19, #1
    ret

/* Resolve a reviewed IO-regime VA and require a writable EL3 mapping. */
.Lresolve_word:
    tst x9, #3
    b.ne .Lunmapped
    lsr x2, x9, #24
    cmp x2, #1
    b.lo .Lunmapped
    cmp x2, #16
    b.hs .Lunmapped
    at s1e1r, x9
    isb
    mrs x2, par_el1
    mov w15, #7               /* Stage-1 VA translation fault. */
    tbnz w2, #0, .Lfinish
    and x2, x2, #0x0000fffffffff000
    and x9, x9, #0xfff
    orr x9, x9, x2
    at s1e3w, x9
    isb
    mrs x2, par_el1
    mov w15, #10              /* Stage-3 write translation fault. */
    tbnz x2, #0, .Lfinish
    mov w15, wzr
    ret

.space FPKG_BOOTSTRAP_WORKER_CONFIG_OFF - (. - fpkg_write_blob_start), 0
.Lworker_config:
    .quad 0
    .word 0, 0
    .quad 0, 0, 0, 0, 0
.global fpkg_write_blob_end
.global fpkg_msgbuf_blob_end
fpkg_write_blob_end:
fpkg_msgbuf_blob_end:
.section .note.GNU-stack,"",@progbits
