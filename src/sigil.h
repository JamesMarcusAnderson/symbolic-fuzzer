/* sigil.h — Sigil: deterministic symbolic execution + coverage-guided fuzzer.
 *
 * Pure C11, zero third-party code, zero QEMU, zero Python. Everything in this
 * tree is written from scratch for the AutistAudit stack.
 *
 * Sigil is a concolic (concrete + symbolic) execution engine for stripped
 * firmware blobs. It runs a blob concretely while tracking, alongside every
 * value, a symbolic expression over the fuzzer-controlled input bytes. Every
 * conditional branch on a symbolic value becomes a path constraint. A
 * deterministic solver (per-byte propagation plus exact GF(2) linear solving,
 * which is how magic-byte and CRC checks fall) produces new inputs that flip
 * uncovered branches, and a coverage bitmap guides mutation. The result is a
 * fuzzer that reaches deep, unreachable bugs in milliseconds instead of days.
 *
 * Public integration point for FirmwareScope: link libsigil.a and call
 * sg_fuzz_run() with a loaded image (see sg_fuzz.h). The `sigil` CLI below
 * is the standalone driver for the same engine.
 */
#ifndef SG_SIGIL_H
#define SG_SIGIL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SG_OK = 0,        /* step completed normally */
    SG_FAULT,         /* memory fault / bad access */
    SG_HALT,          /* clean halt (BKPT / ECALL / exit sentinel) */
    SG_TIMEOUT,       /* step budget exhausted */
    SG_ILLEGAL,       /* illegal / unknown instruction */
    SG_NOMEM          /* allocation failure */
} sg_status_t;

typedef enum {
    SG_ARCH_ARM,      /* ARMv7-M Thumb */
    SG_ARCH_RISCV     /* RISC-V RV32I */
} sg_arch_t;

/* Relation for a path constraint: the condition under which a branch is TAKEN. */
typedef enum {
    SG_REL_EQ = 0,    /* expr == constant */
    SG_REL_NE,        /* expr != constant */
    SG_REL_ULT,       /* expr <  constant (unsigned) */
    SG_REL_UGE,       /* expr >= constant (unsigned) */
    SG_REL_SLT,       /* expr <  constant (signed) */
    SG_REL_SGE        /* expr >= constant (signed) */
} sg_rel_t;

static inline sg_rel_t sg_rel_negate(sg_rel_t r)
{
    switch (r) {
    case SG_REL_EQ:  return SG_REL_NE;
    case SG_REL_NE:  return SG_REL_EQ;
    case SG_REL_ULT: return SG_REL_UGE;
    case SG_REL_UGE: return SG_REL_ULT;
    case SG_REL_SLT: return SG_REL_SGE;
    case SG_REL_SGE: return SG_REL_SLT;
    }
    return SG_REL_EQ;
}

#ifdef __cplusplus
}
#endif

#endif /* SG_SIGIL_H */
