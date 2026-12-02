/* sg_expr.h — symbolic expressions over fuzzer-controlled input bytes.
 *
 * A value in the emulator is either concrete (a plain 32-bit number) or
 * symbolic: a small expression tree whose leaves are input bytes. The tree
 * is allocated from a bump arena that is reset between runs, so there is no
 * per-node free and no leak to chase.
 *
 * Expression kinds cover what real firmware does to input bytes: logic and
 * arithmetic, shifts, byte slices of a word, and memory loads (which is how
 * a table-driven CRC shows up — the load's address is symbolic, the table
 * itself is concrete flash, and the evaluator reads the right entry for any
 * candidate assignment).
 */
#ifndef SG_EXPR_H
#define SG_EXPR_H

#include "sigil.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SG_EX_CONST,    /* 32-bit constant (value) */
    SG_EX_INPUT,    /* input byte aux (zero-extended to 32 bits) */
    SG_EX_XOR,
    SG_EX_AND,
    SG_EX_OR,
    SG_EX_ADD,
    SG_EX_SUB,
    SG_EX_SHL,      /* a << b (b evaluated, masked to 31) */
    SG_EX_SHR,      /* a >> b (logical, b evaluated, masked to 31) */
    SG_EX_SLICE,    /* byte aux of a (0..3) */
    SG_EX_LOAD      /* memory load: a = address expr, aux = size 1/2/4 */
} sg_ex_kind_t;

typedef struct sg_expr sg_expr_t;
struct sg_expr {
    sg_ex_kind_t kind;
    uint32_t value;     /* concrete value of this node */
    uint32_t aux;       /* INPUT: byte index; SHL/SHR: unused; SLICE: byte; LOAD: size */
    sg_expr_t *a;
    sg_expr_t *b;
};

typedef struct {
    sg_expr_t *nodes;
    size_t len;
    size_t cap;
} sg_arena_t;

void sg_arena_init(sg_arena_t *ar);
void sg_arena_reset(sg_arena_t *ar);
void sg_arena_free(sg_arena_t *ar);
sg_expr_t *sg_arena_alloc(sg_arena_t *ar);

/* Constructors. sg_ex_op constant-folds: if every operand is concrete the
 * result is a CONST node (callers that track "NULL means concrete" should
 * still pass concrete values through and only build nodes for symbolic
 * operands — see sg_emu_sym2 in sg_emu.h). */
sg_expr_t *sg_ex_const(sg_arena_t *ar, uint32_t value);
sg_expr_t *sg_ex_input(sg_arena_t *ar, uint32_t byte_index);
sg_expr_t *sg_ex_op(sg_arena_t *ar, sg_ex_kind_t kind, sg_expr_t *a, sg_expr_t *b);
sg_expr_t *sg_ex_slice(sg_arena_t *ar, sg_expr_t *a, uint32_t byte_index);
sg_expr_t *sg_ex_load(sg_arena_t *ar, sg_expr_t *addr, uint32_t size, uint32_t value);

/* Evaluate an expression under a candidate input assignment. `mem` is the
 * emulator memory (opaque here to avoid a header cycle); input bytes come
 * from `input`, everything else from the memory image's concrete bytes.
 * LOAD nodes evaluate their address, then read the memory at that address
 * (input-region bytes from the assignment, all others concrete). */
struct sg_mem;
uint32_t sg_ex_eval(sg_expr_t *e, struct sg_mem *mem,
                    const uint8_t *input, size_t input_len);

/* Collect the set of input byte indices an expression depends on.
 * `depends` must have room for input_len entries; returns the count. */
size_t sg_ex_depends(sg_expr_t *e, uint32_t *depends, size_t input_len);

/* Depth of the tree (CONST/INPUT = 1). Used to enforce the depth cap. */
size_t sg_ex_depth(sg_expr_t *e);

#ifdef __cplusplus
}
#endif

#endif /* SG_EXPR_H */
