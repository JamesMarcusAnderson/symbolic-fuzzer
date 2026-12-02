/* sg_emu.h — concolic emulator core.
 *
 * One emulator runs a firmware blob concretely while tracking, alongside
 * every register and memory byte, a symbolic expression over the input
 * bytes (NULL means concrete). Conditional branches on symbolic values
 * append a path constraint; control-flow transfers update the coverage
 * bitmap. The architecture-specific decoders live in sg_arm.c / sg_riscv.c
 * and call back into the helpers here.
 *
 * A run ends with SG_HALT (clean exit), SG_FAULT (bad memory access — the
 * memory-corruption signal), SG_ILLEGAL (unknown instruction), or
 * SG_TIMEOUT (step budget, i.e. a hang, not a crash).
 */
#ifndef SG_EMU_H
#define SG_EMU_H

#include "sigil.h"
#include "sg_expr.h"
#include "sg_mem.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SG_COV_SIZE 65536u
#define SG_EX_MAX_DEPTH 128u

typedef struct {
    sg_expr_t *expr;    /* condition for the branch to be TAKEN */
    sg_rel_t rel;
    uint32_t constant;
    bool taken;         /* direction actually taken on this run */
    uint32_t pc;        /* branch instruction address */
} sg_constraint_t;

typedef struct {
    uint32_t regs[32];
    sg_expr_t *reg_sym[32];
    uint32_t pc;
    uint32_t flags;     /* ARM NZCV: N bit31, Z bit30, C bit29, V bit28 */
    /* Last comparison (ARM CMP, or the operands of a RISC-V branch). */
    sg_expr_t *cmp_lhs;
    sg_expr_t *cmp_rhs;
    uint32_t cmp_lhs_val;
    uint32_t cmp_rhs_val;
    bool cmp_valid;
} sg_cpu_t;

typedef struct {
    sg_arch_t arch;
    sg_mem_t mem;
    sg_cpu_t cpu;
    sg_arena_t arena;

    uint8_t cov[SG_COV_SIZE];   /* per-run edge bitmap (hit counts) */
    uint32_t prev_loc;

    sg_constraint_t *constraints;
    size_t nconstraints;
    size_t capconstraints;

    uint64_t steps;
    uint64_t max_steps;
    sg_status_t status;
    uint32_t fault_addr;
    uint32_t fault_pc;

    bool trace;
    bool symbolic;

    uint32_t entry;
    uint32_t stack_top;
    uint32_t flash_base;
    uint32_t ram_base;
    uint32_t ram_size;
    uint32_t input_base;
    size_t input_len;
} sg_emu_t;

void sg_emu_init(sg_emu_t *e, sg_arch_t arch, const uint8_t *bin, size_t bin_len,
                 uint32_t flash_base, uint32_t ram_base, uint32_t ram_size,
                 uint32_t input_base, size_t input_len, uint32_t entry,
                 uint32_t stack_top, uint64_t max_steps,
                 bool symbolic, bool trace);
void sg_emu_free(sg_emu_t *e);

/* Reset CPU + memory for a new run with `input` (input_len bytes). Clears
 * the arena, the constraints, the per-run coverage, and the step count.
 * The global coverage bitmap lives in the fuzzer, not here. */
void sg_emu_reset(sg_emu_t *e, const uint8_t *input, size_t input_len);

sg_status_t sg_emu_run(sg_emu_t *e);
sg_status_t sg_emu_step(sg_emu_t *e);

/* Called by the arch decoders on every control-flow transfer. Updates the
 * edge bitmap; when `expr` is non-NULL it also appends a path constraint
 * (the condition for the branch to be TAKEN, with the direction actually
 * taken). `to_pc` is the address execution continues at. */
void sg_emu_branch(sg_emu_t *e, uint32_t from_pc, uint32_t to_pc, bool taken,
                   sg_expr_t *expr, sg_rel_t rel, uint32_t constant);

/* Build a two-operand symbolic result: NULL when both operands are
 * concrete, else the op node (concrete sides become CONST nodes). Enforces
 * the expression depth cap — returns NULL (degrade to concrete) when the
 * tree would grow past it. */
sg_expr_t *sg_emu_sym2(sg_emu_t *e, sg_ex_kind_t kind,
                       sg_expr_t *a, sg_expr_t *b,
                       uint32_t aval, uint32_t bval);

/* One-operand form (e.g. a shift by a constant amount). */
sg_expr_t *sg_emu_sym1(sg_emu_t *e, sg_ex_kind_t kind, sg_expr_t *a,
                       uint32_t aval, uint32_t bval);

/* Architecture step functions (implemented in sg_arm.c / sg_riscv.c). */
sg_status_t sg_arm_step(sg_emu_t *e);
sg_status_t sg_riscv_step(sg_emu_t *e);

#ifdef __cplusplus
}
#endif

#endif /* SG_EMU_H */
