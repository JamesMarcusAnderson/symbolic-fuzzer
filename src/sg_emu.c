/* sg_emu.c — emulator core: init/reset, run loop, coverage, constraints. */
#include "sg_emu.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

void sg_emu_init(sg_emu_t *e, sg_arch_t arch, const uint8_t *bin, size_t bin_len,
                 uint32_t flash_base, uint32_t ram_base, uint32_t ram_size,
                 uint32_t input_base, size_t input_len, uint32_t entry,
                 uint32_t stack_top, uint64_t max_steps,
                 bool symbolic, bool trace)
{
    memset(e, 0, sizeof(*e));
    e->arch = arch;
    e->entry = entry;
    e->stack_top = stack_top;
    e->flash_base = flash_base;
    e->ram_base = ram_base;
    e->ram_size = ram_size;
    e->input_base = input_base;
    e->input_len = input_len;
    e->max_steps = max_steps;
    e->symbolic = symbolic;
    e->trace = trace;
    sg_arena_init(&e->arena);
    sg_mem_init(&e->mem);
    sg_mem_add_region(&e->mem, flash_base, (uint32_t)bin_len, bin,
                      SG_MEM_READ | SG_MEM_EXEC, false, NULL);
    sg_mem_add_region(&e->mem, ram_base, ram_size, NULL,
                      SG_MEM_READ | SG_MEM_WRITE | SG_MEM_SYM, false, &e->arena);
    sg_mem_add_region(&e->mem, input_base, (uint32_t)input_len, NULL,
                      SG_MEM_READ | SG_MEM_SYM, true, &e->arena);
}

void sg_emu_free(sg_emu_t *e)
{
    sg_mem_free(&e->mem);
    sg_arena_free(&e->arena);
    free(e->constraints);
    memset(e, 0, sizeof(*e));
}

void sg_emu_reset(sg_emu_t *e, const uint8_t *input, size_t input_len)
{
    sg_arena_reset(&e->arena);
    /* Zero RAM concrete bytes; load the new input into its region. */
    for (int i = 0; i < e->mem.nregions; i++) {
        sg_region_t *r = &e->mem.regions[i];
        if (r->base == e->input_base) {
            size_t n = input_len < r->size ? input_len : r->size;
            memset(r->data, 0, r->size);
            if (input && n)
                memcpy(r->data, input, n);
        } else if (r->flags & SG_MEM_WRITE) {
            memset(r->data, 0, r->size);
        }
    }
    sg_mem_reset(&e->mem, &e->arena);
    /* CPU reset. */
    memset(&e->cpu, 0, sizeof(e->cpu));
    e->cpu.pc = e->entry;
    if (e->arch == SG_ARCH_ARM)
        e->cpu.regs[13] = e->stack_top;   /* SP */
    else
        e->cpu.regs[2] = e->stack_top;    /* sp (x2) */
    memset(e->cov, 0, sizeof(e->cov));
    e->prev_loc = 0;
    e->nconstraints = 0;
    e->steps = 0;
    e->status = SG_OK;
    e->fault_addr = 0;
    e->fault_pc = 0;
}

sg_status_t sg_emu_run(sg_emu_t *e)
{
    e->status = SG_OK;
    while (e->steps < e->max_steps) {
        sg_status_t st = sg_emu_step(e);
        e->steps++;
        if (st != SG_OK) {
            e->status = st;
            return st;
        }
    }
    e->status = SG_TIMEOUT;
    return SG_TIMEOUT;
}

sg_status_t sg_emu_step(sg_emu_t *e)
{
    if (e->arch == SG_ARCH_ARM)
        return sg_arm_step(e);
    return sg_riscv_step(e);
}

void sg_emu_branch(sg_emu_t *e, uint32_t from_pc, uint32_t to_pc, bool taken,
                   sg_expr_t *expr, sg_rel_t rel, uint32_t constant)
{
    /* Edge coverage: the edge is (from, to), so taken and not-taken
     * directions land on different edges. */
    uint32_t cur = (((from_pc >> 2) ^ (to_pc >> 2) ^ ((to_pc >> 2) << 8)) & 0xFFFFu);
    uint32_t idx = (e->prev_loc ^ cur) & 0xFFFFu;
    if (e->cov[idx] < 255)
        e->cov[idx]++;
    e->prev_loc = (cur >> 1) & 0xFFFFu;

    if (expr) {
        if (e->nconstraints == e->capconstraints) {
            size_t ncap = e->capconstraints ? e->capconstraints * 2 : 64;
            sg_constraint_t *nc = (sg_constraint_t *)realloc(
                e->constraints, ncap * sizeof(sg_constraint_t));
            if (!nc)
                return;
            e->constraints = nc;
            e->capconstraints = ncap;
        }
        sg_constraint_t *c = &e->constraints[e->nconstraints++];
        c->expr = expr;
        c->rel = rel;
        c->constant = constant;
        c->taken = taken;
        c->pc = from_pc;
    }
}

sg_expr_t *sg_emu_sym2(sg_emu_t *e, sg_ex_kind_t kind,
                       sg_expr_t *a, sg_expr_t *b,
                       uint32_t aval, uint32_t bval)
{
    if (!a && !b)
        return NULL;
    if (a && sg_ex_depth(a) >= SG_EX_MAX_DEPTH)
        return NULL;
    if (b && sg_ex_depth(b) >= SG_EX_MAX_DEPTH)
        return NULL;
    sg_expr_t *ca = a ? a : sg_ex_const(&e->arena, aval);
    sg_expr_t *cb = b ? b : sg_ex_const(&e->arena, bval);
    return sg_ex_op(&e->arena, kind, ca, cb);
}

sg_expr_t *sg_emu_sym1(sg_emu_t *e, sg_ex_kind_t kind, sg_expr_t *a,
                       uint32_t aval, uint32_t bval)
{
    if (!a)
        return NULL;
    if (sg_ex_depth(a) >= SG_EX_MAX_DEPTH)
        return NULL;
    sg_expr_t *cb = sg_ex_const(&e->arena, bval);
    (void)aval;
    return sg_ex_op(&e->arena, kind, a, cb);
}
