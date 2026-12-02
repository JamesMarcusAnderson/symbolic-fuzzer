/* sg_expr.c — symbolic expression arena, constructors, evaluation.
 *
 * Evaluation is the workhorse the solver depends on: given a candidate input
 * assignment it must return the exact concrete value of any expression,
 * including memory loads whose address is itself symbolic (the CRC-table
 * case). Concrete bytes come from the memory image; input-region bytes come
 * from the candidate assignment.
 */
#include "sg_expr.h"
#include "sg_mem.h"

#include <stdlib.h>
#include <string.h>

#define SG_ARENA_INIT_CAP 65536u

void sg_arena_init(sg_arena_t *ar)
{
    ar->cap = SG_ARENA_INIT_CAP;
    ar->len = 0;
    ar->nodes = (sg_expr_t *)malloc(ar->cap * sizeof(sg_expr_t));
}

void sg_arena_reset(sg_arena_t *ar)
{
    ar->len = 0;
}

void sg_arena_free(sg_arena_t *ar)
{
    free(ar->nodes);
    ar->nodes = NULL;
    ar->len = ar->cap = 0;
}

sg_expr_t *sg_arena_alloc(sg_arena_t *ar)
{
    if (ar->len == ar->cap) {
        size_t ncap = ar->cap * 2;
        sg_expr_t *nn = (sg_expr_t *)realloc(ar->nodes, ncap * sizeof(sg_expr_t));
        if (!nn)
            return NULL;
        ar->nodes = nn;
        ar->cap = ncap;
    }
    return &ar->nodes[ar->len++];
}

static uint32_t sg_ex_apply(sg_ex_kind_t kind, uint32_t a, uint32_t b)
{
    switch (kind) {
    case SG_EX_XOR: return a ^ b;
    case SG_EX_AND: return a & b;
    case SG_EX_OR:  return a | b;
    case SG_EX_ADD: return a + b;
    case SG_EX_SUB: return a - b;
    case SG_EX_SHL: return a << (b & 31u);
    case SG_EX_SHR: return a >> (b & 31u);
    default: return 0;
    }
}

sg_expr_t *sg_ex_const(sg_arena_t *ar, uint32_t value)
{
    sg_expr_t *e = sg_arena_alloc(ar);
    if (!e)
        return NULL;
    e->kind = SG_EX_CONST;
    e->value = value;
    e->aux = 0;
    e->a = e->b = NULL;
    return e;
}

sg_expr_t *sg_ex_input(sg_arena_t *ar, uint32_t byte_index)
{
    sg_expr_t *e = sg_arena_alloc(ar);
    if (!e)
        return NULL;
    e->kind = SG_EX_INPUT;
    e->value = 0; /* filled in by the evaluator from the assignment */
    e->aux = byte_index;
    e->a = e->b = NULL;
    return e;
}

sg_expr_t *sg_ex_op(sg_arena_t *ar, sg_ex_kind_t kind, sg_expr_t *a, sg_expr_t *b)
{
    if (!a || !b)
        return NULL;
    /* Constant folding. */
    if (a->kind == SG_EX_CONST && b->kind == SG_EX_CONST)
        return sg_ex_const(ar, sg_ex_apply(kind, a->value, b->value));
    /* Algebraic identities that keep trees small. */
    if (kind == SG_EX_XOR && b->kind == SG_EX_CONST && b->value == 0)
        return a;
    if (kind == SG_EX_XOR && a->kind == SG_EX_CONST && a->value == 0)
        return b;
    if (kind == SG_EX_AND && b->kind == SG_EX_CONST && b->value == 0xFFFFFFFFu)
        return a;
    if (kind == SG_EX_AND && a->kind == SG_EX_CONST && a->value == 0xFFFFFFFFu)
        return b;
    if (kind == SG_EX_AND && ((b->kind == SG_EX_CONST && b->value == 0) ||
                              (a->kind == SG_EX_CONST && a->value == 0)))
        return sg_ex_const(ar, 0);
    if (kind == SG_EX_OR && b->kind == SG_EX_CONST && b->value == 0)
        return a;
    if (kind == SG_EX_OR && a->kind == SG_EX_CONST && a->value == 0)
        return b;
    if (kind == SG_EX_ADD && b->kind == SG_EX_CONST && b->value == 0)
        return a;
    if (kind == SG_EX_ADD && a->kind == SG_EX_CONST && a->value == 0)
        return b;
    if (kind == SG_EX_SUB && b->kind == SG_EX_CONST && b->value == 0)
        return a;
    if ((kind == SG_EX_SHL || kind == SG_EX_SHR) &&
        b->kind == SG_EX_CONST && b->value == 0)
        return a;

    sg_expr_t *e = sg_arena_alloc(ar);
    if (!e)
        return NULL;
    e->kind = kind;
    e->value = sg_ex_apply(kind, a->value, b->value);
    e->aux = 0;
    e->a = a;
    e->b = b;
    return e;
}

sg_expr_t *sg_ex_slice(sg_arena_t *ar, sg_expr_t *a, uint32_t byte_index)
{
    if (!a)
        return NULL;
    if (a->kind == SG_EX_CONST)
        return sg_ex_const(ar, (a->value >> (8u * (byte_index & 3u))) & 0xFFu);
    sg_expr_t *e = sg_arena_alloc(ar);
    if (!e)
        return NULL;
    e->kind = SG_EX_SLICE;
    e->value = (a->value >> (8u * (byte_index & 3u))) & 0xFFu;
    e->aux = byte_index & 3u;
    e->a = a;
    e->b = NULL;
    return e;
}

sg_expr_t *sg_ex_load(sg_arena_t *ar, sg_expr_t *addr, uint32_t size, uint32_t value)
{
    if (!addr)
        return NULL;
    if (addr->kind == SG_EX_CONST)
        return sg_ex_const(ar, value);
    sg_expr_t *e = sg_arena_alloc(ar);
    if (!e)
        return NULL;
    e->kind = SG_EX_LOAD;
    e->value = value;
    e->aux = size;
    e->a = addr;
    e->b = NULL;
    return e;
}

uint32_t sg_ex_eval(sg_expr_t *e, struct sg_mem *mem,
                    const uint8_t *input, size_t input_len)
{
    if (!e)
        return 0;
    switch (e->kind) {
    case SG_EX_CONST:
        return e->value;
    case SG_EX_INPUT:
        if (e->aux < input_len)
            return input[e->aux];
        return 0;
    case SG_EX_XOR:
    case SG_EX_AND:
    case SG_EX_OR:
    case SG_EX_ADD:
    case SG_EX_SUB:
    case SG_EX_SHL:
    case SG_EX_SHR:
        return sg_ex_apply(e->kind,
                            sg_ex_eval(e->a, mem, input, input_len),
                            sg_ex_eval(e->b, mem, input, input_len));
    case SG_EX_SLICE:
        return (sg_ex_eval(e->a, mem, input, input_len) >> (8u * (e->aux & 3u))) & 0xFFu;
    case SG_EX_LOAD: {
        uint32_t addr = sg_ex_eval(e->a, mem, input, input_len);
        uint32_t v = 0;
        for (uint32_t i = 0; i < e->aux; i++) {
            uint8_t byte = 0;
            (void)sg_mem_read_byte(mem, addr + i, input, input_len, &byte);
            v |= (uint32_t)byte << (8u * i);
        }
        return v;
    }
    }
    return 0;
}

static void sg_ex_depends_walk(sg_expr_t *e, bool *seen, uint32_t *out,
                               size_t *n, size_t input_len)
{
    if (!e)
        return;
    switch (e->kind) {
    case SG_EX_INPUT:
        if (e->aux < input_len && !seen[e->aux]) {
            seen[e->aux] = true;
            out[(*n)++] = e->aux;
        }
        return;
    case SG_EX_CONST:
        return;
    default:
        sg_ex_depends_walk(e->a, seen, out, n, input_len);
        sg_ex_depends_walk(e->b, seen, out, n, input_len);
        return;
    }
}

size_t sg_ex_depends(sg_expr_t *e, uint32_t *depends, size_t input_len)
{
    bool seen[256];
    size_t n = 0;
    if (input_len > 256)
        input_len = 256;
    memset(seen, 0, sizeof(seen));
    sg_ex_depends_walk(e, seen, depends, &n, input_len);
    return n;
}

size_t sg_ex_depth(sg_expr_t *e)
{
    if (!e)
        return 0;
    size_t da = sg_ex_depth(e->a);
    size_t db = sg_ex_depth(e->b);
    return 1 + (da > db ? da : db);
}
