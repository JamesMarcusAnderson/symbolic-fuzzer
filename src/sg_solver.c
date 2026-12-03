/* sg_solver.c — deterministic constraint solver.
 *
 * Two exact methods (see sg_solver.h):
 *  1. per-byte propagation for magic-byte / arithmetic comparisons,
 *  2. joint GF(2) linear solving for affine checks such as table-driven
 *     CRC32.
 *
 * The solver is deterministic: same constraints and same base input give
 * the same answer. A failure to solve is reported, never guessed.
 *
 * Note on field names: an expression's byte index lives in `aux`
 * (INPUT: byte index, SLICE: byte, LOAD: size) — see sg_expr.h.
 */
#include "sg_solver.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Small helpers                                                      */
/* ------------------------------------------------------------------ */

static bool sg_rel_holds(sg_rel_t r, uint32_t a, uint32_t b)
{
    switch (r) {
    case SG_REL_EQ:  return a == b;
    case SG_REL_NE:  return a != b;
    case SG_REL_ULT: return a < b;
    case SG_REL_UGE: return a >= b;
    case SG_REL_SLT: return (int32_t)a < (int32_t)b;
    case SG_REL_SGE: return (int32_t)a >= (int32_t)b;
    }
    return false;
}

bool sg_constraint_holds(const sg_constraint_t *c, bool want_taken,
                         struct sg_mem *mem, const uint8_t *input,
                         size_t input_len)
{
    if (!c->expr)
        return true; /* no symbolic content: nothing to solve */
    uint32_t v = sg_ex_eval(c->expr, mem, input, input_len);
    return sg_rel_holds(c->rel, v, c->constant) == want_taken;
}

/* ------------------------------------------------------------------ */
/* Assignment bookkeeping: which input bytes are already fixed.       */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t *in;      /* working input */
    bool    *fixed;   /* per-byte: value is already committed */
    size_t   len;
} sg_assign_t;

/* Set byte i to v if free, or check it if fixed. */
static bool sg_assign_byte(sg_assign_t *a, size_t i, uint8_t v)
{
    if (i >= a->len)
        return false;
    if (a->fixed[i])
        return a->in[i] == v;
    a->in[i] = v;
    a->fixed[i] = true;
    return true;
}

/* ------------------------------------------------------------------ */
/* Per-byte propagation: solve `expr == target` by assigning bytes.   */
/*                                                                      */
/* Returns true when expr can be made equal to target (bytes assigned   */
/* as needed); false when it cannot. On failure the caller rolls the    */
/* assignment back, so partial progress never leaks into the next try.  */
/* ------------------------------------------------------------------ */

/* Flatten an OR tree of shifted input bytes into (byte, shift) pairs
 * plus a constant OR term. Returns false when the tree is not such a
 * word-load pattern. Used for `LW` results and for SLICE targets. */
typedef struct { size_t byte; unsigned shift; } sg_word_term_t;

#define SG_MAX_WORD_TERMS 8

static bool sg_flatten_word(const sg_expr_t *e, sg_word_term_t *terms,
                            size_t *nterms, uint32_t *const_or)
{
    if (!e)
        return false;
    if (e->kind == SG_EX_OR) {
        size_t na = 0, nb = 0;
        uint32_t ca = 0, cb = 0;
        sg_word_term_t ta[SG_MAX_WORD_TERMS], tb[SG_MAX_WORD_TERMS];
        if (!sg_flatten_word(e->a, ta, &na, &ca))
            return false;
        if (!sg_flatten_word(e->b, tb, &nb, &cb))
            return false;
        if (na + nb > SG_MAX_WORD_TERMS)
            return false;
        memcpy(terms, ta, na * sizeof(*terms));
        memcpy(terms + na, tb, nb * sizeof(*terms));
        *nterms = na + nb;
        *const_or = ca | cb;
        return true;
    }
    if (e->kind == SG_EX_SHL && e->b && e->b->kind == SG_EX_CONST &&
        e->b->value < 32 && e->a && e->a->kind == SG_EX_INPUT) {
        terms[0].byte = e->a->aux;
        terms[0].shift = e->b->value;
        *nterms = 1;
        *const_or = 0;
        return true;
    }
    if (e->kind == SG_EX_INPUT) {
        terms[0].byte = e->aux;
        terms[0].shift = 0;
        *nterms = 1;
        *const_or = 0;
        return true;
    }
    if (e->kind == SG_EX_CONST) {
        *nterms = 0;
        *const_or = e->value;
        return true;
    }
    return false;
}

/* Solve a word-load pattern == target. */
static bool sg_solve_word(const sg_expr_t *e, uint32_t target, sg_assign_t *a)
{
    sg_word_term_t terms[SG_MAX_WORD_TERMS];
    size_t nterms = 0;
    uint32_t const_or = 0;
    if (!sg_flatten_word(e, terms, &nterms, &const_or))
        return false;
    if ((target & const_or) != const_or)
        return false; /* constant OR bits are not in the target */
    for (size_t i = 0; i < nterms; i++) {
        uint8_t want = (uint8_t)((target >> terms[i].shift) & 0xFF);
        if (!sg_assign_byte(a, terms[i].byte, want))
            return false;
    }
    return true;
}

static bool sg_solve_eq(const sg_expr_t *e, uint32_t target, sg_assign_t *a);

static bool sg_solve_eq(const sg_expr_t *e, uint32_t target, sg_assign_t *a)
{
    if (!e)
        return false;
    switch (e->kind) {
    case SG_EX_CONST:
        return e->value == target;
    case SG_EX_INPUT:
        if (target > 0xFF)
            return false;
        return sg_assign_byte(a, e->aux, (uint8_t)target);
    case SG_EX_LOAD:
        return false; /* memory-dependent: linear stage only */
    case SG_EX_XOR:
        if (e->b && e->b->kind == SG_EX_CONST)
            return sg_solve_eq(e->a, target ^ e->b->value, a);
        if (e->a && e->a->kind == SG_EX_CONST)
            return sg_solve_eq(e->b, target ^ e->a->value, a);
        /* Both sides symbolic: fall through to the word pattern. */
        return sg_solve_word(e, target, a);
    case SG_EX_AND:
        if (e->b && e->b->kind == SG_EX_CONST) {
            uint32_t mask = e->b->value;
            if ((target & ~mask) != 0)
                return false;
            if (e->a && e->a->kind == SG_EX_INPUT && mask == 0xFF)
                return sg_assign_byte(a, e->a->aux, (uint8_t)target);
            return e->a ? sg_solve_eq(e->a, target, a) : false;
        }
        if (e->a && e->a->kind == SG_EX_CONST) {
            uint32_t mask = e->a->value;
            if ((target & ~mask) != 0)
                return false;
            if (e->b && e->b->kind == SG_EX_INPUT && mask == 0xFF)
                return sg_assign_byte(a, e->b->aux, (uint8_t)target);
            return e->b ? sg_solve_eq(e->b, target, a) : false;
        }
        return sg_solve_word(e, target, a);
    case SG_EX_OR:
        if (e->b && e->b->kind == SG_EX_CONST) {
            uint32_t k = e->b->value;
            if ((target & k) != k)
                return false;
            return e->a ? sg_solve_eq(e->a, target & ~k, a) : false;
        }
        if (e->a && e->a->kind == SG_EX_CONST) {
            uint32_t k = e->a->value;
            if ((target & k) != k)
                return false;
            return e->b ? sg_solve_eq(e->b, target & ~k, a) : false;
        }
        return sg_solve_word(e, target, a);
    case SG_EX_ADD:
        if (e->b && e->b->kind == SG_EX_CONST)
            return e->a ? sg_solve_eq(e->a, target - e->b->value, a) : false;
        if (e->a && e->a->kind == SG_EX_CONST)
            return e->b ? sg_solve_eq(e->b, target - e->a->value, a) : false;
        return false;
    case SG_EX_SUB:
        if (e->b && e->b->kind == SG_EX_CONST)
            return e->a ? sg_solve_eq(e->a, target + e->b->value, a) : false;
        if (e->a && e->a->kind == SG_EX_CONST)
            return e->b ? sg_solve_eq(e->b, e->a->value - target, a) : false;
        return false;
    case SG_EX_SHL:
        if (e->b && e->b->kind == SG_EX_CONST) {
            unsigned k = e->b->value & 31;
            if (k == 0)
                return e->a ? sg_solve_eq(e->a, target, a) : false;
            if ((target & ((1u << k) - 1u)) != 0)
                return false; /* shifted-out low bits must be zero */
            return e->a ? sg_solve_eq(e->a, target >> k, a) : false;
        }
        return false;
    case SG_EX_SHR:
        if (e->b && e->b->kind == SG_EX_CONST) {
            unsigned k = e->b->value & 31;
            if (k == 0)
                return e->a ? sg_solve_eq(e->a, target, a) : false;
            if (k < 32 && (target >> (32 - k)) != 0)
                return false; /* top bits of a SHR result are zero */
            return e->a ? sg_solve_eq(e->a, target << k, a) : false;
        }
        return false;
    case SG_EX_SLICE: {
        /* Byte `aux` of the inner expression == target. Only a
         * word-load pattern can be solved this way. */
        sg_word_term_t terms[SG_MAX_WORD_TERMS];
        size_t nterms = 0;
        uint32_t const_or = 0;
        if (!e->a || !sg_flatten_word(e->a, terms, &nterms, &const_or))
            return false;
        unsigned want_shift = e->aux * 8;
        for (size_t i = 0; i < nterms; i++) {
            if (terms[i].shift == want_shift)
                return sg_assign_byte(a, terms[i].byte, (uint8_t)target);
        }
        /* The byte is constant in the pattern: it must already match. */
        return (((const_or >> want_shift) & 0xFF) == (target & 0xFF));
    }
    }
    return false;
}

/* Solve a single effective constraint ("(expr rel constant) must be
 * true") by per-byte propagation. `a` is the working assignment; on
 * failure the caller rolls it back. */
static bool sg_solve_one_byte(const sg_constraint_t *c, sg_assign_t *a,
                              struct sg_mem *mem)
{
    if (!c->expr)
        return true;
    switch (c->rel) {
    case SG_REL_EQ:
        return sg_solve_eq(c->expr, c->constant, a);
    case SG_REL_NE: {
        /* If already unequal, done. Otherwise perturb one free input
         * byte the expression depends on until it differs. */
        uint32_t cur = sg_ex_eval(c->expr, mem, a->in, a->len);
        if (cur != c->constant)
            return true;
        for (size_t i = 0; i < a->len; i++) {
            if (a->fixed[i])
                continue;
            uint8_t saved = a->in[i];
            for (unsigned t = 1; t < 256; t++) {
                a->in[i] = (uint8_t)(saved + t);
                if (sg_ex_eval(c->expr, mem, a->in, a->len) != c->constant) {
                    a->fixed[i] = true;
                    return true;
                }
            }
            a->in[i] = saved;
        }
        return false;
    }
    case SG_REL_ULT:
    case SG_REL_UGE:
    case SG_REL_SLT:
    case SG_REL_SGE: {
        /* Single input byte only. The byte is zero-extended, so its
         * value is 0..255 (signed 0..255 too). */
        const sg_expr_t *e = c->expr;
        if (e->kind == SG_EX_SLICE && e->a && e->a->kind == SG_EX_INPUT &&
            e->aux == 0)
            e = e->a;
        if (e->kind != SG_EX_INPUT)
            return false;
        uint32_t k = c->constant;
        uint8_t cur = a->in[e->aux];
        if (a->fixed[e->aux])
            return sg_rel_holds(c->rel, cur, k);
        switch (c->rel) {
        case SG_REL_ULT:
            if (k == 0) return false;
            if (k > 0xFF) break; /* any byte is < k */
            a->in[e->aux] = (uint8_t)(cur < k ? cur : k - 1);
            break;
        case SG_REL_UGE:
            if (k > 0xFF) return false;
            if (k == 0) break; /* any byte is >= 0 */
            a->in[e->aux] = (uint8_t)(cur >= k ? cur : k);
            break;
        case SG_REL_SLT:
            if ((int32_t)k <= 0) return false;
            if ((int32_t)k > 255) break; /* any byte is < k */
            a->in[e->aux] = (uint8_t)(cur < k ? cur : k - 1);
            break;
        case SG_REL_SGE:
            if ((int32_t)k > 255) return false;
            if ((int32_t)k <= 0) break; /* any byte is >= k */
            a->in[e->aux] = (uint8_t)(cur >= k ? cur : k);
            break;
        default:
            return false;
        }
        a->fixed[e->aux] = true;
        return sg_rel_holds(c->rel, a->in[e->aux], k);
    }
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* GF(2) linear solving (CRC-style affine constraints).               */
/* ------------------------------------------------------------------ */

/* A free bit: byte b, bit k inside that byte. */
typedef struct { size_t byte; unsigned bit; } sg_free_bit_t;

/* Collect the free input bits a constraint's expression depends on.
 * Returns the count written to `out` (at most max_out). */
static size_t sg_collect_free_bits(const sg_expr_t *e, const bool *fixed,
                                   size_t input_len, sg_free_bit_t *out,
                                   size_t max_out)
{
    uint32_t *deps = malloc(sizeof(uint32_t) * (input_len ? input_len : 1));
    if (!deps)
        return 0;
    size_t ndep = sg_ex_depends((sg_expr_t *)e, deps, input_len);
    size_t n = 0;
    for (size_t i = 0; i < ndep && n < max_out; i++) {
        size_t byte = deps[i];
        if (byte >= input_len || fixed[byte])
            continue;
        for (unsigned k = 0; k < 8 && n < max_out; k++) {
            out[n].byte = byte;
            out[n].bit = k;
            n++;
        }
    }
    free(deps);
    return n;
}

/* Set all free bits in `in` to the given pattern (pattern bit j set iff
 * (pat >> j) & 1, for j < nbits). */
static void sg_apply_pattern(uint8_t *in, const sg_free_bit_t *bits,
                             size_t nbits, const uint8_t *pat, size_t npat)
{
    for (size_t j = 0; j < nbits; j++) {
        size_t byte = bits[j].byte;
        unsigned k = bits[j].bit;
        bool set = (j / 8 < npat) && ((pat[j / 8] >> (j % 8)) & 1);
        if (set)
            in[byte] |= (uint8_t)(1u << k);
        else
            in[byte] &= (uint8_t)~(1u << k);
    }
}

/* Verify that `expr` is affine in the free bits under `base`:
 * f(x^y) == f(x) ^ f(y) ^ f(0) for a few fixed test patterns.
 * Returns false when the check fails. */
static bool sg_is_affine(const sg_expr_t *e, struct sg_mem *mem,
                         const uint8_t *base, size_t input_len,
                         const sg_free_bit_t *bits, size_t nbits)
{
    uint8_t *tmp = malloc(input_len ? input_len : 1);
    size_t npat = (nbits + 7) / 8 + 1;
    uint8_t *pat = calloc(npat, 1);
    uint8_t *pat2 = calloc(npat, 1);
    if (!tmp || !pat || !pat2) {
        free(tmp);
        free(pat);
        free(pat2);
        return false;
    }
    memcpy(tmp, base, input_len);
    uint32_t f0 = sg_ex_eval((sg_expr_t *)e, mem, tmp, input_len);

    /* Three fixed patterns: alternating bits, every third bit, and a
     * fixed pseudo-random pattern. Each is checked against a shifted
     * copy of itself. */
    for (int round = 0; round < 3; round++) {
        memset(pat, 0, npat);
        for (size_t j = 0; j < nbits; j++) {
            bool set;
            if (round == 0)
                set = (j % 2 == 0);
            else if (round == 1)
                set = (j % 3 == 0);
            else
                set = ((j * 2654435761u) >> 24) & 1;
            if (set)
                pat[j / 8] |= (uint8_t)(1u << (j % 8));
        }
        memcpy(tmp, base, input_len);
        sg_apply_pattern(tmp, bits, nbits, pat, npat);
        uint32_t fp = sg_ex_eval((sg_expr_t *)e, mem, tmp, input_len);

        memset(pat2, 0, npat);
        for (size_t j = 0; j + 1 < nbits; j++) {
            if ((pat[(j + 1) / 8] >> ((j + 1) % 8)) & 1)
                pat2[j / 8] |= (uint8_t)(1u << (j % 8));
        }
        memcpy(tmp, base, input_len);
        sg_apply_pattern(tmp, bits, nbits, pat2, npat);
        uint32_t fq = sg_ex_eval((sg_expr_t *)e, mem, tmp, input_len);

        for (size_t j = 0; j < npat; j++)
            pat2[j] ^= pat[j];
        memcpy(tmp, base, input_len);
        sg_apply_pattern(tmp, bits, nbits, pat2, npat);
        uint32_t fpq = sg_ex_eval((sg_expr_t *)e, mem, tmp, input_len);
        if (fpq != (fp ^ fq ^ f0)) {
            free(tmp);
            free(pat);
            free(pat2);
            return false;
        }
    }
    free(tmp);
    free(pat);
    free(pat2);
    return true;
}

/* Solve a set of EQ constraints jointly over GF(2). The constraints
 * are the ones the byte stage could not solve. `a` is the working
 * assignment; solved bits are committed (marked fixed). */
static bool sg_solve_linear(const sg_constraint_t *cons, size_t ncons,
                            sg_assign_t *a, struct sg_mem *mem,
                            sg_arena_t *arena)
{
    (void)arena;
    size_t max_bits = a->len * 8;
    sg_free_bit_t *bits = malloc(sizeof(sg_free_bit_t) * (max_bits ? max_bits : 1));
    bool *in_system = calloc(max_bits ? max_bits : 1, 1);
    if (!bits || !in_system) {
        free(bits);
        free(in_system);
        return false;
    }
    size_t nbits = 0;
    for (size_t c = 0; c < ncons; c++) {
        if (!cons[c].expr || cons[c].rel != SG_REL_EQ)
            continue;
        sg_free_bit_t *tmp = malloc(sizeof(sg_free_bit_t) * (max_bits ? max_bits : 1));
        if (!tmp)
            continue;
        size_t n = sg_collect_free_bits(cons[c].expr, a->fixed, a->len,
                                        tmp, max_bits);
        for (size_t j = 0; j < n; j++) {
            size_t global = tmp[j].byte * 8 + tmp[j].bit;
            if (!in_system[global] && nbits < max_bits) {
                in_system[global] = true;
                bits[nbits++] = tmp[j];
            }
        }
        free(tmp);
    }
    if (nbits == 0) {
        free(bits);
        free(in_system);
        /* No free bits: the constraints must already hold. */
        for (size_t c = 0; c < ncons; c++) {
            if (cons[c].expr && cons[c].rel == SG_REL_EQ &&
                !sg_constraint_holds(&cons[c], true, mem, a->in, a->len)) {
                return false;
            }
        }
        return true;
    }

    /* Verify affinity for every constraint before building the system. */
    for (size_t c = 0; c < ncons; c++) {
        if (!cons[c].expr || cons[c].rel != SG_REL_EQ)
            continue;
        if (!sg_is_affine(cons[c].expr, mem, a->in, a->len, bits, nbits)) {
            free(bits);
            free(in_system);
            return false;
        }
    }

    /* Build the system: one row per output bit of each constraint.
     * Row layout: nbits coefficient bits + 1 RHS bit. */
    size_t nrows = 0;
    for (size_t c = 0; c < ncons; c++)
        if (cons[c].expr && cons[c].rel == SG_REL_EQ)
            nrows += 32;
    size_t words = (nbits + 1 + 63) / 64;
    uint64_t *mat = calloc(nrows * words, sizeof(uint64_t));
    uint8_t *tmp = malloc(a->len ? a->len : 1);
    if (!mat || !tmp) {
        free(mat);
        free(tmp);
        free(bits);
        free(in_system);
        return false;
    }
    size_t row = 0;
    for (size_t c = 0; c < ncons; c++) {
        if (!cons[c].expr || cons[c].rel != SG_REL_EQ)
            continue;
        memcpy(tmp, a->in, a->len);
        uint32_t base = sg_ex_eval(cons[c].expr, mem, tmp, a->len);
        uint32_t rhs = base ^ cons[c].constant;
        /* Response of each free bit, one at a time. */
        for (size_t j = 0; j < nbits; j++) {
            memcpy(tmp, a->in, a->len);
            tmp[bits[j].byte] ^= (uint8_t)(1u << bits[j].bit);
            uint32_t resp = sg_ex_eval(cons[c].expr, mem, tmp, a->len) ^ base;
            for (unsigned k = 0; k < 32; k++) {
                if ((resp >> k) & 1)
                    mat[(row + k) * words + (j / 64)] |= (1ULL << (j % 64));
            }
        }
        for (unsigned k = 0; k < 32; k++) {
            if ((rhs >> k) & 1)
                mat[(row + k) * words + (nbits / 64)] |= (1ULL << (nbits % 64));
        }
        row += 32;
    }
    free(tmp);

    /* Gaussian elimination to reduced row echelon form over GF(2). */
    size_t *pivot_col = malloc(nrows * sizeof(size_t));
    if (!pivot_col) {
        free(mat);
        free(bits);
        free(in_system);
        return false;
    }
    size_t n_pivots = 0;
    size_t r = 0;
    for (size_t col = 0; col < nbits && r < nrows; col++) {
        size_t sel = r;
        while (sel < nrows &&
               !(mat[sel * words + (col / 64)] & (1ULL << (col % 64))))
            sel++;
        if (sel == nrows)
            continue; /* free variable */
        if (sel != r) {
            for (size_t w = 0; w < words; w++) {
                uint64_t t = mat[sel * words + w];
                mat[sel * words + w] = mat[r * words + w];
                mat[r * words + w] = t;
            }
        }
        for (size_t i = 0; i < nrows; i++) {
            if (i != r &&
                (mat[i * words + (col / 64)] & (1ULL << (col % 64)))) {
                for (size_t w = 0; w < words; w++)
                    mat[i * words + w] ^= mat[r * words + w];
            }
        }
        pivot_col[n_pivots++] = col;
        r++;
    }
    /* Inconsistent row: all-zero coefficients, RHS 1. */
    for (size_t i = 0; i < nrows; i++) {
        bool all_zero = true;
        for (size_t w = 0; w < words; w++) {
            uint64_t m = mat[i * words + w];
            if (w == nbits / 64)
                m &= ~(1ULL << (nbits % 64)); /* ignore RHS */
            if (m) {
                all_zero = false;
                break;
            }
        }
        if (all_zero &&
            (mat[i * words + (nbits / 64)] & (1ULL << (nbits % 64)))) {
            free(pivot_col);
            free(mat);
            free(bits);
            free(in_system);
            return false;
        }
    }
    /* Solution: pivot variables take the RHS; free variables stay 0. */
    for (size_t p = 0; p < n_pivots; p++) {
        size_t col = pivot_col[p];
        bool val = (mat[p * words + (nbits / 64)] & (1ULL << (nbits % 64))) != 0;
        if (val) {
            a->in[bits[col].byte] |= (uint8_t)(1u << bits[col].bit);
            a->fixed[bits[col].byte] = true;
        }
    }
    free(pivot_col);
    free(mat);
    free(bits);
    free(in_system);

    /* Verify every constraint now holds. */
    for (size_t c = 0; c < ncons; c++) {
        if (cons[c].expr && !sg_constraint_holds(&cons[c], true, mem, a->in, a->len))
            return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Top level                                                          */
/* ------------------------------------------------------------------ */

/* Free the working buffers of a failed solve and report failure.
 * Any pointer may be NULL (not yet allocated, or already released);
 * free(NULL) is a no-op. */
static uint8_t *sg_solve_fail(size_t *pending, uint8_t *in, bool *fixed,
                              sg_constraint_t *eff)
{
    free(pending);
    free(in);
    free(fixed);
    free(eff);
    return NULL;
}

uint8_t *sg_solve(const sg_constraint_t *cons, size_t ncons, int flip_idx,
                  const uint8_t *base_input, size_t input_len,
                  struct sg_mem *mem, sg_arena_t *arena)
{
    if (ncons == 0 || input_len == 0) {
        uint8_t *out = malloc(input_len ? input_len : 1);
        if (out)
            memcpy(out, base_input, input_len);
        return out;
    }

    /* Normalise to "must be true" constraints: for each recorded
     * constraint, the needed truth value is taken XOR flipped. */
    sg_constraint_t *eff = malloc(ncons * sizeof(sg_constraint_t));
    if (!eff)
        return NULL;
    for (size_t i = 0; i < ncons; i++) {
        eff[i] = cons[i];
        bool want = cons[i].taken != ((int)i == flip_idx);
        if (!want)
            eff[i].rel = sg_rel_negate(cons[i].rel);
        /* rel now means "must be true"; taken is no longer used. */
    }

    uint8_t *in = malloc(input_len);
    bool *fixed = calloc(input_len, 1);
    if (!in || !fixed) {
        return sg_solve_fail(NULL, in, fixed, eff);
    }
    memcpy(in, base_input, input_len);
    sg_assign_t a = { .in = in, .fixed = fixed, .len = input_len };

    /* Stage 1: per-byte propagation, in order. On failure for one
     * constraint, roll the assignment back to before that constraint
     * and leave it for the linear stage. */
    size_t *pending = malloc(ncons * sizeof(size_t));
    size_t npending = 0;
    if (!pending) {
        return sg_solve_fail(NULL, in, fixed, eff);
    }
    for (size_t i = 0; i < ncons; i++) {
        if (sg_constraint_holds(&eff[i], true, mem, in, input_len))
            continue;
        uint8_t *save_in = malloc(input_len);
        bool *save_fixed = malloc(input_len);
        if (!save_in || !save_fixed) {
            free(save_in);
            free(save_fixed);
            pending[npending++] = i;
            continue;
        }
        memcpy(save_in, in, input_len);
        memcpy(save_fixed, fixed, input_len);
        if (sg_solve_one_byte(&eff[i], &a, mem)) {
            /* Re-check: the propagation may have set bytes that
             * satisfy this one but break an earlier one. */
            if (sg_constraint_holds(&eff[i], true, mem, in, input_len)) {
                free(save_in);
                free(save_fixed);
                continue;
            }
        }
        memcpy(in, save_in, input_len);
        memcpy(fixed, save_fixed, input_len);
        free(save_in);
        free(save_fixed);
        pending[npending++] = i;
    }

    /* Stage 2: joint GF(2) linear solving for the leftovers (EQ only). */
    if (npending > 0) {
        sg_constraint_t *left = malloc(npending * sizeof(sg_constraint_t));
        if (!left) {
            return sg_solve_fail(pending, in, fixed, eff);
        }
        size_t nleft = 0;
        for (size_t i = 0; i < npending; i++) {
            if (eff[pending[i]].rel == SG_REL_EQ)
                left[nleft++] = eff[pending[i]];
        }
        bool ok = true;
        if (nleft > 0)
            ok = sg_solve_linear(left, nleft, &a, mem, arena);
        free(left);
        if (!ok) {
            return sg_solve_fail(pending, in, fixed, eff);
        }
        /* Non-EQ leftovers must hold after the linear stage; if one
         * does not, the solve fails. */
        for (size_t i = 0; i < npending; i++) {
            if (eff[pending[i]].rel != SG_REL_EQ &&
                !sg_constraint_holds(&eff[pending[i]], true, mem, in, input_len)) {
                return sg_solve_fail(pending, in, fixed, eff);
            }
        }
    }
    free(pending);

    /* Final verification: every effective constraint must hold. */
    for (size_t i = 0; i < ncons; i++) {
        if (!sg_constraint_holds(&eff[i], true, mem, in, input_len)) {
            return sg_solve_fail(NULL, in, fixed, eff);
        }
    }
    free(fixed);
    free(eff);
    return in;
}
