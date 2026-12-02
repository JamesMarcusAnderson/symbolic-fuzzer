/* sg_solver.h — deterministic constraint solver.
 *
 * Given the path constraints recorded by a concolic run, find an input
 * that satisfies them (optionally with one constraint flipped, to explore
 * the branch direction the run did not take).
 *
 * Two exact methods, no SMT solver, no guessing:
 *
 *  1. Per-byte propagation. Magic-byte checks are byte equalities (possibly
 *     through XOR/ADD/SUB with a constant, or through a word load, which is
 *     an OR of shifted input bytes). The solver walks the expression and
 *     assigns the bytes directly.
 *
 *  2. Joint GF(2) linear solving. Some checks are not per-byte solvable —
 *     a table-driven CRC is the canonical case: the checksum is an affine
 *     function of the input bits over GF(2) (XOR and shifts only). The
 *     solver evaluates the constraint expression under candidate
 *     assignments, verifies the function really is affine (empirically,
 *     with fixed test patterns), builds the linear system over the free
 *     input bits, and solves it exactly by Gaussian elimination. CRC32 is
 *     affine, so a CRC check falls the same way a magic-byte check does.
 *
 * Ordering constraints (</>=) on symbolic values are handled only for a
 * single input byte; anything else is left to mutation (documented limit).
 * If a constraint cannot be solved, the flip fails and the fuzzer moves
 * on — a failed flip is never a wrong answer.
 */
#ifndef SG_SOLVER_H
#define SG_SOLVER_H

#include "sigil.h"
#include "sg_expr.h"
#include "sg_mem.h"
#include "sg_emu.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Solve constraints[0..ncons-1] with constraints[flip_idx] flipped
 * (flip_idx < 0 means solve as recorded). `base_input` is the starting
 * assignment. Returns a fresh input buffer (caller frees with free()) or
 * NULL when no input satisfies the constraints. */
uint8_t *sg_solve(const sg_constraint_t *cons, size_t ncons, int flip_idx,
                  const uint8_t *base_input, size_t input_len,
                  struct sg_mem *mem, sg_arena_t *arena);

/* Does (expr rel constant) hold under `input`? (want_taken selects the
 * relation as recorded vs negated — see sg_solve for the normalisation.) */
bool sg_constraint_holds(const sg_constraint_t *c, bool want_taken,
                         struct sg_mem *mem, const uint8_t *input,
                         size_t input_len);

#ifdef __cplusplus
}
#endif

#endif /* SG_SOLVER_H */
