# Sigil — Deterministic Symbolic Execution + Coverage-Guided Fuzzer

A bare-metal, single-binary, pure-C11 ARMv7-M / RISC-V micro-emulator and
symbolic constraint solver that takes a stripped firmware `.bin` and finds
memory-corruption bugs by solving its way past magic-byte and CRC checks
instead of guessing. Zero QEMU, zero Python, zero third-party code:
everything written from scratch, all original, our own names.

Plugs into FirmwareScope: link `libsigil.a` and call `sg_fuzz_run()`.

## What it does

Concolic execution. Each run executes the firmware concretely while
tracking symbolic expressions for values computed from the input bytes.
Every branch records a path constraint (expression, relation, taken or
not). The fuzzer flips constraints deepest-first — solving for an input
that takes the branch the run did *not* take — and mutates inputs
deterministically around the ones that reach new coverage. Coverage is a
64 KB bitmap of branch edges (hash of from-PC and to-PC, so taken and
not-taken are different edges), with saturating per-edge counts.

On the test blobs, a crash that random mutation alone never reaches is
found in 11–58 ms (see [Test results](#test-results)).

## Layout

```
src/
  sigil.h      public API + shared types (status, constraints, config)
  sg_expr.h/.c symbolic expressions (arena, byte input, ops, slices)
  sg_mem.h/.c  segmented memory (flash/RAM/input/stack, symbolic loads)
  sg_emu.h/.c  emulator core (registers, branch recording, coverage)
  sg_riscv.c   RV32I base execution (full base ISA)
  sg_arm.c     ARMv7-M Thumb execution (16-bit + selected Thumb-2)
  sg_crc32.h/.c table-driven CRC32 (the solver's CRC target)
  sg_solver.h/.c deterministic constraint solver
  sg_fuzz.h/.c coverage-guided fuzzing loop
  sg_main.c    `sigil` CLI
tests/
  blobs.h      hand-built firmware blobs (encodings verified by --trace)
  test_sigil.c test suite (CRC unit, solver unit, blob sanity, proofs)
  run_tests.sh test runner
Makefile       all / test / check / clean
```

## Build and test

```sh
make            # builds sigil + libsigil.a (cc -std=c11 -O2 -Wall -Wextra)
make test       # builds and runs the test suite
make check      # rebuild from clean, then test
```

## CLI

```
sigil <firmware.bin> [--arch arm|riscv|auto] [--base ADDR]
      [--entry ADDR] [--input-addr ADDR] [--input-len N]
      [--max-iters N] [--out-dir DIR] [--seed N]
      [--seed-input HEX] [--trace] [--no-solve] [--verbose]
```

Exit codes: 0 = finished, no crash; 2 = crash found; 1 = usage/error.
A crash is written to `<out-dir>/crash-NNN.bin` when `--out-dir` is given.

`--arch auto` (the default) distinguishes a Cortex-M vector table
(first word in the RAM range with the reset handler's LSB set) from
RISC-V code. `--trace` runs one concolic execution of the seed input
with the instruction trace on — the trace is the disassembler, and it is
how the hand-encoded test blobs were verified. `--no-solve` disables the
constraint solver (mutation only) for a control run. `--verbose` prints
each fuzz run and each flip solution to stderr.

Example:

```sh
./sigil firmware.bin --arch riscv --input-len 16 --max-iters 5000 \
    --out-dir out
# sigil: firmware.bin arch=riscv base=0x80000000 entry=0x80000000 input=0x80018000 len=16
# runs: 1193
# edges covered: 8
# solves: ok=11 fail=0
# corpus: 6
# CRASH: fault pc=0x80000044 status=fault input=4947414d434548434841434b42000000
# crash input saved under out/
```

## FirmwareScope integration

Link `libsigil.a` and call the fuzzer directly:

```c
#include "sigil.h"

sg_fuzz_cfg_t cfg = {
    .arch       = SG_ARCH_RISCV,
    .base       = 0x80000000,
    .entry      = 0x80000000,
    .input_addr = 0x80018000,
    .input_len  = 16,
    .max_iters  = 5000,
    .solve      = true,
    .seed       = 0x5eed,
    .out_dir    = "out",
    .verbose    = false,
};
sg_fuzz_out_t out;
sg_status_t rc = sg_fuzz_run(firmware, firmware_len, &cfg, &out);
if (rc == SG_FAULT) {
    /* out.crash_input / out.crash_input_len / out.crash_addr */
}
sg_fuzz_out_free(&out);
```

`sg_fuzz_run()` is deterministic for a fixed seed: same firmware and
same seed give the same runs in the same order.

## How the solver works

Two stages, both deterministic, never guessing:

1. **Per-byte propagation.** A constraint whose expression depends on one
   input byte is solved by walking the expression tree from the target
   value back to that byte (magic bytes through XOR/ADD/SUB, word loads
   as an OR of shifted input bytes, SLICE).
2. **Joint GF(2) linear solving.** Constraints that depend on several
   input bytes and are affine over GF(2) — the shape of a table-driven
   CRC32 check — are solved by Gaussian elimination to RREF over the
   input bits. Affinity is verified empirically with fixed test
   patterns before the linear solve is trusted.

Constraints are solved in order with the flipped constraint at a chosen
index, then all constraints are verified against the produced input.
Failure returns NULL — the solver never guesses.

## Queue rule

Every dequeued input has its recorded path constraints flipped (flips
are cheap and targeted — a flip solution sits on the frontier even when
a mutation already covered its edges, because a mutation can "steal"
the coverage of the very input the solver produced). Only inputs that
reach new coverage (or the seed) are mutated, since a full mutation
round is a blind search and would burn the budget on dead ends. Flip
solutions and coverage-adding mutations are enqueued; the seen-set
dedup (FNV-1a hash) keeps the queue bounded.

## Test results

`make test` — 37 passed, 0 failed (clean build, 0 warnings).

- **CRC unit:** `crc32("123456789") == 0xCBF43926`, `crc32("") == 0`,
  `table[1] == 0x77073096`.
- **Solver unit:** `INPUT(0)==0x42` flip; word-load `== 0x414D` gives
  `{4D 41}`; `INPUT(0)^0xFF==0` gives `0xFF`; `INPUT(0)!=0` by
  perturbation; unsatisfiable constraints return NULL.
- **Blob sanity:** each blob's correct input faults and the zero input
  halts (RISC-V magic, deep, cover, CRC; ARM magic).
- **(a) Magic-byte bypass:** RISC-V blob, crash found in 246 runs,
  crash input starts `MAGIB`.
- **(b) CRC bypass:** RISC-V blob, crash found in 74 runs, crash input
  satisfies `crc32(input[0..3]) == 0x77f29dd1`.
- **(c) Deep bug:** solver on — crash found in 1193 runs, input
  matches all four magic values; mutation only — no crash in 337 runs,
  solver never ran. The bug is four nested checks deep.
- **(d) Coverage growth:** seed-only edges 4, guided fuzz edges 14
  (441 runs, 324 solves ok).
- **(e) ARM magic-byte bypass:** Thumb blob, crash found in 572 runs,
  crash input starts `MAGIB`.

Timings on this machine (whole `sigil` runs, wall clock):

| blob | runs | time | result |
|---|---|---|---|
| riscv-magic | 246 | 14 ms | crash |
| riscv-crc | 162 | 11 ms | crash |
| riscv-deep | 1193 | 58 ms | crash |
| arm-magic | 572 | 28 ms | crash |
| riscv-cover | 881 | 43 ms | no crash (by design) |

## Honest limits

- **Emulator coverage is a subset, not the full ISAs.** RISC-V: the
  full RV32I base ISA. ARMv7-M: 16-bit Thumb shifts, add/sub,
  move/compare, data-processing, loads/stores, literal loads, PUSH/POP,
  branches, BKPT — plus selected 32-bit Thumb-2 (BL, MOVW/MOVT, LDR.W,
  STR.W, B.W). Not executed: floating-point, DSP/SIMD, system control
  (MPU, NVIC, SysTick), coprocessor, and most Thumb-2 encodings. A blob
  that uses an unimplemented instruction halts with an unimplemented
  status, not a silent wrong answer.
- **Solver scope.** Ordering constraints (ULT/UGE/SLT/SGE) are solved
  only when they depend on a single input byte. NE is handled by
  perturbation, which is a search, not a proof. A constraint the solver
  cannot handle returns NULL and the fuzzer falls back to mutation for
  that branch.
- **Sign-extended symbolic loads** expose the raw loaded value to the
  solver (documented in `sg_riscv.c`) — a byte load that is later
  sign-extended can produce a constraint the solver mis-reads; the
  fuzzer treats a failed solve as a miss, never as a pass.
- **Expression depth cap 128** — expressions deeper than that degrade
  to their concrete value (the path constraint is dropped, not
  approximated).
- **The seen-set is a linear scan** over FNV-1a hashes — fine at test
  scale, a hash table if the corpus grows past a few thousand inputs.
- **Per-run step budget 100,000 instructions; default max 5,000
  iterations.** A blob with a long loop or a large input can exhaust
  either before reaching the bug.
- **No peripherals, no interrupts, no DMA.** The emulator is a CPU +
  memory only; firmware that talks to real hardware registers will
  fault on the unmapped access (which is reported as a crash — check
  the fault PC before treating it as a bug).
- **ARM branches with conditions HI/LS/GT/LE/VS/VC are concrete-only**
  (no symbolic constraint recorded); EQ/NE/LT/GE and their unsigned
  forms are recorded.
- **The CRC blob uses a table-driven CRC** (no data-dependent branches
  in the loop). A bit-by-bit CRC loop's branch pattern uniquely
  determines the input, which over-determines the joint system — that
  shape is not solvable by this solver and is documented, not hidden.
