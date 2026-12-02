/* sg_fuzz.h — coverage-guided fuzzing loop.
 *
 * A concolic fuzzing loop: run the firmware, keep inputs that reach new
 * coverage, flip recorded path constraints to reach the branches the
 * run did not take, and mutate inputs deterministically. Every run is
 * deterministic for a fixed seed — no wall-clock, no randomness that
 * cannot be replayed.
 *
 * `solve` enables constraint solving (the flips). With `solve` off the
 * loop is mutation-only, which is the control experiment for proving a
 * bug is reachable only through solving.
 */
#ifndef SG_FUZZ_H
#define SG_FUZZ_H

#include "sigil.h"
#include "sg_emu.h"
#include "sg_mem.h"
#include "sg_solver.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Memory layout (both arches): flash at the base, RAM 32 KiB, then the
 * input region immediately after RAM, stack top at the RAM/input
 * boundary (the stack grows down into RAM, away from the input). The
 * input region must NOT overlap RAM: sg_mem_find returns the first
 * region containing an address, so an overlapping input would be
 * shadowed by RAM and loads from it would read concrete zeros. */
#define SG_FUZZ_RAM_SIZE 0x8000u

typedef struct {
    sg_arch_t arch;
    uint32_t base;        /* firmware load address */
    uint32_t entry;       /* entry point (0 = base) */
    uint32_t input_addr;  /* input region address (0 = arch default) */
    size_t input_len;     /* input size in bytes */
    size_t max_iters;     /* total-run cap (0 = 1000) */
    bool solve;           /* enable constraint solving / flips */
    uint64_t seed;        /* PRNG seed (deterministic mutations) */
    const char *out_dir;  /* NULL = write no files */
    bool verbose;
    const uint8_t *seed_input; /* NULL = all zeros */
} sg_fuzz_config_t;

typedef struct {
    sg_status_t outcome;   /* SG_OK, SG_FAULT (crash), SG_TIMEOUT, ... */
    uint64_t runs;         /* total emulator runs */
    size_t crashes;
    size_t corpus_size;    /* inputs still in the queue at the end */
    uint64_t edges_covered; /* distinct edges in the global bitmap */
    uint64_t solves_ok;
    uint64_t solves_fail;
    uint8_t *crash_input;  /* malloc'd crashing input, or NULL */
    size_t crash_input_len;
    uint32_t crash_addr;   /* faulting PC */
    sg_status_t crash_status;
} sg_fuzz_result_t;

sg_status_t sg_fuzz_run(const sg_fuzz_config_t *cfg, const uint8_t *fw,
                        size_t fw_len, sg_fuzz_result_t *out);
void sg_fuzz_free_result(sg_fuzz_result_t *out);

/* Arch defaults, used when the config leaves them at 0. */
uint32_t sg_default_input_addr(sg_arch_t arch, uint32_t base);
uint32_t sg_default_ram_base(sg_arch_t arch);
uint32_t sg_default_stack_top(sg_arch_t arch);

#ifdef __cplusplus
}
#endif

#endif /* SG_FUZZ_H */
