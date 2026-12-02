/* sg_fuzz.c — coverage-guided fuzzing loop.
 *
 * Concolic loop: run the firmware, keep inputs that reach new coverage,
 * flip recorded path constraints to reach the branches the run did not
 * take, and mutate inputs deterministically. Deterministic for a fixed
 * seed: same firmware and same seed give the same runs, in the same
 * order.
 *
 * Queue rule: every dequeued input has its recorded path constraints
 * flipped (flips are cheap and targeted — a flip solution sits on the
 * frontier even when a mutation already covered its edges, because a
 * mutation can "steal" the coverage of the very input the solver
 * produced). Only inputs that reach new coverage (or the seed) are
 * mutated, since a full mutation round is a blind search and would burn
 * the budget on dead ends. Flip solutions and coverage-adding
 * mutations are enqueued; the seen-set dedup keeps the queue bounded.
 */
#include "sg_fuzz.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#define SG_FUZZ_MAX_STEPS 100000u
#define SG_FUZZ_DEFAULT_MAX_ITERS 5000u

uint32_t sg_default_input_addr(sg_arch_t arch, uint32_t base)
{
    if (arch == SG_ARCH_RISCV)
        return base + 0x18000u;
    return 0x20008000u;
}

uint32_t sg_default_ram_base(sg_arch_t arch)
{
    return arch == SG_ARCH_RISCV ? 0x80010000u : 0x20000000u;
}

uint32_t sg_default_stack_top(sg_arch_t arch)
{
    /* Top of RAM = the RAM/input boundary. */
    return sg_default_ram_base(arch) + SG_FUZZ_RAM_SIZE;
}

void sg_fuzz_free_result(sg_fuzz_result_t *out)
{
    if (!out)
        return;
    free(out->crash_input);
    out->crash_input = NULL;
    out->crash_input_len = 0;
}

/* ------------------------------------------------------------------ */
/* Queue + seen set                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t **items;
    size_t len;
    size_t cap;
    size_t head;
    uint64_t *seen; /* FNV-1a hashes of enqueued inputs */
    size_t nseen;
    size_t capseen;
} sg_queue_t;

static uint64_t sg_hash_input(const uint8_t *in, size_t len)
{
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= in[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static bool sg_queue_seen(sg_queue_t *q, const uint8_t *in, size_t len)
{
    uint64_t h = sg_hash_input(in, len);
    for (size_t i = 0; i < q->nseen; i++) {
        if (q->seen[i] == h)
            return true;
    }
    return false;
}

static bool sg_queue_push(sg_queue_t *q, const uint8_t *in, size_t len)
{
    if (sg_queue_seen(q, in, len))
        return false;
    if (q->nseen == q->capseen) {
        size_t nc = q->capseen ? q->capseen * 2 : 64;
        uint64_t *ns = realloc(q->seen, nc * sizeof(uint64_t));
        if (!ns)
            return false;
        q->seen = ns;
        q->capseen = nc;
    }
    q->seen[q->nseen++] = sg_hash_input(in, len);
    if (q->len == q->cap) {
        size_t nc = q->cap ? q->cap * 2 : 64;
        uint8_t **ni = realloc(q->items, nc * sizeof(uint8_t *));
        if (!ni)
            return false;
        q->items = ni;
        q->cap = nc;
    }
    uint8_t *copy = malloc(len ? len : 1);
    if (!copy)
        return false;
    memcpy(copy, in, len);
    q->items[q->len++] = copy;
    return true;
}

static uint8_t *sg_queue_pop(sg_queue_t *q)
{
    if (q->head >= q->len)
        return NULL;
    return q->items[q->head++];
}

static void sg_queue_free(sg_queue_t *q)
{
    for (size_t i = q->head; i < q->len; i++)
        free(q->items[i]);
    free(q->items);
    free(q->seen);
    memset(q, 0, sizeof(*q));
}

/* ------------------------------------------------------------------ */
/* One run + coverage merge                                           */
/* ------------------------------------------------------------------ */

/* Run `input` once. Returns the emulator status. Merges the run's
 * coverage into `global` and reports whether any edge was new. */
static sg_status_t sg_fuzz_run_once(sg_emu_t *e, const uint8_t *input,
                                    size_t input_len, uint8_t *global,
                                    bool *new_cov, size_t *new_edges)
{
    sg_emu_reset(e, input, input_len);
    sg_status_t st = sg_emu_run(e);
    *new_cov = false;
    *new_edges = 0;
    for (size_t i = 0; i < SG_COV_SIZE; i++) {
        if (e->cov[i] == 0)
            continue;
        if (global[i] == 0) {
            *new_cov = true;
            (*new_edges)++;
        }
        unsigned sum = global[i] + e->cov[i];
        global[i] = (uint8_t)(sum > 255 ? 255 : sum);
    }
    return st;
}

static bool sg_write_file(const char *dir, const char *name,
                          const uint8_t *data, size_t len)
{
    if (!dir)
        return false;
    char path[1024];
    if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    size_t w = fwrite(data, 1, len, f);
    fclose(f);
    return w == len;
}

static void sg_mkdir_p(const char *dir)
{
    if (!dir || !*dir)
        return;
    /* Create one level (the caller passes a single directory name). */
    mkdir(dir, 0755);
}

/* ------------------------------------------------------------------ */
/* Deterministic mutations                                            */
/* ------------------------------------------------------------------ */

/* Apply mutation number `m` to `base` (input_len bytes) into `out`.
 * The mutation space, in order: single-bit flips, byte sets, 16-bit
 * interesting values, 32-bit interesting values. Returns false when
 * `m` is past the end of the space. */
static bool sg_mutate(const uint8_t *base, size_t len, size_t m, uint8_t *out)
{
    memcpy(out, base, len);
    size_t n_bit = len * 8;
    if (m < n_bit) {
        size_t byte = m / 8;
        unsigned bit = (unsigned)(m % 8);
        out[byte] ^= (uint8_t)(1u << bit);
        return true;
    }
    m -= n_bit;
    static const uint8_t byte_vals[4] = { 0x00, 0xFF, 0x41, 0x42 };
    size_t n_byte = len * 4;
    if (m < n_byte) {
        size_t byte = m / 4;
        out[byte] = byte_vals[m % 4];
        return true;
    }
    m -= n_byte;
    /* Byte +/- 1. */
    size_t n_inc = len * 2;
    if (m < n_inc) {
        size_t byte = m / 2;
        out[byte] = (uint8_t)(base[byte] + ((m % 2) ? 1 : -1));
        return true;
    }
    m -= n_inc;
    if (len >= 2) {
        static const uint16_t vals16[4] = { 0x0000, 0xFFFF, 0x8000, 0x7FFF };
        size_t n16 = (len - 1) * 4;
        if (m < n16) {
            size_t off = m / 4;
            uint16_t v = vals16[m % 4];
            out[off] = (uint8_t)(v & 0xFF);
            out[off + 1] = (uint8_t)(v >> 8);
            return true;
        }
        m -= n16;
    }
    if (len >= 4) {
        static const uint32_t vals32[4] = { 0x00000000u, 0xFFFFFFFFu,
                                            0x80000000u, 0x7FFFFFFFu };
        size_t n32 = (len - 3) * 4;
        if (m < n32) {
            size_t off = m / 4;
            uint32_t v = vals32[m % 4];
            out[off] = (uint8_t)(v & 0xFF);
            out[off + 1] = (uint8_t)((v >> 8) & 0xFF);
            out[off + 2] = (uint8_t)((v >> 16) & 0xFF);
            out[off + 3] = (uint8_t)((v >> 24) & 0xFF);
            return true;
        }
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* Main loop                                                          */
/* ------------------------------------------------------------------ */

sg_status_t sg_fuzz_run(const sg_fuzz_config_t *cfg, const uint8_t *fw,
                        size_t fw_len, sg_fuzz_result_t *out)
{
    memset(out, 0, sizeof(*out));
    out->outcome = SG_OK;
    if (!cfg || !fw || fw_len == 0 || cfg->input_len == 0) {
        out->outcome = SG_ILLEGAL;
        return SG_ILLEGAL;
    }
    size_t max_iters = cfg->max_iters ? cfg->max_iters : SG_FUZZ_DEFAULT_MAX_ITERS;
    uint32_t base = cfg->base;
    uint32_t entry = cfg->entry ? cfg->entry : base;
    uint32_t input_addr = cfg->input_addr ? cfg->input_addr
                                          : sg_default_input_addr(cfg->arch, base);
    uint32_t ram_base = sg_default_ram_base(cfg->arch);
    uint32_t stack_top = sg_default_stack_top(cfg->arch);

    sg_emu_t emu;
    sg_emu_init(&emu, cfg->arch, fw, fw_len, base, ram_base,
                SG_FUZZ_RAM_SIZE, input_addr, cfg->input_len, entry,
                stack_top, SG_FUZZ_MAX_STEPS, true, false);

    uint8_t *global = calloc(SG_COV_SIZE, 1);
    uint8_t *seed = malloc(cfg->input_len);
    uint8_t *mut = malloc(cfg->input_len);
    if (!global || !seed || !mut) {
        free(global);
        free(seed);
        free(mut);
        sg_emu_free(&emu);
        out->outcome = SG_NOMEM;
        return SG_NOMEM;
    }
    if (cfg->seed_input)
        memcpy(seed, cfg->seed_input, cfg->input_len);
    else
        memset(seed, 0, cfg->input_len);

    sg_queue_t q;
    memset(&q, 0, sizeof(q));
    if (cfg->out_dir)
        sg_mkdir_p(cfg->out_dir);
    sg_queue_push(&q, seed, cfg->input_len);
    free(seed);

    sg_status_t ret = SG_OK;
    size_t crash_no = 0;
    while (q.head < q.len && out->runs < max_iters) {
        uint8_t *input = sg_queue_pop(&q);
        if (!input)
            break;
        bool is_seed = (out->runs == 0);
        bool new_cov = false;
        size_t new_edges = 0;
        sg_status_t st = sg_fuzz_run_once(&emu, input, cfg->input_len,
                                          global, &new_cov, &new_edges);
        out->runs++;
        if (cfg->verbose) {
            fprintf(stderr, "[fuzz] run %llu input=", (unsigned long long)out->runs);
            for (size_t i = 0; i < cfg->input_len; i++)
                fprintf(stderr, "%02x", input[i]);
            fprintf(stderr, " status=%d new_cov=%d new_edges=%zu ncons=%zu\n",
                    (int)st, new_cov, new_edges, emu.nconstraints);
        }
        if (st == SG_FAULT) {
            out->crashes++;
            out->crash_input = malloc(cfg->input_len);
            if (out->crash_input) {
                memcpy(out->crash_input, input, cfg->input_len);
                out->crash_input_len = cfg->input_len;
            }
            out->crash_addr = emu.fault_pc;
            out->crash_status = st;
            out->outcome = SG_FAULT;
            if (cfg->out_dir) {
                char name[64];
                snprintf(name, sizeof(name), "crash-%03zu.bin", crash_no++);
                sg_write_file(cfg->out_dir, name, input, cfg->input_len);
            }
            free(input);
            ret = SG_FAULT;
            goto done;
        }
        /* Flip constraints for EVERY dequeued input, whether or not it
         * added new coverage. A mutation round can cover an edge before
         * the solver-produced input that reaches it is dequeued (the
         * mutation and the flip solution are often the same bytes, and
         * the mutation "steals" the coverage) — but the flip solution
         * still sits on the frontier and must be flipped to go deeper.
         * Gating flips on new coverage stalls the chain (seen on the
         * ARM magic blob). The seen-set dedup bounds the queue. */
        if (cfg->solve) {
            for (size_t ci = emu.nconstraints; ci > 0; ci--) {
                size_t idx = ci - 1;
                uint8_t *sol = sg_solve(emu.constraints, emu.nconstraints,
                                        (int)idx, input, cfg->input_len,
                                        &emu.mem, &emu.arena);
                if (cfg->verbose) {
                    fprintf(stderr, "[fuzz]   flip %zu -> %s", idx,
                            sol ? "solved" : "fail");
                    if (sol) {
                        fprintf(stderr, " input=");
                        for (size_t i = 0; i < cfg->input_len; i++)
                            fprintf(stderr, "%02x", sol[i]);
                    }
                    fprintf(stderr, "\n");
                }
                if (sol) {
                    out->solves_ok++;
                    sg_queue_push(&q, sol, cfg->input_len);
                    free(sol);
                } else {
                    out->solves_fail++;
                }
                if (out->runs >= max_iters)
                    break;
            }
        }

        /* Deterministic mutations, run immediately — but only for
         * inputs that added new coverage (or the seed). Mutation is a
         * blind search around a productive input; running a full round
         * on every dequeued input would burn the budget on dead ends.
         * Flips (above) are cheap and targeted, so they run for every
         * input. A mutation that reaches new coverage is enqueued; one
         * that crashes stops the run. */
        if (new_cov || is_seed) {
            for (size_t m = 0; out->runs < max_iters; m++) {
                if (!sg_mutate(input, cfg->input_len, m, mut))
                    break;
                bool m_new = false;
                size_t m_edges = 0;
                sg_status_t mst = sg_fuzz_run_once(&emu, mut, cfg->input_len,
                                                  global, &m_new, &m_edges);
                out->runs++;
                if (mst == SG_FAULT) {
                    out->crashes++;
                    out->crash_input = malloc(cfg->input_len);
                    if (out->crash_input) {
                        memcpy(out->crash_input, mut, cfg->input_len);
                        out->crash_input_len = cfg->input_len;
                    }
                    out->crash_addr = emu.fault_pc;
                    out->crash_status = mst;
                    out->outcome = SG_FAULT;
                    if (cfg->out_dir) {
                        char name[64];
                        snprintf(name, sizeof(name), "crash-%03zu.bin", crash_no++);
                        sg_write_file(cfg->out_dir, name, mut, cfg->input_len);
                    }
                    free(input);
                    ret = SG_FAULT;
                    goto done;
                }
                if (m_new)
                    sg_queue_push(&q, mut, cfg->input_len);
            }
        }
        free(input);
    }

done:
    out->corpus_size = q.len - q.head;
    uint64_t edges = 0;
    for (size_t i = 0; i < SG_COV_SIZE; i++)
        if (global[i] > 0)
            edges++;
    out->edges_covered = edges;
    free(global);
    free(mut);
    sg_queue_free(&q);
    sg_emu_free(&emu);
    return ret;
}
