/* test_sigil.c — Sigil test suite.
 *
 * Proves, with hand-built firmware blobs whose encodings were verified
 * with the emulator's --trace output before any test trusted them:
 *  (a) a magic-byte check is bypassed via constraint solving,
 *  (b) a CRC32 check is bypassed (joint GF(2) linear solving),
 *  (c) a deep memory-corruption bug is reached that random/deterministic
 *      mutation alone does not reach,
 *  (d) the coverage bitmap grows with guided mutation,
 * plus the ARM magic-byte case, CRC unit tests, and solver unit tests.
 *
 * Exit 0 when every test passes, 1 otherwise.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "sigil.h"
#include "sg_crc32.h"
#include "sg_emu.h"
#include "sg_fuzz.h"
#include "sg_mem.h"
#include "sg_solver.h"
#include "blobs.h"

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; printf("  PASS: " __VA_ARGS__); printf("\n"); } \
    else { g_fail++; printf("  FAIL: " __VA_ARGS__); printf("\n"); } \
} while (0)

/* Run one concolic execution and return the status. */
static sg_status_t run_once(sg_arch_t arch, const uint8_t *fw, size_t fw_len,
                            uint32_t base, const uint8_t *input,
                            size_t input_len, size_t *ncons_out,
                            size_t *edges_out)
{
    sg_emu_t e;
    uint32_t input_addr = sg_default_input_addr(arch, base);
    sg_emu_init(&e, arch, fw, fw_len, base, sg_default_ram_base(arch),
                SG_FUZZ_RAM_SIZE, input_addr, input_len, base,
                sg_default_stack_top(arch), 100000, true, false);
    sg_emu_reset(&e, input, input_len);
    sg_status_t st = sg_emu_run(&e);
    if (ncons_out)
        *ncons_out = e.nconstraints;
    if (edges_out) {
        size_t n = 0;
        for (size_t i = 0; i < SG_COV_SIZE; i++)
            if (e.cov[i])
                n++;
        *edges_out = n;
    }
    sg_emu_free(&e);
    return st;
}

/* Build the CRC blob image: code + CRC table at 0x1000, with the target
 * C (crc32 of `target_input`, 4 bytes) patched into the LUI/ADDI pair.
 * Returns a malloc'd image and its length. */
static uint8_t *build_crc_blob(const uint8_t *target_input, uint32_t *c_out,
                               size_t *len_out)
{
    sg_crc32_init();
    uint32_t c = sg_crc32(target_input, 4);
    *c_out = c;
    size_t img_len = SG_BLOB_RISCV_CRC_TABLE_OFF + 256 * 4;
    uint8_t *img = calloc(1, img_len);
    if (!img)
        return NULL;
    memcpy(img, sg_blob_riscv_crc_code, SG_BLOB_RISCV_CRC_CODE_LEN);
    uint32_t hi = ((c + 0x800u) & 0xFFFFFFFFu) >> 12;
    int32_t lo = (int32_t)(c - (hi << 12));
    /* Patch the two instructions (indices 17 and 18). */
    uint32_t *w = (uint32_t *)img;
    w[17] = ((hi & 0xFFFFFu) << 12) | (14u << 7) | 0x37u;
    w[18] = (((uint32_t)lo & 0xFFFu) << 20) | (14u << 15) | (14u << 7) | 0x13u;
    for (int i = 0; i < 256; i++) {
        uint32_t v = sg_crc32_table[i];
        img[SG_BLOB_RISCV_CRC_TABLE_OFF + 4 * (size_t)i + 0] = (uint8_t)(v & 0xFF);
        img[SG_BLOB_RISCV_CRC_TABLE_OFF + 4 * (size_t)i + 1] = (uint8_t)((v >> 8) & 0xFF);
        img[SG_BLOB_RISCV_CRC_TABLE_OFF + 4 * (size_t)i + 2] = (uint8_t)((v >> 16) & 0xFF);
        img[SG_BLOB_RISCV_CRC_TABLE_OFF + 4 * (size_t)i + 3] = (uint8_t)((v >> 24) & 0xFF);
    }
    *len_out = img_len;
    return img;
}

/* Fuzz a blob and return the result (caller frees via sg_fuzz_free_result). */
static sg_status_t fuzz_blob(sg_arch_t arch, const uint8_t *fw, size_t fw_len,
                             uint32_t base, size_t input_len, bool solve,
                             size_t max_iters, sg_fuzz_result_t *res)
{
    sg_fuzz_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.arch = arch;
    cfg.base = base;
    cfg.entry = base;
    cfg.input_addr = 0;
    cfg.input_len = input_len;
    cfg.max_iters = max_iters;
    cfg.solve = solve;
    cfg.seed = 0;
    cfg.out_dir = NULL;
    return sg_fuzz_run(&cfg, fw, fw_len, res);
}

static void test_crc_unit(void)
{
    printf("crc unit\n");
    sg_crc32_init();
    CHECK(sg_crc32((const uint8_t *)"123456789", 9) == 0xCBF43926u,
          "crc32(\"123456789\") == 0xCBF43926");
    CHECK(sg_crc32((const uint8_t *)"", 0) == 0x00000000u,
          "crc32(\"\") == 0");
    CHECK(sg_crc32_table[1] == 0x77073096u, "crc table[1] == 0x77073096");
}

static void test_solver_unit(void)
{
    printf("solver unit\n");
    sg_arena_t arena;
    sg_arena_init(&arena);
    sg_mem_t mem;
    sg_mem_init(&mem);
    sg_mem_add_region(&mem, 0x80018000u, 8, NULL,
                      SG_MEM_READ | SG_MEM_SYM, true, &arena);
    uint8_t zeros[8] = {0};
    /* INPUT(0) == 0x42. */
    {
        sg_expr_t *e = sg_ex_input(&arena, 0);
        sg_constraint_t c = { .expr = e, .rel = SG_REL_EQ, .constant = 0x42,
                              .taken = false, .pc = 0 };
        uint8_t *sol = sg_solve(&c, 1, 0, zeros, 8, &mem, &arena);
        CHECK(sol && sol[0] == 0x42, "solve INPUT(0)==0x42 (flip)");
        free(sol);
    }
    /* Word load: (INPUT(1)<<8)|INPUT(0) == 0x414D. */
    {
        sg_expr_t *b0 = sg_ex_input(&arena, 0);
        sg_expr_t *b1 = sg_ex_input(&arena, 1);
        sg_expr_t *sh = sg_ex_op(&arena, SG_EX_SHL, b1,
                                 sg_ex_const(&arena, 8));
        sg_expr_t *w = sg_ex_op(&arena, SG_EX_OR, sh, b0);
        sg_constraint_t c = { .expr = w, .rel = SG_REL_EQ, .constant = 0x414Du,
                              .taken = false, .pc = 0 };
        uint8_t *sol = sg_solve(&c, 1, 0, zeros, 8, &mem, &arena);
        CHECK(sol && sol[0] == 0x4D && sol[1] == 0x41,
              "solve word-load == 0x414D -> {4D 41}");
        free(sol);
    }
    /* XOR with a constant: INPUT(0) ^ 0xFF == 0x00. */
    {
        sg_expr_t *e = sg_ex_op(&arena, SG_EX_XOR, sg_ex_input(&arena, 0),
                                sg_ex_const(&arena, 0xFF));
        sg_constraint_t c = { .expr = e, .rel = SG_REL_EQ, .constant = 0,
                              .taken = false, .pc = 0 };
        uint8_t *sol = sg_solve(&c, 1, 0, zeros, 8, &mem, &arena);
        CHECK(sol && sol[0] == 0xFF, "solve INPUT(0)^0xFF==0 -> 0xFF");
        free(sol);
    }
    /* NE by perturbation: INPUT(0) != 0x00, base already 0x00. */
    {
        sg_expr_t *e = sg_ex_input(&arena, 0);
        sg_constraint_t c = { .expr = e, .rel = SG_REL_NE, .constant = 0,
                              .taken = false, .pc = 0 };
        uint8_t *sol = sg_solve(&c, 1, 0, zeros, 8, &mem, &arena);
        CHECK(sol && sol[0] != 0, "solve INPUT(0)!=0 by perturbation");
        free(sol);
    }
    /* Unsatisfiable: INPUT(0) == 0x42 and INPUT(0) == 0x43. */
    {
        sg_expr_t *e = sg_ex_input(&arena, 0);
        sg_constraint_t cs[2] = {
            { .expr = e, .rel = SG_REL_EQ, .constant = 0x42, .taken = true, .pc = 0 },
            { .expr = e, .rel = SG_REL_EQ, .constant = 0x43, .taken = true, .pc = 0 },
        };
        uint8_t *sol = sg_solve(cs, 2, -1, zeros, 8, &mem, &arena);
        CHECK(sol == NULL, "unsatisfiable constraints -> NULL");
        free(sol);
    }
    sg_mem_free(&mem);
    sg_arena_free(&arena);
}

static void test_blob_sanity(void)
{
    printf("blob sanity (correct input faults, zeros halt)\n");
    uint8_t magic_ok[8] = {0x4D, 0x41, 0x47, 0x49, 0x42, 0, 0, 0};
    uint8_t zeros8[8] = {0};
    uint8_t deep_ok[16] = {0x49, 0x47, 0x41, 0x4D, 0x43, 0x45, 0x48, 0x43,
                           0x48, 0x41, 0x43, 0x4B, 0x42, 0, 0, 0};
    uint8_t zeros16[16] = {0};
    uint8_t abcd[4] = {0x41, 0x42, 0x43, 0x44};
    uint8_t zeros4[4] = {0};
    size_t ncons = 0;
    CHECK(run_once(SG_ARCH_RISCV, (const uint8_t *)sg_blob_riscv_magic,
                   SG_BLOB_RISCV_MAGIC_LEN, 0x80000000u, magic_ok, 8,
                   &ncons, NULL) == SG_FAULT,
          "riscv-magic correct input faults (constraints=%zu)", ncons);
    CHECK(run_once(SG_ARCH_RISCV, (const uint8_t *)sg_blob_riscv_magic,
                   SG_BLOB_RISCV_MAGIC_LEN, 0x80000000u, zeros8, 8,
                   NULL, NULL) == SG_HALT,
          "riscv-magic zeros halt");
    CHECK(run_once(SG_ARCH_RISCV, (const uint8_t *)sg_blob_riscv_deep,
                   SG_BLOB_RISCV_DEEP_LEN, 0x80000000u, deep_ok, 16,
                   &ncons, NULL) == SG_FAULT,
          "riscv-deep correct input faults (constraints=%zu)", ncons);
    CHECK(run_once(SG_ARCH_RISCV, (const uint8_t *)sg_blob_riscv_deep,
                   SG_BLOB_RISCV_DEEP_LEN, 0x80000000u, zeros16, 16,
                   NULL, NULL) == SG_HALT,
          "riscv-deep zeros halt");
    CHECK(run_once(SG_ARCH_RISCV, (const uint8_t *)sg_blob_riscv_cover,
                   SG_BLOB_RISCV_COVER_LEN, 0x80000000u, abcd, 4,
                   &ncons, NULL) == SG_HALT,
          "riscv-cover ABCD halts (constraints=%zu)", ncons);
    CHECK(run_once(SG_ARCH_RISCV, (const uint8_t *)sg_blob_riscv_cover,
                   SG_BLOB_RISCV_COVER_LEN, 0x80000000u, zeros4, 4,
                   NULL, NULL) == SG_HALT,
          "riscv-cover zeros halt");
    /* ARM blob: code + literals. */
    {
        uint8_t img[SG_BLOB_ARM_MAGIC_LEN];
        memcpy(img, sg_blob_arm_magic, sizeof(sg_blob_arm_magic));
        memcpy(img + sizeof(sg_blob_arm_magic), sg_blob_arm_magic_literals,
               sizeof(sg_blob_arm_magic_literals));
        CHECK(run_once(SG_ARCH_ARM, img, sizeof(img), 0x08000000u,
                       magic_ok, 8, &ncons, NULL) == SG_FAULT,
              "arm-magic correct input faults (constraints=%zu)", ncons);
        CHECK(run_once(SG_ARCH_ARM, img, sizeof(img), 0x08000000u,
                       zeros8, 8, NULL, NULL) == SG_HALT,
              "arm-magic zeros halt");
    }
    /* CRC blob. */
    {
        uint8_t target[4] = {0x11, 0x22, 0x33, 0x44};
        uint32_t c = 0;
        size_t len = 0;
        uint8_t *img = build_crc_blob(target, &c, &len);
        CHECK(img != NULL, "crc blob builds");
        if (img) {
            CHECK(run_once(SG_ARCH_RISCV, img, len, 0x80000000u, target, 4,
                           &ncons, NULL) == SG_FAULT,
                  "riscv-crc correct input faults (constraints=%zu)", ncons);
            CHECK(run_once(SG_ARCH_RISCV, img, len, 0x80000000u, zeros4, 4,
                           NULL, NULL) == SG_HALT,
                  "riscv-crc zeros halt");
            free(img);
        }
    }
}

static void test_a_magic_bytes(void)
{
    printf("(a) magic-byte check bypassed via constraint solving\n");
    sg_fuzz_result_t res;
    sg_status_t st = fuzz_blob(SG_ARCH_RISCV,
                               (const uint8_t *)sg_blob_riscv_magic,
                               SG_BLOB_RISCV_MAGIC_LEN, 0x80000000u, 8,
                               true, 1000, &res);
    (void)st;
    CHECK(res.crashes > 0, "riscv-magic: crash found (runs=%llu)",
          (unsigned long long)res.runs);
    if (res.crashes > 0) {
        CHECK(res.crash_input[0] == 0x4D && res.crash_input[1] == 0x41 &&
              res.crash_input[2] == 0x47 && res.crash_input[3] == 0x49 &&
              res.crash_input[4] == 0x42,
              "riscv-magic: crash input starts MAGIB");
        CHECK(res.solves_ok > 0, "riscv-magic: solver produced inputs (%llu)",
              (unsigned long long)res.solves_ok);
    }
    sg_fuzz_free_result(&res);
}

static void test_b_crc(void)
{
    printf("(b) CRC check bypassed\n");
    uint8_t target[4] = {0x11, 0x22, 0x33, 0x44};
    uint32_t c = 0;
    size_t len = 0;
    uint8_t *img = build_crc_blob(target, &c, &len);
    CHECK(img != NULL, "crc blob builds");
    if (!img)
        return;
    sg_fuzz_result_t res;
    sg_status_t st = fuzz_blob(SG_ARCH_RISCV, img, len, 0x80000000u, 4,
                               true, 1000, &res);
    (void)st;
    CHECK(res.crashes > 0, "riscv-crc: crash found (runs=%llu)",
          (unsigned long long)res.runs);
    if (res.crashes > 0) {
        sg_crc32_init();
        uint32_t got = sg_crc32(res.crash_input, 4);
        CHECK(got == c, "riscv-crc: crash input crc32 == target 0x%08x (got 0x%08x)",
              c, got);
    }
    sg_fuzz_free_result(&res);
    free(img);
}

static void test_c_deep(void)
{
    printf("(c) deep bug: solver reaches it, mutation alone does not\n");
    uint8_t want[13] = {0x49, 0x47, 0x41, 0x4D, 0x43, 0x45, 0x48, 0x43,
                        0x48, 0x41, 0x43, 0x4B, 0x42};
    sg_fuzz_result_t res;
    sg_status_t st = fuzz_blob(SG_ARCH_RISCV,
                               (const uint8_t *)sg_blob_riscv_deep,
                               SG_BLOB_RISCV_DEEP_LEN, 0x80000000u, 16,
                               true, 5000, &res);
    (void)st;
    CHECK(res.crashes > 0, "riscv-deep (solve on): crash found (runs=%llu)",
          (unsigned long long)res.runs);
    if (res.crashes > 0) {
        CHECK(memcmp(res.crash_input, want, 13) == 0,
              "riscv-deep: crash input matches the four magic values");
        CHECK(res.runs < 5000, "riscv-deep: found within the run budget");
    }
    sg_fuzz_free_result(&res);

    /* Control: mutation only, no solving. Must NOT find the crash, but
     * must actually run (not a trivial no-op). */
    sg_fuzz_result_t res2;
    st = fuzz_blob(SG_ARCH_RISCV, (const uint8_t *)sg_blob_riscv_deep,
                   SG_BLOB_RISCV_DEEP_LEN, 0x80000000u, 16,
                   false, 5000, &res2);
    (void)st;
    CHECK(res2.crashes == 0, "riscv-deep (mutation only): no crash");
    CHECK(res2.runs >= 100, "riscv-deep (mutation only): actually ran (%llu runs)",
          (unsigned long long)res2.runs);
    CHECK(res2.solves_ok == 0, "riscv-deep (mutation only): solver never ran");
    sg_fuzz_free_result(&res2);
}

static void test_d_coverage(void)
{
    printf("(d) coverage bitmap grows with guided mutation\n");
    uint8_t zeros4[4] = {0};
    size_t seed_edges = 0;
    CHECK(run_once(SG_ARCH_RISCV, (const uint8_t *)sg_blob_riscv_cover,
                   SG_BLOB_RISCV_COVER_LEN, 0x80000000u, zeros4, 4,
                   NULL, &seed_edges) == SG_HALT,
          "riscv-cover seed run halts");
    printf("  seed-only edges: %zu\n", seed_edges);
    sg_fuzz_result_t res;
    sg_status_t st = fuzz_blob(SG_ARCH_RISCV,
                               (const uint8_t *)sg_blob_riscv_cover,
                               SG_BLOB_RISCV_COVER_LEN, 0x80000000u, 4,
                               true, 2000, &res);
    (void)st;
    CHECK(res.crashes == 0, "riscv-cover: no crash (as designed)");
    printf("  fuzz edges: %llu (runs=%llu, solves ok=%llu)\n",
           (unsigned long long)res.edges_covered,
           (unsigned long long)res.runs,
           (unsigned long long)res.solves_ok);
    CHECK(res.edges_covered > (uint64_t)seed_edges,
          "riscv-cover: edges grew %zu -> %llu",
          seed_edges, (unsigned long long)res.edges_covered);
    CHECK(res.edges_covered >= (uint64_t)seed_edges + 4,
          "riscv-cover: at least the four not-taken branch edges added");
    sg_fuzz_free_result(&res);
}

static void test_e_arm(void)
{
    printf("(e) ARM magic-byte check bypassed\n");
    uint8_t img[SG_BLOB_ARM_MAGIC_LEN];
    memcpy(img, sg_blob_arm_magic, sizeof(sg_blob_arm_magic));
    memcpy(img + sizeof(sg_blob_arm_magic), sg_blob_arm_magic_literals,
           sizeof(sg_blob_arm_magic_literals));
    sg_fuzz_result_t res;
    sg_status_t st = fuzz_blob(SG_ARCH_ARM, img, sizeof(img), 0x08000000u, 8,
                               true, 1000, &res);
    (void)st;
    CHECK(res.crashes > 0, "arm-magic: crash found (runs=%llu)",
          (unsigned long long)res.runs);
    if (res.crashes > 0) {
        CHECK(res.crash_input[0] == 0x4D && res.crash_input[1] == 0x41 &&
              res.crash_input[2] == 0x47 && res.crash_input[3] == 0x49 &&
              res.crash_input[4] == 0x42,
              "arm-magic: crash input starts MAGIB");
    }
    sg_fuzz_free_result(&res);
}

int main(void)
{
    test_crc_unit();
    test_solver_unit();
    test_blob_sanity();
    test_a_magic_bytes();
    test_b_crc();
    test_c_deep();
    test_d_coverage();
    test_e_arm();
    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
