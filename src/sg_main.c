/* sg_main.c — the `sigil` command-line driver.
 *
 * Usage:
 *   sigil <firmware.bin> [--arch arm|riscv|auto] [--base ADDR]
 *         [--entry ADDR] [--input-addr ADDR] [--input-len N]
 *         [--max-iters N] [--out-dir DIR] [--seed N]
 *         [--seed-input HEX] [--trace] [--no-solve] [--verbose]
 *
 * Exit codes: 0 = finished, no crash; 2 = crash found; 1 = usage/error.
 *
 * --trace runs one concolic execution of the seed input with the
 * instruction trace on (the trace is the disassembler: it verifies the
 * hand-encoded test blobs) and exits. --verbose prints each fuzz run
 * and each flip solution to stderr (a debug aid).
 *
 * --arch auto (the default) distinguishes a Cortex-M vector table from
 * RISC-V code: a vector table starts with an initial stack pointer in
 * SRAM and a reset handler whose low bit is set (Thumb). Anything else
 * is treated as RISC-V.
 */
#include "sigil.h"
#include "sg_emu.h"
#include "sg_fuzz.h"
#include "sg_mem.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(const char *prog)
{
    fprintf(stderr,
        "usage: %s <firmware.bin> [--arch arm|riscv|auto] [--base ADDR]\n"
        "       [--entry ADDR] [--input-addr ADDR] [--input-len N]\n"
        "       [--max-iters N] [--out-dir DIR] [--seed N]\n"
        "       [--seed-input HEX] [--trace] [--no-solve]\n"
        "exit: 0 = done, no crash; 2 = crash found; 1 = usage/error\n",
        prog);
}

static uint32_t parse_num(const char *s, bool *ok)
{
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 0);
    *ok = (end && *end == '\0');
    return (uint32_t)v;
}

/* Read a whole file into a malloc'd buffer. */
static uint8_t *read_file(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long n = ftell(f);
    if (n < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    uint8_t *buf = malloc((size_t)n ? (size_t)n : 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *len_out = (size_t)n;
    return buf;
}

/* Parse a hex string (no 0x prefix needed) into bytes. */
static uint8_t *parse_hex(const char *s, size_t *len_out)
{
    size_t n = strlen(s);
    if (n % 2 != 0)
        return NULL;
    uint8_t *buf = malloc(n / 2 ? n / 2 : 1);
    if (!buf)
        return NULL;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            free(buf);
            return NULL;
        }
        buf[i] = (uint8_t)v;
    }
    *len_out = n / 2;
    return buf;
}

static const char *arch_name(sg_arch_t a)
{
    return a == SG_ARCH_ARM ? "arm" : "riscv";
}

static const char *status_name(sg_status_t s)
{
    switch (s) {
    case SG_OK: return "ok";
    case SG_FAULT: return "fault";
    case SG_HALT: return "halt";
    case SG_TIMEOUT: return "timeout";
    case SG_ILLEGAL: return "illegal";
    case SG_NOMEM: return "out-of-memory";
    }
    return "?";
}

static void print_hex(const uint8_t *in, size_t len)
{
    for (size_t i = 0; i < len; i++)
        printf("%02x", in[i]);
    printf("\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }
    const char *path = argv[1];
    sg_arch_t arch = SG_ARCH_RISCV;
    bool arch_set = false;
    bool base_set = false;
    uint32_t base = 0x80000000u;
    uint32_t entry = 0;
    uint32_t input_addr = 0;
    size_t input_len = 16;
    size_t max_iters = 0;
    const char *out_dir = NULL;
    uint64_t seed = 0;
    uint8_t *seed_input = NULL;
    size_t seed_input_len = 0;
    bool trace = false;
    bool solve = true;
    bool verbose = false;

    for (int i = 2; i < argc; i++) {
        bool ok = true;
        if (strcmp(argv[i], "--arch") == 0 && i + 1 < argc) {
            const char *a = argv[++i];
            if (strcmp(a, "arm") == 0) { arch = SG_ARCH_ARM; arch_set = true; }
            else if (strcmp(a, "riscv") == 0) { arch = SG_ARCH_RISCV; arch_set = true; }
            else if (strcmp(a, "auto") == 0) { arch_set = false; }
            else { fprintf(stderr, "sigil: unknown arch '%s'\n", a); return 1; }
        } else if (strcmp(argv[i], "--base") == 0 && i + 1 < argc) {
            base = parse_num(argv[++i], &ok);
            base_set = true;
        } else if (strcmp(argv[i], "--entry") == 0 && i + 1 < argc) {
            entry = parse_num(argv[++i], &ok);
        } else if (strcmp(argv[i], "--input-addr") == 0 && i + 1 < argc) {
            input_addr = parse_num(argv[++i], &ok);
        } else if (strcmp(argv[i], "--input-len") == 0 && i + 1 < argc) {
            input_len = (size_t)parse_num(argv[++i], &ok);
        } else if (strcmp(argv[i], "--max-iters") == 0 && i + 1 < argc) {
            max_iters = (size_t)parse_num(argv[++i], &ok);
        } else if (strcmp(argv[i], "--out-dir") == 0 && i + 1 < argc) {
            out_dir = argv[++i];
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            seed = strtoull(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--seed-input") == 0 && i + 1 < argc) {
            seed_input = parse_hex(argv[++i], &seed_input_len);
            if (!seed_input) {
                fprintf(stderr, "sigil: bad --seed-input hex\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--trace") == 0) {
            trace = true;
        } else if (strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
        } else if (strcmp(argv[i], "--no-solve") == 0) {
            solve = false;
        } else {
            fprintf(stderr, "sigil: unknown option '%s'\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
        if (!ok) {
            fprintf(stderr, "sigil: bad number for '%s'\n", argv[i - 1]);
            return 1;
        }
    }
    if (input_len == 0) {
        fprintf(stderr, "sigil: --input-len must be > 0\n");
        return 1;
    }

    size_t fw_len = 0;
    uint8_t *fw = read_file(path, &fw_len);
    if (!fw) {
        fprintf(stderr, "sigil: cannot read '%s'\n", path);
        return 1;
    }

    if (!arch_set) {
        /* Auto-detect: Cortex-M vector table vs RISC-V code. */
        if (fw_len >= 8) {
            uint32_t sp = (uint32_t)fw[0] | ((uint32_t)fw[1] << 8) |
                          ((uint32_t)fw[2] << 16) | ((uint32_t)fw[3] << 24);
            uint32_t reset = (uint32_t)fw[4] | ((uint32_t)fw[5] << 8) |
                             ((uint32_t)fw[6] << 16) | ((uint32_t)fw[7] << 24);
            if (sp >= 0x20000000u && sp < 0x20100000u && (reset & 1))
                arch = SG_ARCH_ARM;
            else
                arch = SG_ARCH_RISCV;
        }
        if (arch == SG_ARCH_ARM)
            base = 0x08000000u;
    }
    if (!base_set && arch == SG_ARCH_ARM)
        base = 0x08000000u;
    if (entry == 0)
        entry = base;
    if (input_addr == 0)
        input_addr = sg_default_input_addr(arch, base);

    printf("sigil: %s arch=%s base=0x%08x entry=0x%08x input=0x%08x len=%zu\n",
           path, arch_name(arch), base, entry, input_addr, input_len);

    if (trace) {
        /* One traced concolic run of the seed input. */
        uint8_t *in = calloc(input_len, 1);
        if (!in) {
            free(fw);
            return 1;
        }
        if (seed_input) {
            size_t n = seed_input_len < input_len ? seed_input_len : input_len;
            memcpy(in, seed_input, n);
        }
        sg_emu_t emu;
        sg_emu_init(&emu, arch, fw, fw_len, base,
                    sg_default_ram_base(arch), SG_FUZZ_RAM_SIZE, input_addr,
                    input_len, entry, sg_default_stack_top(arch),
                    100000, true, true);
        sg_emu_reset(&emu, in, input_len);
        sg_status_t st = sg_emu_run(&emu);
        printf("trace: status=%s steps=%llu constraints=%zu\n",
               status_name(st), (unsigned long long)emu.steps,
               emu.nconstraints);
        sg_emu_free(&emu);
        free(in);
        free(fw);
        free(seed_input);
        return st == SG_FAULT ? 2 : 0;
    }

    sg_fuzz_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.arch = arch;
    cfg.base = base;
    cfg.entry = entry;
    cfg.input_addr = input_addr;
    cfg.input_len = input_len;
    cfg.max_iters = max_iters;
    cfg.solve = solve;
    cfg.seed = seed;
    cfg.out_dir = out_dir;
    cfg.verbose = verbose;
    if (seed_input) {
        /* Pad or truncate the seed input to input_len. */
        uint8_t *si = calloc(input_len, 1);
        if (si) {
            size_t n = seed_input_len < input_len ? seed_input_len : input_len;
            memcpy(si, seed_input, n);
            cfg.seed_input = si;
        }
    }

    sg_fuzz_result_t res;
    sg_status_t st = sg_fuzz_run(&cfg, fw, fw_len, &res);
    printf("runs: %llu\n", (unsigned long long)res.runs);
    printf("edges covered: %llu\n", (unsigned long long)res.edges_covered);
    printf("solves: ok=%llu fail=%llu\n",
           (unsigned long long)res.solves_ok,
           (unsigned long long)res.solves_fail);
    printf("corpus: %zu\n", res.corpus_size);
    if (res.crashes > 0) {
        printf("CRASH: fault pc=0x%08x status=%s input=",
               res.crash_addr, status_name(res.crash_status));
        print_hex(res.crash_input, res.crash_input_len);
        if (out_dir)
            printf("crash input saved under %s/\n", out_dir);
    } else {
        printf("no crash (status=%s)\n", status_name(st));
    }
    int rc = res.crashes > 0 ? 2 : 0;
    sg_fuzz_free_result(&res);
    free((void *)cfg.seed_input);
    free(seed_input);
    free(fw);
    return rc;
}
