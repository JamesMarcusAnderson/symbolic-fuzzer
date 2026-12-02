/* sg_mem.h — flat 32-bit address space with regions.
 *
 * Regions: flash (read + exec, concrete), RAM (read + write), and the
 * fuzzer input region (read, every byte symbolic: byte i carries the
 * expression INPUT(i)). Every byte in a writable region also carries an
 * optional symbolic expression, so symbolic data flows through memory
 * (a program that copies input bytes to RAM keeps them symbolic).
 *
 * Unmapped access, a write to a read-only region, or an execute fetch from
 * a non-executable region is a fault — that is how memory-corruption bugs
 * are detected.
 */
#ifndef SG_MEM_H
#define SG_MEM_H

#include "sigil.h"
#include "sg_expr.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SG_MEM_READ   0x01u
#define SG_MEM_WRITE  0x02u
#define SG_MEM_EXEC   0x04u
#define SG_MEM_SYM    0x08u   /* bytes in this region carry symbolic exprs */

#define SG_MEM_MAX_REGIONS 8

typedef struct {
    uint32_t base;
    uint32_t size;
    uint8_t *data;        /* concrete bytes */
    sg_expr_t **sym;      /* per-byte symbolic expr, NULL = concrete (only
                             allocated when SG_MEM_SYM is set) */
    uint8_t flags;
} sg_region_t;

typedef struct sg_mem {
    sg_region_t regions[SG_MEM_MAX_REGIONS];
    int nregions;
    uint32_t input_base;  /* base of the input region, 0 if none */
    size_t input_len;
    uint32_t fault_addr;  /* address of the last fault, if any */
} sg_mem_t;

void sg_mem_init(sg_mem_t *mem);
void sg_mem_free(sg_mem_t *mem);
/* Add a region. `image` (may be NULL) is copied into the region's data.
 * When SG_MEM_SYM is set and `symbolic_input` is true, every byte gets the
 * expression INPUT(i) for its offset i into the region. */
bool sg_mem_add_region(sg_mem_t *mem, uint32_t base, uint32_t size,
                       const uint8_t *image, uint8_t flags,
                       bool symbolic_input, sg_arena_t *arena);

sg_region_t *sg_mem_find(sg_mem_t *mem, uint32_t addr);

/* Read `size` bytes (1/2/4, little-endian). Returns SG_OK, or SG_FAULT.
 * `sym_out` (may be NULL) receives the symbolic expression of the loaded
 * value, or NULL when fully concrete. */
sg_status_t sg_mem_read(sg_mem_t *mem, uint32_t addr, uint32_t size,
                        uint32_t *value_out, sg_expr_t **sym_out,
                        sg_arena_t *arena);
/* Write `size` bytes. `sym` is the symbolic expression of the value being
 * stored (NULL = concrete); each byte's expression becomes SLICE(sym, k). */
sg_status_t sg_mem_write(sg_mem_t *mem, uint32_t addr, uint32_t size,
                         uint32_t value, sg_expr_t *sym, sg_arena_t *arena);

/* Single concrete byte for the expression evaluator: input-region bytes
 * come from `input`, all others from the image. Returns false if the
 * address is unmapped. */
bool sg_mem_read_byte(sg_mem_t *mem, uint32_t addr, const uint8_t *input,
                      size_t input_len, uint8_t *out);

/* Reset RAM/input regions to their initial image (used between runs). */
void sg_mem_reset(sg_mem_t *mem, sg_arena_t *arena);

#ifdef __cplusplus
}
#endif

#endif /* SG_MEM_H */
