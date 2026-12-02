/* sg_mem.c — region-based memory with per-byte symbolic tracking. */
#include "sg_mem.h"

#include <stdlib.h>
#include <string.h>

void sg_mem_init(sg_mem_t *mem)
{
    memset(mem, 0, sizeof(*mem));
}

void sg_mem_free(sg_mem_t *mem)
{
    for (int i = 0; i < mem->nregions; i++) {
        free(mem->regions[i].data);
        free(mem->regions[i].sym);
    }
    memset(mem, 0, sizeof(*mem));
}

bool sg_mem_add_region(sg_mem_t *mem, uint32_t base, uint32_t size,
                       const uint8_t *image, uint8_t flags,
                       bool symbolic_input, sg_arena_t *arena)
{
    if (mem->nregions >= SG_MEM_MAX_REGIONS || size == 0)
        return false;
    sg_region_t *r = &mem->regions[mem->nregions];
    r->base = base;
    r->size = size;
    r->flags = flags;
    r->data = (uint8_t *)calloc(1, size);
    if (!r->data)
        return false;
    if (image)
        memcpy(r->data, image, size);
    r->sym = NULL;
    if (flags & SG_MEM_SYM) {
        r->sym = (sg_expr_t **)calloc(size, sizeof(sg_expr_t *));
        if (!r->sym) {
            free(r->data);
            r->data = NULL;
            return false;
        }
        if (symbolic_input && arena) {
            for (uint32_t i = 0; i < size; i++)
                r->sym[i] = sg_ex_input(arena, i);
            mem->input_base = base;
            mem->input_len = size;
        }
    }
    mem->nregions++;
    return true;
}

sg_region_t *sg_mem_find(sg_mem_t *mem, uint32_t addr)
{
    for (int i = 0; i < mem->nregions; i++) {
        sg_region_t *r = &mem->regions[i];
        if (addr >= r->base && (addr - r->base) < r->size)
            return r;
    }
    return NULL;
}

sg_status_t sg_mem_read(sg_mem_t *mem, uint32_t addr, uint32_t size,
                        uint32_t *value_out, sg_expr_t **sym_out,
                        sg_arena_t *arena)
{
    sg_region_t *r = sg_mem_find(mem, addr);
    if (!r || !(r->flags & SG_MEM_READ) || (addr - r->base) + size > r->size) {
        mem->fault_addr = addr;
        return SG_FAULT;
    }
    uint32_t off = addr - r->base;
    uint32_t value = 0;
    for (uint32_t i = 0; i < size; i++)
        value |= (uint32_t)r->data[off + i] << (8u * i);
    if (value_out)
        *value_out = value;
    if (sym_out) {
        *sym_out = NULL;
        if (r->sym) {
            /* Word = OR of (byte expr << 8k). Single byte: the byte expr. */
            for (uint32_t i = 0; i < size; i++) {
                sg_expr_t *b = r->sym[off + i];
                if (!b)
                    continue;
                sg_expr_t *shifted;
                if (i == 0) {
                    shifted = b;
                } else {
                    sg_expr_t *sh = sg_ex_const(arena, 8u * i);
                    shifted = sg_ex_op(arena, SG_EX_SHL, b, sh);
                }
                if (!*sym_out)
                    *sym_out = shifted;
                else
                    *sym_out = sg_ex_op(arena, SG_EX_OR, *sym_out, shifted);
            }
        }
    }
    return SG_OK;
}

sg_status_t sg_mem_write(sg_mem_t *mem, uint32_t addr, uint32_t size,
                         uint32_t value, sg_expr_t *sym, sg_arena_t *arena)
{
    sg_region_t *r = sg_mem_find(mem, addr);
    if (!r || !(r->flags & SG_MEM_WRITE) || (addr - r->base) + size > r->size) {
        mem->fault_addr = addr;
        return SG_FAULT;
    }
    uint32_t off = addr - r->base;
    for (uint32_t i = 0; i < size; i++)
        r->data[off + i] = (uint8_t)(value >> (8u * i));
    if (r->sym) {
        for (uint32_t i = 0; i < size; i++)
            r->sym[off + i] = sym ? sg_ex_slice(arena, sym, i) : NULL;
    }
    return SG_OK;
}

bool sg_mem_read_byte(sg_mem_t *mem, uint32_t addr, const uint8_t *input,
                      size_t input_len, uint8_t *out)
{
    if (mem->input_base != 0 && addr >= mem->input_base &&
        (addr - mem->input_base) < mem->input_len) {
        uint32_t idx = addr - mem->input_base;
        if (idx < input_len) {
            *out = input[idx];
            return true;
        }
        return false;
    }
    sg_region_t *r = sg_mem_find(mem, addr);
    if (!r)
        return false;
    *out = r->data[addr - r->base];
    return true;
}

void sg_mem_reset(sg_mem_t *mem, sg_arena_t *arena)
{
    /* Clear symbolic state; concrete bytes are re-initialised by the
     * emulator (it keeps the initial images). The input region must be
     * re-initialised here too: its sym array holds INPUT nodes from the
     * arena, and the arena was just reset, so the old nodes are gone.
     * (The input region is read-only, so the old code's "writable only"
     * gate skipped it — leaving stale pointers that the next run's
     * allocations overwrote, corrupting every load from the input.) */
    for (int i = 0; i < mem->nregions; i++) {
        sg_region_t *r = &mem->regions[i];
        if (!r->sym)
            continue;
        if (r->base == mem->input_base) {
            for (uint32_t k = 0; k < r->size; k++)
                r->sym[k] = sg_ex_input(arena, k);
        } else if (r->flags & SG_MEM_WRITE) {
            memset(r->sym, 0, r->size * sizeof(sg_expr_t *));
        }
    }
}
