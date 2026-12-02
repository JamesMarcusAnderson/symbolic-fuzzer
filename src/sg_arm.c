/* sg_arm.c — ARMv7-M Thumb micro-emulator.
 *
 * A practical Thumb subset, written from the ARMv7-M encoding tables:
 * 16-bit Thumb (shifts, add/sub, move/compare, data-processing, loads and
 * stores, literal loads, push/pop, conditional and unconditional branches,
 * BKPT) plus the 32-bit forms firmware actually uses (BL, MOVW/MOVT,
 * LDR/STR.W immediate, B.W). Anything outside the subset is SG_ILLEGAL.
 *
 * Symbolic tracking mirrors the RISC-V core: results carry expressions
 * over the input bytes, CMP records the comparison for the next
 * conditional branch, and a symbolic load address produces a LOAD node
 * (the CRC-table case). Flags (NZCV) are tracked concretely; the branch
 * constraint is built from the recorded comparison, so equality branches
 * (the ones that guard magic bytes) are always exact.
 */
#include "sg_emu.h"

#include <stdio.h>

#define ARM_F_N (1u << 31)
#define ARM_F_Z (1u << 30)
#define ARM_F_C (1u << 29)
#define ARM_F_V (1u << 28)

static void arm_set_reg(sg_emu_t *e, uint32_t rd, uint32_t value, sg_expr_t *sym)
{
    if (rd >= 15)
        return; /* PC is kept separately in cpu.pc */
    e->cpu.regs[rd] = value;
    e->cpu.reg_sym[rd] = sym;
}

static void arm_flags_nz(sg_emu_t *e, uint32_t result)
{
    e->cpu.flags &= ~(ARM_F_N | ARM_F_Z);
    if (result & 0x80000000u) e->cpu.flags |= ARM_F_N;
    if (result == 0) e->cpu.flags |= ARM_F_Z;
}

static void arm_flags_add(sg_emu_t *e, uint32_t lhs, uint32_t rhs, uint32_t result)
{
    e->cpu.flags &= ~(ARM_F_N | ARM_F_Z | ARM_F_C | ARM_F_V);
    if (result & 0x80000000u) e->cpu.flags |= ARM_F_N;
    if (result == 0) e->cpu.flags |= ARM_F_Z;
    if ((uint64_t)lhs + (uint64_t)rhs > 0xFFFFFFFFull) e->cpu.flags |= ARM_F_C;
    if (((~(lhs ^ rhs)) & (lhs ^ result)) & 0x80000000u) e->cpu.flags |= ARM_F_V;
}

static void arm_flags_sub(sg_emu_t *e, uint32_t lhs, uint32_t rhs, uint32_t result)
{
    e->cpu.flags &= ~(ARM_F_N | ARM_F_Z | ARM_F_C | ARM_F_V);
    if (result & 0x80000000u) e->cpu.flags |= ARM_F_N;
    if (result == 0) e->cpu.flags |= ARM_F_Z;
    if (lhs >= rhs) e->cpu.flags |= ARM_F_C; /* no borrow */
    if (((lhs ^ rhs) & (lhs ^ result)) & 0x80000000u) e->cpu.flags |= ARM_F_V;
}

static bool arm_condition(sg_emu_t *e, uint32_t cond)
{
    uint32_t f = e->cpu.flags;
    bool n = (f & ARM_F_N) != 0, z = (f & ARM_F_Z) != 0;
    bool c = (f & ARM_F_C) != 0, v = (f & ARM_F_V) != 0;
    switch (cond) {
    case 0x0: return z;              /* EQ */
    case 0x1: return !z;             /* NE */
    case 0x2: return c;              /* CS/HS */
    case 0x3: return !c;             /* CC/LO */
    case 0x4: return n;              /* MI */
    case 0x5: return !n;             /* PL */
    case 0x6: return v;              /* VS */
    case 0x7: return !v;             /* VC */
    case 0x8: return c && !z;        /* HI */
    case 0x9: return !c || z;        /* LS */
    case 0xA: return n == v;         /* GE */
    case 0xB: return n != v;         /* LT */
    case 0xC: return !z && (n == v); /* GT */
    case 0xD: return z || (n != v);  /* LE */
    case 0xE: return true;           /* AL */
    default:  return false;
    }
}

/* Build the branch constraint from the recorded comparison. The comparison
 * is (cmp_lhs - cmp_rhs); the relation comes from the condition code.
 * Only relations that are exact for the SUB representation get a
 * constraint; HI/LS/GT/LE/VS/VC are concrete-only (documented limit). */
static sg_expr_t *arm_branch_expr(sg_emu_t *e, uint32_t cond, sg_rel_t *rel_out)
{
    if (!e->cpu.cmp_valid)
        return NULL;
    sg_expr_t *lhs = e->cpu.cmp_lhs;
    sg_expr_t *rhs = e->cpu.cmp_rhs;
    if (!lhs && !rhs)
        return NULL;
    sg_rel_t rel;
    switch (cond) {
    case 0x0: rel = SG_REL_EQ; break;
    case 0x1: rel = SG_REL_NE; break;
    case 0x2: rel = SG_REL_UGE; break;
    case 0x3: rel = SG_REL_ULT; break;
    case 0x4: rel = SG_REL_SLT; break;
    case 0x5: rel = SG_REL_SGE; break;
    case 0xA: rel = SG_REL_SGE; break;
    case 0xB: rel = SG_REL_SLT; break;
    default: return NULL;
    }
    *rel_out = rel;
    return sg_emu_sym2(e, SG_EX_SUB, lhs, rhs,
                       e->cpu.cmp_lhs_val, e->cpu.cmp_rhs_val);
}

static void arm_record_cmp(sg_emu_t *e, sg_expr_t *lhs, sg_expr_t *rhs,
                           uint32_t lhs_val, uint32_t rhs_val)
{
    e->cpu.cmp_lhs = lhs;
    e->cpu.cmp_rhs = rhs;
    e->cpu.cmp_lhs_val = lhs_val;
    e->cpu.cmp_rhs_val = rhs_val;
    e->cpu.cmp_valid = true;
}

static sg_status_t arm_fetch16(sg_emu_t *e, uint32_t addr, uint32_t *out)
{
    sg_region_t *r = sg_mem_find(&e->mem, addr);
    if (!r || !(r->flags & SG_MEM_EXEC) || (addr - r->base) + 2 > r->size) {
        e->fault_pc = e->cpu.pc;
        e->fault_addr = addr;
        return SG_FAULT;
    }
    uint32_t off = addr - r->base;
    *out = (uint32_t)r->data[off] | ((uint32_t)r->data[off + 1] << 8);
    return SG_OK;
}

/* Load helper: concrete address, symbolic value tracking, symbolic-address
 * LOAD node when the address itself is symbolic. */
static sg_status_t arm_load(sg_emu_t *e, uint32_t addr, uint32_t size,
                            bool sign, uint32_t *value_out, sg_expr_t **sym_out,
                            sg_expr_t *addr_sym, uint32_t addr_val)
{
    uint32_t raw = 0;
    sg_expr_t *mem_sym = NULL;
    sg_status_t ms = sg_mem_read(&e->mem, addr, size, &raw, &mem_sym, &e->arena);
    if (ms != SG_OK) {
        e->fault_addr = e->mem.fault_addr;
        return SG_FAULT;
    }
    uint32_t value = raw;
    if (sign && size == 1)
        value = (uint32_t)(int32_t)(int8_t)(raw & 0xFFu);
    else if (sign && size == 2)
        value = (uint32_t)(int32_t)(int16_t)(raw & 0xFFFFu);
    *value_out = value;
    if (addr_sym) {
        *sym_out = sg_ex_load(&e->arena, addr_sym, size, value);
    } else {
        *sym_out = mem_sym;
        if (sign && size == 1 && *sym_out) {
            sg_expr_t *t = sg_emu_sym2(e, SG_EX_XOR, *sym_out, NULL, value, 0x80u);
            *sym_out = sg_emu_sym2(e, SG_EX_SUB, t, NULL, (value ^ 0x80u), 0x80u);
        } else if (sign && size == 2 && *sym_out) {
            sg_expr_t *t = sg_emu_sym2(e, SG_EX_XOR, *sym_out, NULL, value, 0x8000u);
            *sym_out = sg_emu_sym2(e, SG_EX_SUB, t, NULL, (value ^ 0x8000u), 0x8000u);
        }
    }
    (void)addr_val;
    return SG_OK;
}

sg_status_t sg_arm_step(sg_emu_t *e)
{
    uint32_t pc = e->cpu.pc;
    uint32_t hw1 = 0;
    sg_status_t st = arm_fetch16(e, pc, &hw1);
    if (st != SG_OK)
        return st;
    uint32_t next_pc = pc + 2;
    bool is32 = ((hw1 >> 11) & 0x1Fu) == 0x1Du || ((hw1 >> 11) & 0x1Fu) == 0x1Eu ||
                ((hw1 >> 11) & 0x1Fu) == 0x1Fu;

    if (e->trace)
        printf("[arm] %08x: %04x  ", pc, hw1);

    if (!is32) {
        /* 16-bit Thumb. `op` is bits 15:11, the primary opcode. */
        uint32_t op = (hw1 >> 11) & 0x1Fu;
        if (op <= 0x02) {
            /* Shifts: LSL/LSR/ASR immediate (00000/00001/00010). */
            uint32_t rd = hw1 & 0x7u;
            uint32_t rm = (hw1 >> 3) & 0x7u;
            uint32_t imm = (hw1 >> 6) & 0x1Fu;
            uint32_t v = e->cpu.regs[rm];
            sg_expr_t *s = e->cpu.reg_sym[rm];
            uint32_t result;
            sg_expr_t *sym = NULL;
            if (op == 0) { /* LSLS */
                result = imm ? (v << imm) : v;
                sym = (imm && s) ? sg_emu_sym1(e, SG_EX_SHL, s, v, imm) : NULL;
                if (e->trace) printf("lsls  r%u, r%u, #%u\n", rd, rm, imm);
            } else if (op == 1) { /* LSRS */
                result = imm ? (v >> imm) : 0;
                sym = (imm && s) ? sg_emu_sym1(e, SG_EX_SHR, s, v, imm) : NULL;
                if (e->trace) printf("lsrs  r%u, r%u, #%u\n", rd, rm, imm);
            } else { /* ASRS */
                result = imm ? (uint32_t)((int32_t)v >> imm) : (uint32_t)((int32_t)v >> 31);
                sym = NULL;
                if (e->trace) printf("asrs  r%u, r%u, #%u\n", rd, rm, imm);
            }
            arm_set_reg(e, rd, result, sym);
            arm_flags_nz(e, result);
            e->cpu.cmp_valid = false;
        } else if (op == 0x03) {
            /* ADD/SUB register/imm3 (00011). */
            uint32_t sub = (hw1 >> 9) & 0x3u;
            uint32_t rd = hw1 & 0x7u;
            uint32_t rn = (hw1 >> 3) & 0x7u;
            uint32_t rm;
            uint32_t imm;
            uint32_t result;
            sg_expr_t *sym = NULL;
            uint32_t lhs = e->cpu.regs[rn];
            sg_expr_t *ls = e->cpu.reg_sym[rn];
            uint32_t rhs;
            sg_expr_t *rs = NULL;
            if (sub == 0) { /* ADDS Rd, Rn, Rm */
                rm = (hw1 >> 6) & 0x7u;
                rhs = e->cpu.regs[rm];
                rs = e->cpu.reg_sym[rm];
                result = lhs + rhs;
                sym = sg_emu_sym2(e, SG_EX_ADD, ls, rs, lhs, rhs);
                arm_flags_add(e, lhs, rhs, result);
                if (e->trace) printf("adds  r%u, r%u, r%u\n", rd, rn, rm);
            } else if (sub == 1) { /* SUBS Rd, Rn, Rm */
                rm = (hw1 >> 6) & 0x7u;
                rhs = e->cpu.regs[rm];
                rs = e->cpu.reg_sym[rm];
                result = lhs - rhs;
                sym = sg_emu_sym2(e, SG_EX_SUB, ls, rs, lhs, rhs);
                arm_flags_sub(e, lhs, rhs, result);
                if (e->trace) printf("subs  r%u, r%u, r%u\n", rd, rn, rm);
            } else if (sub == 2) { /* ADDS Rd, Rn, #imm3 */
                imm = (hw1 >> 6) & 0x7u;
                result = lhs + imm;
                sym = sg_emu_sym2(e, SG_EX_ADD, ls, NULL, lhs, imm);
                arm_flags_add(e, lhs, imm, result);
                if (e->trace) printf("adds  r%u, r%u, #%u\n", rd, rn, imm);
            } else { /* SUBS Rd, Rn, #imm3 */
                imm = (hw1 >> 6) & 0x7u;
                result = lhs - imm;
                sym = sg_emu_sym2(e, SG_EX_SUB, ls, NULL, lhs, imm);
                arm_flags_sub(e, lhs, imm, result);
                if (e->trace) printf("subs  r%u, r%u, #%u\n", rd, rn, imm);
            }
            arm_set_reg(e, rd, result, sym);
            e->cpu.cmp_valid = false;
        } else if (op >= 0x04 && op <= 0x07) {
            /* MOVS/CMP/ADDS/SUBS immediate (001xx). sub = op - 4. */
            uint32_t sub = op - 0x04u;
            uint32_t rd = (hw1 >> 8) & 0x7u;
            uint32_t imm = hw1 & 0xFFu;
            if (sub == 0) { /* MOVS */
                arm_set_reg(e, rd, imm, NULL);
                arm_flags_nz(e, imm);
                e->cpu.cmp_valid = false;
                if (e->trace) printf("movs  r%u, #%u\n", rd, imm);
            } else if (sub == 1) { /* CMP imm */
                uint32_t lhs = e->cpu.regs[rd];
                sg_expr_t *ls = e->cpu.reg_sym[rd];
                uint32_t result = lhs - imm;
                arm_flags_sub(e, lhs, imm, result);
                arm_record_cmp(e, ls, NULL, lhs, imm);
                if (e->trace) printf("cmp   r%u, #%u\n", rd, imm);
            } else if (sub == 2) { /* ADDS imm8 */
                uint32_t lhs = e->cpu.regs[rd];
                sg_expr_t *ls = e->cpu.reg_sym[rd];
                uint32_t result = lhs + imm;
                arm_set_reg(e, rd, result, sg_emu_sym2(e, SG_EX_ADD, ls, NULL, lhs, imm));
                arm_flags_add(e, lhs, imm, result);
                e->cpu.cmp_valid = false;
                if (e->trace) printf("adds  r%u, #%u\n", rd, imm);
            } else { /* SUBS imm8 */
                uint32_t lhs = e->cpu.regs[rd];
                sg_expr_t *ls = e->cpu.reg_sym[rd];
                uint32_t result = lhs - imm;
                arm_set_reg(e, rd, result, sg_emu_sym2(e, SG_EX_SUB, ls, NULL, lhs, imm));
                arm_flags_sub(e, lhs, imm, result);
                e->cpu.cmp_valid = false;
                if (e->trace) printf("subs  r%u, #%u\n", rd, imm);
            }
        } else if (op == 0x08) {
            /* 01000: data-processing register (bit10=0) or special
             * data-processing (bit10=1). */
            if (((hw1 >> 10) & 0x1u) == 0) {
                /* Data-processing register (010000). */
                uint32_t sub = (hw1 >> 6) & 0xFu;
                uint32_t rd = hw1 & 0x7u;
                uint32_t rm = (hw1 >> 3) & 0x7u;
                uint32_t lhs = e->cpu.regs[rd];
                uint32_t rhs = e->cpu.regs[rm];
                sg_expr_t *ls = e->cpu.reg_sym[rd];
                sg_expr_t *rs = e->cpu.reg_sym[rm];
                uint32_t result = 0;
                sg_expr_t *sym = NULL;
                bool setflags = true;
                bool record_cmp = false;
                switch (sub) {
                case 0x0: result = lhs & rhs; sym = sg_emu_sym2(e, SG_EX_AND, ls, rs, lhs, rhs);
                          { if (e->trace) printf("ands  r%u, r%u\n", rd, rm); }
                          break;
                case 0x1: result = lhs ^ rhs; sym = sg_emu_sym2(e, SG_EX_XOR, ls, rs, lhs, rhs);
                          { if (e->trace) printf("eors  r%u, r%u\n", rd, rm); }
                          break;
                case 0x2: result = lhs << (rhs & 31u);
                          sym = (!rs && ls) ? sg_emu_sym1(e, SG_EX_SHL, ls, lhs, rhs & 31u) : NULL;
                          { if (e->trace) printf("lsls  r%u, r%u\n", rd, rm); }
                          break;
                case 0x3: result = lhs >> (rhs & 31u);
                          sym = (!rs && ls) ? sg_emu_sym1(e, SG_EX_SHR, ls, lhs, rhs & 31u) : NULL;
                          { if (e->trace) printf("lsrs  r%u, r%u\n", rd, rm); }
                          break;
                case 0x4: result = (uint32_t)((int32_t)lhs >> (rhs & 31u)); sym = NULL;
                          { if (e->trace) printf("asrs  r%u, r%u\n", rd, rm); }
                          break;
                case 0x5: result = lhs + rhs + ((e->cpu.flags & ARM_F_C) ? 1u : 0u);
                          sym = sg_emu_sym2(e, SG_EX_ADD, ls, rs, lhs, rhs);
                          { if (e->trace) printf("adcs  r%u, r%u\n", rd, rm); }
                          break;
                case 0x6: result = lhs - rhs - ((e->cpu.flags & ARM_F_C) ? 0u : 1u);
                          sym = sg_emu_sym2(e, SG_EX_SUB, ls, rs, lhs, rhs);
                          { if (e->trace) printf("sbcs  r%u, r%u\n", rd, rm); }
                          break;
                case 0x7: result = (lhs >> (rhs & 31u)) | (lhs << ((32u - (rhs & 31u)) & 31u));
                          sym = NULL;
                          { if (e->trace) printf("rors  r%u, r%u\n", rd, rm); }
                          break;
                case 0x8: result = lhs & rhs; setflags = true; record_cmp = true;
                          { if (e->trace) printf("tst   r%u, r%u\n", rd, rm); }
                          break;
                case 0x9: result = 0u - rhs; sym = NULL;
                          { if (e->trace) printf("rsbs  r%u, r%u\n", rd, rm); }
                          break;
                case 0xA: result = lhs - rhs; record_cmp = true;
                          { if (e->trace) printf("cmp   r%u, r%u\n", rd, rm); }
                          break;
                case 0xB: result = lhs + rhs;
                          sym = sg_emu_sym2(e, SG_EX_ADD, ls, rs, lhs, rhs);
                          { if (e->trace) printf("cmn   r%u, r%u\n", rd, rm); }
                          break;
                case 0xC: result = lhs | rhs; sym = sg_emu_sym2(e, SG_EX_OR, ls, rs, lhs, rhs);
                          { if (e->trace) printf("orrs  r%u, r%u\n", rd, rm); }
                          break;
                case 0xD: result = lhs * rhs; sym = NULL;
                          { if (e->trace) printf("muls  r%u, r%u\n", rd, rm); }
                          break;
                case 0xE: result = lhs & ~rhs; sym = NULL;
                          { if (e->trace) printf("bics  r%u, r%u\n", rd, rm); }
                          break;
                case 0xF: result = ~rhs; sym = NULL;
                          { if (e->trace) printf("mvns  r%u, r%u\n", rd, rm); }
                          break;
                default: break;
                }
                if (sub == 0xA || sub == 0x8) {
                    /* CMP / TST: flags only, no writeback. */
                    if (sub == 0xA)
                        arm_flags_sub(e, lhs, rhs, result);
                    else
                        arm_flags_nz(e, result);
                    if (record_cmp)
                        arm_record_cmp(e, ls, rs, lhs, rhs);
                } else {
                    arm_set_reg(e, rd, result, sym);
                    if (setflags) {
                        if (sub == 0x5)
                            arm_flags_add(e, lhs, rhs, result);
                        else if (sub == 0x6)
                            arm_flags_sub(e, lhs, rhs, result);
                        else
                            arm_flags_nz(e, result);
                    }
                    e->cpu.cmp_valid = false;
                }
            } else {
                /* Special data-processing (010001): ADD/CMP/MOV/BX. */
                uint32_t sub = (hw1 >> 6) & 0x3u;
                uint32_t rd = ((hw1 >> 7) & 0x1u) << 3 | (hw1 & 0x7u);
                uint32_t rm = (hw1 >> 3) & 0xFu;
                uint32_t rm_val = (rm == 15) ? (pc + 4) : e->cpu.regs[rm];
                sg_expr_t *rm_sym = (rm == 15) ? NULL : e->cpu.reg_sym[rm];
                if (sub == 0) { /* ADD (register) */
                    uint32_t lhs = (rd == 15) ? (pc + 4) : e->cpu.regs[rd];
                    sg_expr_t *ls = (rd == 15) ? NULL : e->cpu.reg_sym[rd];
                    uint32_t result = lhs + rm_val;
                    if (rd != 15)
                        arm_set_reg(e, rd, result, sg_emu_sym2(e, SG_EX_ADD, ls, rm_sym, lhs, rm_val));
                    e->cpu.cmp_valid = false;
                    if (e->trace) printf("add   r%u, r%u\n", rd, rm);
                } else if (sub == 1) { /* CMP (register) */
                    uint32_t lhs = (rd == 15) ? (pc + 4) : e->cpu.regs[rd];
                    sg_expr_t *ls = (rd == 15) ? NULL : e->cpu.reg_sym[rd];
                    uint32_t result = lhs - rm_val;
                    arm_flags_sub(e, lhs, rm_val, result);
                    arm_record_cmp(e, ls, rm_sym, lhs, rm_val);
                    if (e->trace) printf("cmp   r%u, r%u\n", rd, rm);
                } else if (sub == 2) { /* MOV (register) */
                    if (rd != 15)
                        arm_set_reg(e, rd, rm_val, rm_sym);
                    e->cpu.cmp_valid = false;
                    if (e->trace) printf("mov   r%u, r%u\n", rd, rm);
                } else { /* BX / BLX */
                    uint32_t target = rm_val & ~1u;
                    bool link = ((hw1 >> 3) & 0x1u) != 0;
                    if (link)
                        e->cpu.regs[14] = (pc + 2) | 1u;
                    sg_emu_branch(e, pc, target, true, NULL, SG_REL_EQ, 0);
                    next_pc = target;
                    e->cpu.cmp_valid = false;
                    if (e->trace) printf("%s   r%u\n", link ? "blx" : "bx", rm);
                }
            }
        } else if (op == 0x09) {
            /* LDR literal (01001). */
            uint32_t rd = (hw1 >> 8) & 0x7u;
            uint32_t imm = (hw1 & 0xFFu) * 4u;
            uint32_t addr = (pc + 4) & ~3u;
            addr += imm;
            uint32_t value = 0;
            sg_expr_t *sym = NULL;
            sg_status_t ms = arm_load(e, addr, 4, false, &value, &sym, NULL, addr);
            if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
            arm_set_reg(e, rd, value, sym);
            e->cpu.cmp_valid = false;
            if (e->trace) printf("ldr   r%u, [pc, #%u]\n", rd, imm);
        } else if (op == 0x0A || op == 0x0B) {
            /* Load/store register offset (0101x). */
            uint32_t sub = (hw1 >> 9) & 0x7u;
            uint32_t rd = hw1 & 0x7u;
            uint32_t rn = (hw1 >> 3) & 0x7u;
            uint32_t rm = (hw1 >> 6) & 0x7u;
            uint32_t addr = e->cpu.regs[rn] + e->cpu.regs[rm];
            sg_expr_t *addr_sym = sg_emu_sym2(e, SG_EX_ADD, e->cpu.reg_sym[rn],
                                              e->cpu.reg_sym[rm],
                                              e->cpu.regs[rn], e->cpu.regs[rm]);
            if (sub == 0) { /* STR */
                sg_status_t ms = sg_mem_write(&e->mem, addr, 4, e->cpu.regs[rd],
                                              e->cpu.reg_sym[rd], &e->arena);
                if (ms != SG_OK) { e->fault_pc = pc; e->fault_addr = e->mem.fault_addr; return SG_FAULT; }
                if (e->trace) printf("str   r%u, [r%u, r%u]\n", rd, rn, rm);
            } else if (sub == 1) { /* STRH */
                sg_status_t ms = sg_mem_write(&e->mem, addr, 2, e->cpu.regs[rd],
                                              e->cpu.reg_sym[rd], &e->arena);
                if (ms != SG_OK) { e->fault_pc = pc; e->fault_addr = e->mem.fault_addr; return SG_FAULT; }
                if (e->trace) printf("strh  r%u, [r%u, r%u]\n", rd, rn, rm);
            } else if (sub == 2) { /* STRB */
                sg_status_t ms = sg_mem_write(&e->mem, addr, 1, e->cpu.regs[rd],
                                              e->cpu.reg_sym[rd], &e->arena);
                if (ms != SG_OK) { e->fault_pc = pc; e->fault_addr = e->mem.fault_addr; return SG_FAULT; }
                if (e->trace) printf("strb  r%u, [r%u, r%u]\n", rd, rn, rm);
            } else if (sub == 3) { /* LDRSB */
                uint32_t value = 0; sg_expr_t *sym = NULL;
                sg_status_t ms = arm_load(e, addr, 1, true, &value, &sym, addr_sym, addr);
                if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                arm_set_reg(e, rd, value, sym);
                if (e->trace) printf("ldrsb r%u, [r%u, r%u]\n", rd, rn, rm);
            } else if (sub == 4) { /* LDR */
                uint32_t value = 0; sg_expr_t *sym = NULL;
                sg_status_t ms = arm_load(e, addr, 4, false, &value, &sym, addr_sym, addr);
                if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                arm_set_reg(e, rd, value, sym);
                if (e->trace) printf("ldr   r%u, [r%u, r%u]\n", rd, rn, rm);
            } else if (sub == 5) { /* LDRH */
                uint32_t value = 0; sg_expr_t *sym = NULL;
                sg_status_t ms = arm_load(e, addr, 2, false, &value, &sym, addr_sym, addr);
                if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                arm_set_reg(e, rd, value, sym);
                if (e->trace) printf("ldrh  r%u, [r%u, r%u]\n", rd, rn, rm);
            } else if (sub == 6) { /* LDRB */
                uint32_t value = 0; sg_expr_t *sym = NULL;
                sg_status_t ms = arm_load(e, addr, 1, false, &value, &sym, addr_sym, addr);
                if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                arm_set_reg(e, rd, value, sym);
                if (e->trace) printf("ldrb  r%u, [r%u, r%u]\n", rd, rn, rm);
            } else { /* LDRSH */
                uint32_t value = 0; sg_expr_t *sym = NULL;
                sg_status_t ms = arm_load(e, addr, 2, true, &value, &sym, addr_sym, addr);
                if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                arm_set_reg(e, rd, value, sym);
                if (e->trace) printf("ldrsh r%u, [r%u, r%u]\n", rd, rn, rm);
            }
            e->cpu.cmp_valid = false;
        } else if (op >= 0x0C && op <= 0x0F) {
            /* Load/store word/byte immediate (011xx).
             * kind = op - 0x0C: 0 STR word, 1 LDR word, 2 STRB, 3 LDRB. */
            uint32_t kind = op - 0x0Cu;
            uint32_t rd = hw1 & 0x7u;
            uint32_t rn = (hw1 >> 3) & 0x7u;
            uint32_t imm = (hw1 >> 6) & 0x1Fu;
            bool is_load = (kind == 1 || kind == 3);
            uint32_t size = (kind < 2) ? 4u : 1u;
            uint32_t addr = e->cpu.regs[rn] + ((kind < 2) ? imm * 4u : imm);
            const char *name = is_load ? ((kind < 2) ? "ldr" : "ldrb")
                                       : ((kind < 2) ? "str" : "strb");
            if (is_load) {
                uint32_t value = 0; sg_expr_t *sym = NULL;
                sg_status_t ms = arm_load(e, addr, size, false, &value, &sym,
                                          e->cpu.reg_sym[rn], addr);
                if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                arm_set_reg(e, rd, value, sym);
            } else {
                sg_status_t ms = sg_mem_write(&e->mem, addr, size, e->cpu.regs[rd],
                                              e->cpu.reg_sym[rd], &e->arena);
                if (ms != SG_OK) { e->fault_pc = pc; e->fault_addr = e->mem.fault_addr; return SG_FAULT; }
            }
            e->cpu.cmp_valid = false;
            if (e->trace) printf("%s   r%u, [r%u, #%u]\n", name, rd, rn, imm);
        } else if (op == 0x10 || op == 0x11) {
            /* Load/store halfword immediate (1000x).
             * kind = op - 0x10: 0 STRH, 1 LDRH. */
            uint32_t kind = op - 0x10u;
            uint32_t rd = hw1 & 0x7u;
            uint32_t rn = (hw1 >> 3) & 0x7u;
            uint32_t imm = (hw1 >> 6) & 0x1Fu;
            bool is_load = (kind == 1);
            uint32_t addr = e->cpu.regs[rn] + imm * 2u;
            if (is_load) {
                uint32_t value = 0; sg_expr_t *sym = NULL;
                sg_status_t ms = arm_load(e, addr, 2, false, &value, &sym,
                                          e->cpu.reg_sym[rn], addr);
                if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                arm_set_reg(e, rd, value, sym);
            } else {
                sg_status_t ms = sg_mem_write(&e->mem, addr, 2, e->cpu.regs[rd],
                                              e->cpu.reg_sym[rd], &e->arena);
                if (ms != SG_OK) { e->fault_pc = pc; e->fault_addr = e->mem.fault_addr; return SG_FAULT; }
            }
            e->cpu.cmp_valid = false;
            if (e->trace) printf("%s   r%u, [r%u, #%u]\n", is_load ? "ldrh" : "strh", rd, rn, imm);
        } else if (op == 0x12 || op == 0x13) {
            /* SP-relative load/store (1001x). is_load = op - 0x12. */
            uint32_t is_load = op - 0x12u;
            uint32_t rd = (hw1 >> 8) & 0x7u;
            uint32_t imm = (hw1 & 0xFFu) * 4u;
            uint32_t addr = e->cpu.regs[13] + imm;
            if (is_load) {
                uint32_t value = 0; sg_expr_t *sym = NULL;
                sg_status_t ms = arm_load(e, addr, 4, false, &value, &sym, e->cpu.reg_sym[13], addr);
                if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                arm_set_reg(e, rd, value, sym);
                if (e->trace) printf("ldr   r%u, [sp, #%u]\n", rd, imm);
            } else {
                sg_status_t ms = sg_mem_write(&e->mem, addr, 4, e->cpu.regs[rd],
                                              e->cpu.reg_sym[rd], &e->arena);
                if (ms != SG_OK) { e->fault_pc = pc; e->fault_addr = e->mem.fault_addr; return SG_FAULT; }
                if (e->trace) printf("str   r%u, [sp, #%u]\n", rd, imm);
            }
            e->cpu.cmp_valid = false;
        } else if (op == 0x14 || op == 0x15) {
            /* ADD Rd, PC/SP, #imm (1010x). */
            uint32_t rd = (hw1 >> 8) & 0x7u;
            uint32_t imm = (hw1 & 0xFFu) * 4u;
            uint32_t base = (op == 0x14) ? ((pc + 4) & ~3u) : e->cpu.regs[13];
            arm_set_reg(e, rd, base + imm, NULL);
            e->cpu.cmp_valid = false;
            if (e->trace) printf("add   r%u, %s, #%u\n", rd, (op == 0x14) ? "pc" : "sp", imm);
        } else if (op == 0x16) {
            /* ADD/SUB SP, #imm; PUSH/POP; BKPT; hints (10110). */
            uint32_t sub = (hw1 >> 8) & 0x7u;
            if (sub == 0) { /* ADD/SUB SP, #imm7 */
                uint32_t is_sub = (hw1 >> 7) & 0x1u;
                uint32_t imm = (hw1 & 0x7Fu) * 4u;
                uint32_t sp = e->cpu.regs[13];
                e->cpu.regs[13] = is_sub ? (sp - imm) : (sp + imm);
                e->cpu.cmp_valid = false;
                if (e->trace) printf("%s   sp, #%u\n", is_sub ? "sub" : "add", imm);
            } else if (sub == 2) { /* PUSH (1011010 0) */
                uint32_t list = hw1 & 0xFFu;
                bool with_lr = ((hw1 >> 8) & 0x1u) != 0;
                uint32_t sp = e->cpu.regs[13];
                int count = 0;
                for (int i = 0; i < 8; i++) if (list & (1u << i)) count++;
                if (with_lr) count++;
                sp -= 4u * (uint32_t)count;
                uint32_t a = sp;
                for (int i = 0; i < 8; i++) {
                    if (list & (1u << i)) {
                        sg_status_t ms = sg_mem_write(&e->mem, a, 4, e->cpu.regs[i],
                                                      e->cpu.reg_sym[i], &e->arena);
                        if (ms != SG_OK) { e->fault_pc = pc; e->fault_addr = e->mem.fault_addr; return SG_FAULT; }
                        a += 4;
                    }
                }
                if (with_lr) {
                    sg_status_t ms = sg_mem_write(&e->mem, a, 4, e->cpu.regs[14], NULL, &e->arena);
                    if (ms != SG_OK) { e->fault_pc = pc; e->fault_addr = e->mem.fault_addr; return SG_FAULT; }
                }
                e->cpu.regs[13] = sp;
                e->cpu.cmp_valid = false;
                if (e->trace) printf("push  {..}\n");
            } else if (sub == 6) { /* POP (1011110 0) */
                uint32_t list = hw1 & 0xFFu;
                bool with_pc = ((hw1 >> 8) & 0x1u) != 0;
                uint32_t sp = e->cpu.regs[13];
                uint32_t a = sp;
                uint32_t new_pc = next_pc;
                for (int i = 0; i < 8; i++) {
                    if (list & (1u << i)) {
                        uint32_t value = 0; sg_expr_t *sym = NULL;
                        sg_status_t ms = arm_load(e, a, 4, false, &value, &sym, NULL, a);
                        if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                        arm_set_reg(e, (uint32_t)i, value, sym);
                        a += 4;
                    }
                }
                if (with_pc) {
                    uint32_t value = 0; sg_expr_t *sym = NULL;
                    sg_status_t ms = arm_load(e, a, 4, false, &value, &sym, NULL, a);
                    if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                    new_pc = value & ~1u;
                    a += 4;
                    (void)sym;
                }
                e->cpu.regs[13] = a;
                if (with_pc) {
                    sg_emu_branch(e, pc, new_pc, true, NULL, SG_REL_EQ, 0);
                    next_pc = new_pc;
                }
                e->cpu.cmp_valid = false;
                if (e->trace) printf("pop   {..}\n");
            } else if (sub == 7) { /* BKPT / hints */
                if (((hw1 >> 5) & 0x7u) == 0x6) { /* BKPT 10111110 */
                    if (e->trace) printf("bkpt  (halt)\n");
                    e->cpu.pc = pc + 2;
                    return SG_HALT;
                }
                if (e->trace) printf("hint/nop\n");
                /* NOP and other hints: no-op. */
            } else {
                if (e->trace) printf("illegal 10110 sub %u\n", sub);
                return SG_ILLEGAL;
            }
        } else if (op == 0x17) {
            /* Hints / NOP / BKPT (10111). BKPT is 10111110 imm8. */
            if (((hw1 >> 8) & 0xFFu) == 0xBEu) { /* BKPT: halt */
                if (e->trace) printf("bkpt  (halt)\n");
                e->cpu.pc = pc + 2;
                return SG_HALT;
            } else if (hw1 == 0xBF00u) { /* NOP hint */
                if (e->trace) printf("nop\n");
            } else {
                if (e->trace) printf("illegal 10111 %04x\n", hw1);
                return SG_ILLEGAL;
            }
        } else if (op == 0x18 || op == 0x19) {
            /* LDM/STM (1100x). is_load = op - 0x18. */
            uint32_t is_load = op - 0x18u;
            uint32_t rn = (hw1 >> 8) & 0x7u;
            uint32_t list = hw1 & 0xFFu;
            uint32_t addr = e->cpu.regs[rn];
            uint32_t a = addr;
            for (int i = 0; i < 8; i++) {
                if (list & (1u << i)) {
                    if (is_load) {
                        uint32_t value = 0; sg_expr_t *sym = NULL;
                        sg_status_t ms = arm_load(e, a, 4, false, &value, &sym, NULL, a);
                        if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                        arm_set_reg(e, (uint32_t)i, value, sym);
                    } else {
                        sg_status_t ms = sg_mem_write(&e->mem, a, 4, e->cpu.regs[i],
                                                      e->cpu.reg_sym[i], &e->arena);
                        if (ms != SG_OK) { e->fault_pc = pc; e->fault_addr = e->mem.fault_addr; return SG_FAULT; }
                    }
                    a += 4;
                }
            }
            e->cpu.regs[rn] = a; /* writeback */
            e->cpu.cmp_valid = false;
            if (e->trace) printf("%s   r%u!, {..}\n", is_load ? "ldm" : "stm", rn);
        } else if (op == 0x1A || op == 0x1B) {
            /* Conditional branch (1101) / SVC. */
            uint32_t cond = (hw1 >> 8) & 0xFu;
            int32_t imm = (int32_t)(int8_t)(hw1 & 0xFFu);
            if (cond == 0xF) { /* SVC: treat as halt */
                if (e->trace) printf("svc   (halt)\n");
                e->cpu.pc = pc + 2;
                return SG_HALT;
            }
            bool taken = arm_condition(e, cond);
            sg_rel_t rel = SG_REL_EQ;
            sg_expr_t *cexpr = arm_branch_expr(e, cond, &rel);
            int32_t off = imm * 2;
            uint32_t target = (uint32_t)((int32_t)(pc + 4) + off);
            sg_emu_branch(e, pc, taken ? target : pc + 2, taken, cexpr, rel, 0);
            next_pc = taken ? target : pc + 2;
            if (e->trace) printf("b%s   0x%x\n", taken ? " (taken)" : "", target);
        } else if (op == 0x1C) {
            /* Unconditional branch (11100). */
            int32_t imm = (int32_t)((hw1 & 0x7FFu) << 1);
            if (imm & 0x800) imm |= ~0xFFF;
            uint32_t target = (uint32_t)((int32_t)(pc + 4) + imm);
            sg_emu_branch(e, pc, target, true, NULL, SG_REL_EQ, 0);
            next_pc = target;
            if (e->trace) printf("b     0x%x\n", target);
        } else {
            if (e->trace) printf("illegal 16-bit op %x\n", op);
            return SG_ILLEGAL;
        }
    } else {
        /* 32-bit Thumb-2. */
        uint32_t hw2 = 0;
        st = arm_fetch16(e, pc + 2, &hw2);
        if (st != SG_OK)
            return st;
        next_pc = pc + 4;
        uint32_t full = (hw1 << 16) | hw2;
        if (e->trace)
            printf("%04x  ", hw2);
        /* BL: hw2[15:11] == 11111. */
        if (((hw2 >> 11) & 0x1Fu) == 0x1F) {
            uint32_t s = (hw1 >> 10) & 0x1u;
            uint32_t j1 = (hw2 >> 13) & 0x1u;
            uint32_t j2 = (hw2 >> 11) & 0x1u;
            uint32_t i1 = ~(j1 ^ s) & 0x1u;
            uint32_t i2 = ~(j2 ^ s) & 0x1u;
            uint32_t imm = (s << 24) | (i1 << 23) | (i2 << 22) |
                           (((hw1 >> 0) & 0x3FFu) << 12) |
                           ((hw2 & 0x7FFu) << 1);
            int32_t off = (int32_t)imm;
            if (off & 0x1000000) off |= ~0x1FFFFFF;
            uint32_t target = (uint32_t)((int32_t)(pc + 4) + off);
            e->cpu.regs[14] = (pc + 4) | 1u;
            sg_emu_branch(e, pc, target, true, NULL, SG_REL_EQ, 0);
            next_pc = target;
            if (e->trace) printf("bl    0x%x\n", target);
        } else if (((hw2 >> 12) & 0xFu) == 0xC) {
            /* B.W (11110 S imm10, 1100 J1 0 J2 imm11). */
            uint32_t s = (hw1 >> 10) & 0x1u;
            uint32_t cond = (hw1 >> 6) & 0xFu;
            uint32_t j1 = (hw2 >> 13) & 0x1u;
            uint32_t j2 = (hw2 >> 11) & 0x1u;
            uint32_t i1 = ~(j1 ^ s) & 0x1u;
            uint32_t i2 = ~(j2 ^ s) & 0x1u;
            uint32_t imm = (s << 20) | (i1 << 19) | (i2 << 18) |
                           (((hw1 >> 0) & 0x3Fu) << 12) |
                           ((hw2 & 0x7FFu) << 1);
            int32_t off = (int32_t)imm;
            if (off & 0x100000) off |= ~0x1FFFFF;
            uint32_t target = (uint32_t)((int32_t)(pc + 4) + off);
            bool taken = true;
            sg_rel_t rel = SG_REL_EQ;
            sg_expr_t *cexpr = NULL;
            if (cond != 0xE) {
                taken = arm_condition(e, cond);
                cexpr = arm_branch_expr(e, cond, &rel);
            }
            sg_emu_branch(e, pc, taken ? target : pc + 4, taken, cexpr, rel, 0);
            next_pc = taken ? target : pc + 4;
            if (e->trace) printf("b.w   0x%x\n", target);
        } else if (((hw1 >> 6) & 0xFu) == 0x9 || ((hw1 >> 6) & 0xFu) == 0xB) {
            /* MOVW (1001) / MOVT (1011). */
            bool is_movt = (((hw1 >> 6) & 0xFu) == 0xB);
            uint32_t i = (hw1 >> 10) & 0x1u;
            uint32_t imm4 = hw1 & 0xFu;
            uint32_t imm3 = (hw2 >> 12) & 0x7u;
            uint32_t rd = (hw2 >> 8) & 0xFu;
            uint32_t imm8 = hw2 & 0xFFu;
            uint32_t imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8;
            uint32_t result = is_movt
                ? ((e->cpu.regs[rd] & 0xFFFFu) | (imm16 << 16))
                : imm16;
            arm_set_reg(e, rd, result, NULL);
            e->cpu.cmp_valid = false;
            if (e->trace) printf("%s   r%u, #0x%x\n", is_movt ? "movt" : "movw", rd, imm16);
        } else if ((hw1 & 0xFFF0u) == 0xF8D0u || (hw1 & 0xFFF0u) == 0xF8C0u) {
            /* LDR.W / STR.W immediate (11111000 1101/1100 Rn Rt imm12). */
            bool is_load = (hw1 & 0x10u) != 0;
            uint32_t rn = hw1 & 0xFu;
            uint32_t rt = (hw2 >> 12) & 0xFu;
            uint32_t imm = hw2 & 0xFFFu;
            uint32_t addr = e->cpu.regs[rn] + imm;
            if (is_load) {
                uint32_t value = 0; sg_expr_t *sym = NULL;
                sg_status_t ms = arm_load(e, addr, 4, false, &value, &sym,
                                          e->cpu.reg_sym[rn], addr);
                if (ms != SG_OK) { e->fault_pc = pc; return SG_FAULT; }
                arm_set_reg(e, rt, value, sym);
                if (e->trace) printf("ldr.w r%u, [r%u, #%u]\n", rt, rn, imm);
            } else {
                sg_status_t ms = sg_mem_write(&e->mem, addr, 4, e->cpu.regs[rt],
                                              e->cpu.reg_sym[rt], &e->arena);
                if (ms != SG_OK) { e->fault_pc = pc; e->fault_addr = e->mem.fault_addr; return SG_FAULT; }
                if (e->trace) printf("str.w r%u, [r%u, #%u]\n", rt, rn, imm);
            }
            e->cpu.cmp_valid = false;
        } else {
            (void)full;
            if (e->trace) printf("illegal 32-bit %04x %04x\n", hw1, hw2);
            return SG_ILLEGAL;
        }
    }

    e->cpu.pc = next_pc;
    return SG_OK;
}
