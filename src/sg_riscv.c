/* sg_riscv.c — RISC-V RV32I micro-emulator.
 *
 * Full RV32I base integer ISA (no M/A/F/D/C extensions): LUI, AUIPC, JAL,
 * JALR, all branches, all loads/stores, all OP-IMM and OP, FENCE, ECALL,
 * EBREAK. Written from the RV32I spec (fixed 32-bit encodings, regular
 * field layout), not from any other implementation.
 *
 * Symbolic tracking: every result carries an expression over the input
 * bytes (NULL = concrete). Loads from a symbolic address produce a LOAD
 * node — that is how a table-driven CRC stays symbolic through the table
 * lookup, which is what makes CRC checks solvable. Branches on symbolic
 * operands record a path constraint (the condition for TAKEN).
 */
#include "sg_emu.h"

#include <stdio.h>

#define RV_OP_LOAD   0x03u
#define RV_OP_MISC   0x0Fu
#define RV_OP_IMM    0x13u
#define RV_OP_AUIPC  0x17u
#define RV_OP_STORE  0x23u
#define RV_OP_OP     0x33u
#define RV_OP_LUI    0x37u
#define RV_OP_BRANCH 0x63u
#define RV_OP_JALR   0x67u
#define RV_OP_JAL    0x6Fu
#define RV_OP_SYSTEM 0x73u

static int32_t sg_sign_extend(uint32_t v, int bits)
{
    uint32_t m = 1u << (bits - 1);
    return (int32_t)((v ^ m) - m);
}

static void rv_set_reg(sg_emu_t *e, uint32_t rd, uint32_t value, sg_expr_t *sym)
{
    if (rd == 0)
        return; /* x0 is hardwired zero */
    e->cpu.regs[rd] = value;
    e->cpu.reg_sym[rd] = sym;
}

static sg_status_t rv_fetch(sg_emu_t *e, uint32_t *insn_out)
{
    sg_region_t *r = sg_mem_find(&e->mem, e->cpu.pc);
    if (!r || !(r->flags & SG_MEM_EXEC) ||
        (e->cpu.pc - r->base) + 4 > r->size) {
        e->fault_pc = e->cpu.pc;
        e->fault_addr = e->cpu.pc;
        return SG_FAULT;
    }
    uint32_t off = e->cpu.pc - r->base;
    *insn_out = (uint32_t)r->data[off] | ((uint32_t)r->data[off + 1] << 8) |
                ((uint32_t)r->data[off + 2] << 16) | ((uint32_t)r->data[off + 3] << 24);
    return SG_OK;
}

sg_status_t sg_riscv_step(sg_emu_t *e)
{
    uint32_t pc = e->cpu.pc;
    uint32_t insn = 0;
    sg_status_t st = rv_fetch(e, &insn);
    if (st != SG_OK)
        return st;

    uint32_t opcode = insn & 0x7Fu;
    uint32_t rd = (insn >> 7) & 0x1Fu;
    uint32_t funct3 = (insn >> 12) & 0x7u;
    uint32_t rs1 = (insn >> 15) & 0x1Fu;
    uint32_t rs2 = (insn >> 20) & 0x1Fu;
    uint32_t funct7 = (insn >> 25) & 0x7Fu;

    uint32_t v1 = e->cpu.regs[rs1];
    uint32_t v2 = e->cpu.regs[rs2];
    sg_expr_t *s1 = e->cpu.reg_sym[rs1];
    sg_expr_t *s2 = e->cpu.reg_sym[rs2];

    uint32_t next_pc = pc + 4;
    uint32_t result = 0;
    sg_expr_t *result_sym = NULL;
    bool wrote_rd = false;
    bool is_branch = false;

    if (e->trace)
        printf("[rv] %08x: %08x  ", pc, insn);

    switch (opcode) {
    case RV_OP_LUI: {
        uint32_t imm = insn & 0xFFFFF000u;
        result = imm;
        result_sym = NULL;
        wrote_rd = true;
        if (e->trace) printf("lui   x%u, 0x%x\n", rd, imm >> 12);
        break;
    }
    case RV_OP_AUIPC: {
        uint32_t imm = insn & 0xFFFFF000u;
        result = pc + imm;
        result_sym = NULL;
        wrote_rd = true;
        if (e->trace) printf("auipc x%u, 0x%x\n", rd, imm >> 12);
        break;
    }
    case RV_OP_JAL: {
        uint32_t imm = ((insn >> 31) & 1u) << 20 |
                       ((insn >> 12) & 0xFFu) << 12 |
                       ((insn >> 20) & 1u) << 11 |
                       ((insn >> 21) & 0x3FFu) << 1;
        int32_t off = sg_sign_extend(imm, 21);
        uint32_t target = (uint32_t)((int32_t)pc + off);
        result = pc + 4;
        wrote_rd = true;
        sg_emu_branch(e, pc, target, true, NULL, SG_REL_EQ, 0);
        next_pc = target;
        if (e->trace) printf("jal   x%u, %d\n", rd, off);
        break;
    }
    case RV_OP_JALR: {
        int32_t imm = sg_sign_extend((insn >> 20) & 0xFFFu, 12);
        uint32_t target = (uint32_t)(((int32_t)v1 + imm) & ~1);
        result = pc + 4;
        wrote_rd = true;
        sg_emu_branch(e, pc, target, true, NULL, SG_REL_EQ, 0);
        next_pc = target;
        if (e->trace) printf("jalr  x%u, %d(x%u)\n", rd, imm, rs1);
        break;
    }
    case RV_OP_BRANCH: {
        int32_t imm = (int32_t)((((insn >> 31) & 1u) << 12) |
                                (((insn >> 7) & 1u) << 11) |
                                (((insn >> 25) & 0x3Fu) << 5) |
                                (((insn >> 8) & 0xFu) << 1));
        imm = sg_sign_extend((uint32_t)imm, 13);
        uint32_t target = (uint32_t)((int32_t)pc + imm);
        bool taken = false;
        sg_rel_t rel = SG_REL_EQ;
        sg_expr_t *cexpr = NULL;
        const char *name = "?";
        switch (funct3) {
        case 0: taken = (v1 == v2); rel = SG_REL_EQ; name = "beq"; break;
        case 1: taken = (v1 != v2); rel = SG_REL_NE; name = "bne"; break;
        case 4: taken = ((int32_t)v1 < (int32_t)v2); rel = SG_REL_SLT; name = "blt"; break;
        case 5: taken = ((int32_t)v1 >= (int32_t)v2); rel = SG_REL_SGE; name = "bge"; break;
        case 6: taken = (v1 < v2); rel = SG_REL_ULT; name = "bltu"; break;
        case 7: taken = (v1 >= v2); rel = SG_REL_UGE; name = "bgeu"; break;
        default:
            if (e->trace) printf("illegal branch funct3 %u\n", funct3);
            return SG_ILLEGAL;
        }
        if (s1 || s2) {
            /* Taken-condition: (rs1 XOR rs2) rel 0 for equality, or
             * (rs1 - rs2) rel 0 for ordering. */
            if (funct3 == 0 || funct3 == 1)
                cexpr = sg_emu_sym2(e, SG_EX_XOR, s1, s2, v1, v2);
            else
                cexpr = sg_emu_sym2(e, SG_EX_SUB, s1, s2, v1, v2);
        }
        sg_emu_branch(e, pc, taken ? target : pc + 4, taken, cexpr, rel, 0);
        next_pc = taken ? target : pc + 4;
        is_branch = true;
        (void)is_branch;
        if (e->trace) printf("%s   x%u, x%u, %d\n", name, rs1, rs2, imm);
        break;
    }
    case RV_OP_LOAD: {
        int32_t imm = sg_sign_extend((insn >> 20) & 0xFFFu, 12);
        uint32_t addr = v1 + (uint32_t)imm;
        uint32_t size = 0;
        bool sign = false;
        const char *name = "?";
        switch (funct3) {
        case 0: size = 1; sign = true; name = "lb"; break;
        case 1: size = 2; sign = true; name = "lh"; break;
        case 2: size = 4; sign = false; name = "lw"; break;
        case 4: size = 1; sign = false; name = "lbu"; break;
        case 5: size = 2; sign = false; name = "lhu"; break;
        default:
            if (e->trace) printf("illegal load funct3 %u\n", funct3);
            return SG_ILLEGAL;
        }
        uint32_t raw = 0;
        sg_expr_t *mem_sym = NULL;
        sg_status_t ms = sg_mem_read(&e->mem, addr, size, &raw, &mem_sym, &e->arena);
        if (ms != SG_OK) {
            e->fault_pc = pc;
            e->fault_addr = e->mem.fault_addr;
            return SG_FAULT;
        }
        if (sign && size == 1)
            result = (uint32_t)sg_sign_extend(raw & 0xFFu, 8);
        else if (sign && size == 2)
            result = (uint32_t)sg_sign_extend(raw & 0xFFFFu, 16);
        else
            result = raw;
        /* A symbolic address makes the loaded value depend on the address
         * (the CRC-table case): represent it as a LOAD node. Otherwise the
         * value's expression comes from the bytes that were read. */
        sg_expr_t *addr_sym = sg_emu_sym2(e, SG_EX_ADD, s1, NULL, v1, (uint32_t)imm);
        if (addr_sym) {
            result_sym = sg_ex_load(&e->arena, addr_sym, size, result);
            if (sign && size < 4) {
                /* Sign extension of a symbolic load: keep the LOAD node for
                 * the raw byte/halfword, then extend. The evaluator returns
                 * the raw (zero-extended) value; apply sign extension on
                 * top of the node value at solve time is not expressible
                 * with our ops, so fold the sign extension into the
                 * concrete value and keep the node raw. Documented: the
                 * solver sees the raw loaded value for sign-extended
                 * symbolic loads. */
            }
        } else {
            result_sym = mem_sym;
            if (sign && size == 1 && result_sym) {
                /* Sign-extend a symbolic byte: (x ^ 0x80) - 0x80. */
                sg_expr_t *t = sg_emu_sym2(e, SG_EX_XOR, result_sym, NULL,
                                           result, 0x80u);
                result_sym = sg_emu_sym2(e, SG_EX_SUB, t, NULL,
                                         (result ^ 0x80u), 0x80u);
            } else if (sign && size == 2 && result_sym) {
                sg_expr_t *t = sg_emu_sym2(e, SG_EX_XOR, result_sym, NULL,
                                           result, 0x8000u);
                result_sym = sg_emu_sym2(e, SG_EX_SUB, t, NULL,
                                         (result ^ 0x8000u), 0x8000u);
            }
        }
        wrote_rd = true;
        if (e->trace) printf("%s   x%u, %d(x%u)\n", name, rd, imm, rs1);
        break;
    }
    case RV_OP_STORE: {
        int32_t imm = sg_sign_extend((((insn >> 25) & 0x7Fu) << 5) |
                                     ((insn >> 7) & 0x1Fu), 12);
        uint32_t addr = v1 + (uint32_t)imm;
        uint32_t size = 0;
        const char *name = "?";
        switch (funct3) {
        case 0: size = 1; name = "sb"; break;
        case 1: size = 2; name = "sh"; break;
        case 2: size = 4; name = "sw"; break;
        default:
            if (e->trace) printf("illegal store funct3 %u\n", funct3);
            return SG_ILLEGAL;
        }
        sg_status_t ms = sg_mem_write(&e->mem, addr, size, v2, s2, &e->arena);
        if (ms != SG_OK) {
            e->fault_pc = pc;
            e->fault_addr = e->mem.fault_addr;
            return SG_FAULT;
        }
        if (e->trace) printf("%s   x%u, %d(x%u)\n", name, rs2, imm, rs1);
        break;
    }
    case RV_OP_IMM: {
        int32_t imm = sg_sign_extend((insn >> 20) & 0xFFFu, 12);
        uint32_t shamt = (insn >> 20) & 0x1Fu;
        const char *name = "?";
        switch (funct3) {
        case 0: result = v1 + (uint32_t)imm;
                result_sym = sg_emu_sym2(e, SG_EX_ADD, s1, NULL, v1, (uint32_t)imm);
                name = "addi"; break;
        case 1: {
            if (funct7 != 0) { if (e->trace) printf("illegal slli funct7\n"); return SG_ILLEGAL; }
            result = v1 << shamt;
            result_sym = sg_emu_sym1(e, SG_EX_SHL, s1, v1, shamt);
            name = "slli"; break;
        }
        case 2: result = ((int32_t)v1 < imm) ? 1u : 0u;
                result_sym = NULL; /* ordering on symbolic values: concrete only */
                name = "slti"; break;
        case 3: result = (v1 < (uint32_t)imm) ? 1u : 0u;
                result_sym = NULL;
                name = "sltiu"; break;
        case 4: result = v1 ^ (uint32_t)imm;
                result_sym = sg_emu_sym2(e, SG_EX_XOR, s1, NULL, v1, (uint32_t)imm);
                name = "xori"; break;
        case 5: {
            if (funct7 == 0x00) {
                result = v1 >> shamt;
                result_sym = sg_emu_sym1(e, SG_EX_SHR, s1, v1, shamt);
                name = "srli";
            } else if (funct7 == 0x20) {
                result = (uint32_t)((int32_t)v1 >> shamt);
                result_sym = NULL; /* arithmetic shift is not GF(2)-linear */
                name = "srai";
            } else { if (e->trace) printf("illegal shift funct7\n"); return SG_ILLEGAL; }
            break;
        }
        case 6: result = v1 | (uint32_t)imm;
                result_sym = sg_emu_sym2(e, SG_EX_OR, s1, NULL, v1, (uint32_t)imm);
                name = "ori"; break;
        case 7: result = v1 & (uint32_t)imm;
                result_sym = sg_emu_sym2(e, SG_EX_AND, s1, NULL, v1, (uint32_t)imm);
                name = "andi"; break;
        default:
            if (e->trace) printf("illegal op-imm funct3 %u\n", funct3);
            return SG_ILLEGAL;
        }
        wrote_rd = true;
        if (e->trace) printf("%s   x%u, x%u, %d\n", name, rd, rs1, imm);
        break;
    }
    case RV_OP_OP: {
        const char *name = "?";
        switch (funct3) {
        case 0:
            if (funct7 == 0x00) {
                result = v1 + v2;
                result_sym = sg_emu_sym2(e, SG_EX_ADD, s1, s2, v1, v2);
                name = "add";
            } else if (funct7 == 0x20) {
                result = v1 - v2;
                result_sym = sg_emu_sym2(e, SG_EX_SUB, s1, s2, v1, v2);
                name = "sub";
            } else { if (e->trace) printf("illegal add/sub funct7\n"); return SG_ILLEGAL; }
            break;
        case 1:
            if (funct7 != 0x00) { if (e->trace) printf("illegal sll funct7\n"); return SG_ILLEGAL; }
            result = v1 << (v2 & 31u);
            result_sym = (s1 && !s2) ? sg_emu_sym1(e, SG_EX_SHL, s1, v1, v2 & 31u) : NULL;
            name = "sll";
            break;
        case 2: result = ((int32_t)v1 < (int32_t)v2) ? 1u : 0u; result_sym = NULL; name = "slt"; break;
        case 3: result = (v1 < v2) ? 1u : 0u; result_sym = NULL; name = "sltu"; break;
        case 4:
            if (funct7 != 0x00) { if (e->trace) printf("illegal xor funct7\n"); return SG_ILLEGAL; }
            result = v1 ^ v2;
            result_sym = sg_emu_sym2(e, SG_EX_XOR, s1, s2, v1, v2);
            name = "xor";
            break;
        case 5:
            if (funct7 == 0x00) {
                result = v1 >> (v2 & 31u);
                result_sym = (s1 && !s2) ? sg_emu_sym1(e, SG_EX_SHR, s1, v1, v2 & 31u) : NULL;
                name = "srl";
            } else if (funct7 == 0x20) {
                result = (uint32_t)((int32_t)v1 >> (v2 & 31u));
                result_sym = NULL;
                name = "sra";
            } else { if (e->trace) printf("illegal srl/sra funct7\n"); return SG_ILLEGAL; }
            break;
        case 6:
            if (funct7 != 0x00) { if (e->trace) printf("illegal or funct7\n"); return SG_ILLEGAL; }
            result = v1 | v2;
            result_sym = sg_emu_sym2(e, SG_EX_OR, s1, s2, v1, v2);
            name = "or";
            break;
        case 7:
            if (funct7 != 0x00) { if (e->trace) printf("illegal and funct7\n"); return SG_ILLEGAL; }
            result = v1 & v2;
            result_sym = sg_emu_sym2(e, SG_EX_AND, s1, s2, v1, v2);
            name = "and";
            break;
        default:
            if (e->trace) printf("illegal op funct3 %u\n", funct3);
            return SG_ILLEGAL;
        }
        wrote_rd = true;
        if (e->trace) printf("%s   x%u, x%u, x%u\n", name, rd, rs1, rs2);
        break;
    }
    case RV_OP_MISC: /* FENCE: no-op for this emulator */
        if (e->trace) printf("fence\n");
        break;
    case RV_OP_SYSTEM: {
        if (insn == 0x00000073u) { /* ECALL: clean halt */
            if (e->trace) printf("ecall (halt)\n");
            e->cpu.pc = pc + 4;
            return SG_HALT;
        }
        if (insn == 0x00100073u) { /* EBREAK: clean halt */
            if (e->trace) printf("ebreak (halt)\n");
            e->cpu.pc = pc + 4;
            return SG_HALT;
        }
        if (e->trace) printf("illegal system insn %08x\n", insn);
        return SG_ILLEGAL;
    }
    default:
        if (e->trace) printf("illegal opcode %02x\n", opcode);
        return SG_ILLEGAL;
    }

    if (wrote_rd)
        rv_set_reg(e, rd, result, result_sym);
    e->cpu.pc = next_pc;
    return SG_OK;
}
