/* blobs.h — hand-built firmware blobs for the Sigil test suite.
 *
 * Each blob is a tiny program whose encodings were computed by hand from
 * the ISA (RV32I base / ARMv7-M Thumb) and then verified with the
 * emulator's --trace output before any test trusted them. A blob that
 * crashes does so by storing to 0xDEAD0000, which is unmapped, so the
 * fault is the crash signal. A blob that halts does so with ECALL/BKPT.
 *
 * Memory layout (both arches): flash at the base, RAM 64 KiB, input at
 * 0x80018000 (RISC-V) / 0x20008000 (ARM), stack top just past RAM.
 */
#ifndef SG_BLOBS_H
#define SG_BLOBS_H

#include <stdint.h>
#include <stddef.h>

/* --- RISC-V blob 1: magic bytes ---------------------------------- */
/* input[0..3] == "MAGI" (word 0x4947414D, little-endian) and
 * input[4] == 0x42, else halt. On success, store to 0xDEAD0000.
 * Input length 8. Crashing input starts {4D 41 47 49 42}. */
static const uint32_t sg_blob_riscv_magic[] = {
    0x80018537u, /* LUI  x10, 0x80018        ; input base */
    0x00052583u, /* LW   x11, 0(x10)         ; word0 */
    0x49474637u, /* LUI  x12, 0x49474 */
    0x14D60613u, /* ADDI x12, x12, 0x14D     ; x12 = 0x4947414D */
    0x00C59C63u, /* BNE  x11, x12, HALT */
    0x00454583u, /* LBU  x11, 4(x10)         ; input[4] */
    0x04200613u, /* ADDI x12, x0, 0x42 */
    0x00C59663u, /* BNE  x11, x12, HALT */
    0xDEAD06B7u, /* LUI  x13, 0xDEAD0 */
    0x0006A023u, /* SW   x0, 0(x13)          ; crash */
    0x00000073u, /* ECALL                    ; HALT */
};
#define SG_BLOB_RISCV_MAGIC_LEN (sizeof(sg_blob_riscv_magic))

/* --- RISC-V blob 2: CRC check ------------------------------------ */
/* Table-driven CRC32 of input[0..3] compared to a target C embedded
 * in the blob (patched at runtime: the two instructions at index 17/18
 * are LUI/ADDI for C). On match, store to 0xDEAD0000. The CRC table
 * (256 x 4 bytes) is embedded at flash offset 0x1000. Input length 4.
 * The image is built by sg_build_crc_blob() in the test program. */
static const uint32_t sg_blob_riscv_crc_code[] = {
    0x80018537u, /* LUI  x10, 0x80018        ; input base */
    0x800015B7u, /* LUI  x11, 0x80001        ; table base */
    0xFFF00613u, /* ADDI x12, x0, -1         ; crc = 0xFFFFFFFF */
    0x00000693u, /* ADDI x13, x0, 0          ; i = 0 */
    0x00054703u, /* LBU  x14, 0(x10)         ; LOOP: input[i] */
    0x00150513u, /* ADDI x10, x10, 1 */
    0x00E647B3u, /* XOR  x15, x12, x14 */
    0x0FF7F793u, /* ANDI x15, x15, 0xFF */
    0x00279793u, /* SLLI x15, x15, 2 */
    0x00F587B3u, /* ADD  x15, x11, x15 */
    0x0007A803u, /* LW   x16, 0(x15)         ; table[index] */
    0x00865613u, /* SRLI x12, x12, 8 */
    0x01064633u, /* XOR  x12, x12, x16 */
    0x00168693u, /* ADDI x13, x13, 1 */
    0xFFC68713u, /* ADDI x14, x13, -4 */
    0xFC071AE3u, /* BNE  x14, x0, LOOP */
    0xFFF64613u, /* XORI x12, x12, -1        ; crc ^= 0xFFFFFFFF */
    0x00000000u, /* LUI  x14, C_hi          ; PATCHED */
    0x00000000u, /* ADDI x14, x14, C_lo     ; PATCHED */
    0x00E61663u, /* BNE  x12, x14, HALT */
    0xDEAD07B7u, /* LUI  x15, 0xDEAD0 */
    0x0007A023u, /* SW   x0, 0(x15)          ; crash */
    0x00000073u, /* ECALL                    ; HALT */
};
#define SG_BLOB_RISCV_CRC_CODE_LEN (sizeof(sg_blob_riscv_crc_code))
#define SG_BLOB_RISCV_CRC_TABLE_OFF 0x1000u

/* --- RISC-V blob 3: deep chain ----------------------------------- */
/* Three nested 4-byte word checks (0x4D414749 / 0x43484543 /
 * 0x4B434148) plus input[12] == 0x42. All must pass to reach the store
 * to 0xDEAD0000. Input length 16. Crashing input:
 * {49 47 41 4D 43 45 48 43 48 41 43 4B 42 ...}. Mutation alone cannot
 * find it (four independent exact values); the solver must. */
static const uint32_t sg_blob_riscv_deep[] = {
    0x80018537u, /* LUI  x10, 0x80018 */
    0x00052583u, /* LW   x11, 0(x10)         ; word0 */
    0x4D414637u, /* LUI  x12, 0x4D414 */
    0x74960613u, /* ADDI x12, x12, 0x749     ; 0x4D414749 */
    0x02C59C63u, /* BNE  x11, x12, HALT */
    0x00452583u, /* LW   x11, 4(x10)         ; word1 */
    0x43484637u, /* LUI  x12, 0x43484 */
    0x54360613u, /* ADDI x12, x12, 0x543     ; 0x43484543 */
    0x02C59463u, /* BNE  x11, x12, HALT */
    0x00852583u, /* LW   x11, 8(x10)         ; word2 */
    0x4B434637u, /* LUI  x12, 0x4B434 */
    0x14860613u, /* ADDI x12, x12, 0x148     ; 0x4B434148 */
    0x00C59C63u, /* BNE  x11, x12, HALT */
    0x00C54583u, /* LBU  x11, 12(x10)        ; input[12] */
    0x04200613u, /* ADDI x12, x0, 0x42 */
    0x00C59663u, /* BNE  x11, x12, HALT */
    0xDEAD06B7u, /* LUI  x13, 0xDEAD0 */
    0x0006A023u, /* SW   x0, 0(x13)          ; crash */
    0x00000073u, /* ECALL                    ; HALT */
};
#define SG_BLOB_RISCV_DEEP_LEN (sizeof(sg_blob_riscv_deep))

/* --- RISC-V blob 4: coverage ------------------------------------- */
/* Four independent single-byte checks (input[0]=='A', [1]=='B',
 * [2]=='C', [3]=='D'), each guarding a distinct RAM store. No crash:
 * the point is the coverage bitmap. Input length 4. */
static const uint32_t sg_blob_riscv_cover[] = {
    0x80018537u, /* LUI  x10, 0x80018        ; input base */
    0x800105B7u, /* LUI  x11, 0x80010        ; RAM base */
    0x00054603u, /* LBU  x12, 0(x10) */
    0x04100693u, /* ADDI x13, x0, 0x41       ; 'A' */
    0x00D61463u, /* BNE  x12, x13, NEXT1 */
    0x0005A023u, /* SW   x0, 0(x11)          ; block A */
    0x00154603u, /* LBU  x12, 1(x10)         ; NEXT1 */
    0x04200693u, /* ADDI x13, x0, 0x42       ; 'B' */
    0x00D61463u, /* BNE  x12, x13, NEXT2 */
    0x0005A223u, /* SW   x0, 4(x11)          ; block B */
    0x00254603u, /* LBU  x12, 2(x10)         ; NEXT2 */
    0x04300693u, /* ADDI x13, x0, 0x43       ; 'C' */
    0x00D61463u, /* BNE  x12, x13, NEXT3 */
    0x0005A423u, /* SW   x0, 8(x11)          ; block C */
    0x00354603u, /* LBU  x12, 3(x10)         ; NEXT3 */
    0x04400693u, /* ADDI x13, x0, 0x44       ; 'D' */
    0x00D61463u, /* BNE  x12, x13, HALT */
    0x0005A623u, /* SW   x0, 12(x11)         ; block D */
    0x00000073u, /* ECALL                    ; HALT */
};
#define SG_BLOB_RISCV_COVER_LEN (sizeof(sg_blob_riscv_cover))

/* --- ARM blob: magic bytes (Thumb) ------------------------------- */
/* input[0..4] == "MAGI" + 0x42, else BKPT. On success, store to
 * 0xDEAD0000. Input length 8. Crashing input starts
 * {4D 41 47 49 42}. Literals: 0x20008000 at 0x28, 0xDEAD0000 at 0x2C. */
static const uint16_t sg_blob_arm_magic[] = {
    0x4809u, /* LDR  r0, [pc, #0x24]   ; 0x20008000 */
    0x7801u, /* LDRB r1, [r0, #0] */
    0x294Du, /* CMP  r1, #0x4D         ; 'M' */
    0xD10Du, /* BNE  HALT */
    0x7841u, /* LDRB r1, [r0, #1] */
    0x2941u, /* CMP  r1, #0x41         ; 'A' */
    0xD10Au, /* BNE  HALT */
    0x7881u, /* LDRB r1, [r0, #2] */
    0x2947u, /* CMP  r1, #0x47         ; 'G' */
    0xD107u, /* BNE  HALT */
    0x78C1u, /* LDRB r1, [r0, #3] */
    0x2949u, /* CMP  r1, #0x49         ; 'I' */
    0xD104u, /* BNE  HALT */
    0x7901u, /* LDRB r1, [r0, #4] */
    0x2942u, /* CMP  r1, #0x42 */
    0xD101u, /* BNE  HALT */
    0x4A02u, /* LDR  r2, [pc, #0x08]   ; 0xDEAD0000 */
    0x6011u, /* STR  r1, [r2, #0]      ; crash */
    0xBE00u, /* BKPT                   ; HALT */
    0xBF00u, /* NOP (padding) */
};
static const uint32_t sg_blob_arm_magic_literals[] = {
    0x20008000u, /* at 0x28 */
    0xDEAD0000u, /* at 0x2C */
};
#define SG_BLOB_ARM_MAGIC_LEN \
    (sizeof(sg_blob_arm_magic) + sizeof(sg_blob_arm_magic_literals))

#endif /* SG_BLOBS_H */
