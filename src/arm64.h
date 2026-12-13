#ifndef ARM64_H
#define ARM64_H

#include <stdint.h>

typedef enum {
    ARM64_FLOW_NEXT = 0, /* sequential instruction */
    ARM64_FLOW_CALL,     /* bl */
    ARM64_FLOW_BRANCH,   /* b */
    ARM64_FLOW_COND,     /* b.cc, cbz, cbnz, tbz, tbnz */
    ARM64_FLOW_RET,      /* ret, retaa, retab, eret */
    ARM64_FLOW_INDIRECT, /* br, braa, brab, braaz, brabz */
    ARM64_FLOW_ICALL,    /* blr, blraa, blrab, blraaz, blrabz */
    ARM64_FLOW_TRAP,     /* brk, hlt, udf */
} arm64_flow;

typedef enum {
    ARM64_REF_NONE = 0,
    ARM64_REF_ADRP,     /* adrp Xd, page */
    ARM64_REF_ADR,      /* adr  Xd, addr */
    ARM64_REF_ADD_IMM,  /* 64-bit add Xd, Xn, #imm */
    ARM64_REF_MEM_UOFF, /* ldr/str [Xn, #uoff] */
    ARM64_REF_LIT_LOAD, /* pc-relative literal ldr */
} arm64_ref_kind;

typedef struct {
    char           mnemonic[16];
    char           operands[96];
    char           comment[64]; /* llvm-objdump's trailing "; ..." note, e.g. "=1" after a mov */
    int            has_target;  /* operands end with an address worth symbolizing */
    uint64_t       target;
    arm64_flow     flow;        /* control-flow kind */
    arm64_ref_kind ref_kind;    /* address-forming instruction kind */
    uint8_t        ref_rd;      /* destination GPR (0..30, or 31 for none/sp) */
    uint8_t        ref_rn;      /* base GPR (0..30, or 31 for sp) */
    int            ref_store;   /* 1 if MEM_UOFF is a store, 0 if load */
    uint64_t       ref_disp;    /* unsigned displacement for ADD_IMM / MEM_UOFF */
    int8_t         dst_gpr;     /* GPR written (0..30), or -1 if none/unknown */
} arm64_insn;

/* Decodes one instruction at pc. Returns 0, or -1 for anything not handled yet,
   which comes back as ".word 0x...". Text follows llvm-objdump so the two diff. */
int arm64_decode(uint32_t word, uint64_t pc, arm64_insn *out);

#endif
