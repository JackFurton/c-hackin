#ifndef ANALYSIS_H
#define ANALYSIS_H

#include <stddef.h>
#include <stdint.h>

#include "macho.h"

typedef enum {
    XREF_CALL = 0, /* bl target */
    XREF_BRANCH,   /* b / b.cc / cbz / cbnz / tbz / tbnz target */
    XREF_DATA,     /* adr target, or adrp + add target */
    XREF_READ,     /* adrp + ldr, or pc-relative literal ldr */
    XREF_WRITE,    /* adrp + str */
} xref_kind;

typedef struct {
    uint64_t  from;
    uint64_t  to;
    xref_kind kind;
} macho_xref;

/* Scans executable arm64 sections for cross-references. If filter_target is
   nonzero, only xrefs with to == target_addr are returned. Sorted by `from`. */
int macho_xrefs(const macho *m, int filter_target, uint64_t target_addr,
                macho_xref **out, size_t *count);

const char *xref_kind_name(xref_kind k);

typedef enum {
    CFG_EDGE_FALLTHROUGH = 0,
    CFG_EDGE_UNCOND,
    CFG_EDGE_COND,
} cfg_edge_kind;

typedef struct {
    uint64_t      start;        /* inclusive */
    uint64_t      end;          /* exclusive */
    int           succ[2];      /* successor block index, or -1 if external */
    cfg_edge_kind succ_kind[2];
    uint64_t      succ_addr[2]; /* target address (used when succ[k] < 0) */
    int           nsucc;
    int           ends_ret;
    int           ends_indirect;
    int           ends_trap;
} cfg_block;

typedef struct {
    uint64_t   start;
    uint64_t   end;
    cfg_block *blocks;
    size_t     nblocks;
} macho_cfg;

/* Discovers function start addresses from LC_FUNCTION_STARTS, LC_MAIN, defined
   code symbols, exports trie entries, and direct bl targets. Sorted, unique. */
int macho_discover_funcs(const macho *m, uint64_t **out, size_t *count);

/* Recovers basic blocks and control-flow edges for [func_start, func_end). */
int  macho_build_cfg(const macho *m, uint64_t func_start, uint64_t func_end, macho_cfg *out);
void macho_cfg_free(macho_cfg *cfg);

#endif
