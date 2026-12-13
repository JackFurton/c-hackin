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

#endif
