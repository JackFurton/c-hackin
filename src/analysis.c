#include "analysis.h"

#include <stdlib.h>
#include <string.h>

#include "arm64.h"

#define ADRP_WINDOW 16 /* max instructions between adrp and its add/ldr/str */

static uint32_t read_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int is_code_sec(const struct section_64 *s)
{
    return (s->flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) != 0;
}

static int push_xref(macho_xref **list, size_t *n, size_t *cap,
                     uint64_t from, uint64_t to, xref_kind kind)
{
    if (*n == *cap) {
        size_t ncap = *cap ? *cap * 2 : 32;
        macho_xref *grown = realloc(*list, ncap * sizeof *grown);
        if (!grown)
            return -1;
        *list = grown;
        *cap = ncap;
    }
    (*list)[(*n)++] = (macho_xref){from, to, kind};
    return 0;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int cmp_xref(const void *a, const void *b)
{
    const macho_xref *x = a, *y = b;
    if (x->from != y->from)
        return x->from < y->from ? -1 : 1;
    if (x->to != y->to)
        return x->to < y->to ? -1 : 1;
    return (int)x->kind - (int)y->kind;
}

const char *xref_kind_name(xref_kind k)
{
    switch (k) {
    case XREF_CALL:   return "call";
    case XREF_BRANCH: return "branch";
    case XREF_DATA:   return "data";
    case XREF_READ:   return "read";
    case XREF_WRITE:  return "write";
    }
    return "unknown";
}

int macho_xrefs(const macho *m, int filter_target, uint64_t target_addr,
                macho_xref **out, size_t *count)
{
    *out = NULL;
    *count = 0;
    if (m->hdr->cputype != CPU_TYPE_ARM64)
        return 0;

    uint64_t *starts = NULL;
    size_t nstarts = 0;
    if (macho_function_starts(m, &starts, &nstarts) < 0)
        nstarts = 0;
    if (nstarts > 1)
        qsort(starts, nstarts, sizeof *starts, cmp_u64);

    macho_xref *list = NULL;
    size_t n = 0, cap = 0;

    for (int si = 1; si <= m->nsects; si++) {
        const struct section_64 *sec = m->sects[si];
        if (!is_code_sec(sec))
            continue;
        const uint8_t *code = macho_section_data(m, sec);
        if (!code || sec->size < 4)
            continue;

        uint64_t adrp_page[31] = {0};
        uint64_t adrp_step[31] = {0};
        uint32_t adrp_valid = 0;
        uint64_t step = 0;

        /* Advance function-start cursor to this section. */
        size_t fi = 0;
        while (fi < nstarts && starts[fi] < sec->addr)
            fi++;

        for (uint64_t off = 0; off + 4 <= sec->size; off += 4, step++) {
            uint64_t pc = sec->addr + off;
            while (fi < nstarts && starts[fi] < pc)
                fi++;
            if (fi < nstarts && starts[fi] == pc)
                adrp_valid = 0;

            arm64_insn in;
            if (arm64_decode(read_u32(code + off), pc, &in) < 0)
                continue;

            int have_ref = 0;
            uint64_t ref_to = 0;
            xref_kind ref_kind = XREF_DATA;

            if (in.flow == ARM64_FLOW_CALL && in.has_target) {
                have_ref = 1;
                ref_to = in.target;
                ref_kind = XREF_CALL;
            } else if ((in.flow == ARM64_FLOW_BRANCH || in.flow == ARM64_FLOW_COND) && in.has_target) {
                have_ref = 1;
                ref_to = in.target;
                ref_kind = XREF_BRANCH;
            } else if (in.ref_kind == ARM64_REF_ADR && in.has_target) {
                have_ref = 1;
                ref_to = in.target;
                ref_kind = XREF_DATA;
            } else if (in.ref_kind == ARM64_REF_LIT_LOAD && in.has_target) {
                have_ref = 1;
                ref_to = in.target;
                ref_kind = XREF_READ;
            } else if (in.ref_kind == ARM64_REF_ADD_IMM && in.ref_rn < 31 &&
                       (adrp_valid & (1u << in.ref_rn)) && step - adrp_step[in.ref_rn] <= ADRP_WINDOW) {
                have_ref = 1;
                ref_to = adrp_page[in.ref_rn] + in.ref_disp;
                ref_kind = XREF_DATA;
            } else if (in.ref_kind == ARM64_REF_MEM_UOFF && in.ref_rn < 31 &&
                       (adrp_valid & (1u << in.ref_rn)) && step - adrp_step[in.ref_rn] <= ADRP_WINDOW) {
                have_ref = 1;
                ref_to = adrp_page[in.ref_rn] + in.ref_disp;
                ref_kind = in.ref_store ? XREF_WRITE : XREF_READ;
            }

            if (have_ref && (!filter_target || ref_to == target_addr)) {
                if (push_xref(&list, &n, &cap, pc, ref_to, ref_kind) < 0) {
                    free(list);
                    free(starts);
                    return -1;
                }
            }

            /* Update tracked adrp pages. */
            if (in.ref_kind == ARM64_REF_ADRP && in.ref_rd < 31) {
                adrp_page[in.ref_rd] = in.target;
                adrp_step[in.ref_rd] = step;
                adrp_valid |= 1u << in.ref_rd;
            } else if (in.flow == ARM64_FLOW_CALL || in.flow == ARM64_FLOW_ICALL ||
                       in.flow == ARM64_FLOW_BRANCH || in.flow == ARM64_FLOW_INDIRECT ||
                       in.flow == ARM64_FLOW_RET || in.flow == ARM64_FLOW_TRAP) {
                adrp_valid = 0;
            } else if (in.dst_gpr >= 0 && in.dst_gpr < 31) {
                adrp_valid &= ~(1u << (unsigned)in.dst_gpr);
            }
        }
    }

    free(starts);
    if (n > 1)
        qsort(list, n, sizeof *list, cmp_xref);
    *out = list;
    *count = n;
    return 0;
}
