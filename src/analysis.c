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

static int push_u64(uint64_t **list, size_t *n, size_t *cap, uint64_t v)
{
    if (*n == *cap) {
        size_t ncap = *cap ? *cap * 2 : 64;
        uint64_t *grown = realloc(*list, ncap * sizeof *grown);
        if (!grown)
            return -1;
        *list = grown;
        *cap = ncap;
    }
    (*list)[(*n)++] = v;
    return 0;
}

static int is_func_code_sec(const struct section_64 *s)
{
    return s && is_code_sec(s) && (s->flags & SECTION_TYPE) != S_SYMBOL_STUBS;
}

int macho_discover_funcs(const macho *m, uint64_t **out, size_t *count)
{
    *out = NULL;
    *count = 0;

    uint64_t *list = NULL;
    size_t n = 0, cap = 0;

    uint64_t *starts = NULL;
    size_t nstarts = 0;
    if (macho_function_starts(m, &starts, &nstarts) == 0) {
        for (size_t i = 0; i < nstarts; i++)
            if (is_func_code_sec(macho_section_at_vm(m, starts[i])))
                if (push_u64(&list, &n, &cap, starts[i]) < 0) {
                    free(starts);
                    free(list);
                    return -1;
                }
        free(starts);
    }

    uint64_t entry;
    if (m->has_entry && macho_off_to_vm(m, m->entryoff, &entry) == 0 &&
        is_func_code_sec(macho_section_at_vm(m, entry))) {
        if (push_u64(&list, &n, &cap, entry) < 0) {
            free(list);
            return -1;
        }
    }

    for (size_t i = 0; i < m->nsorted; i++) {
        if ((m->syms[i].type & N_TYPE) != N_SECT)
            continue;
        if (is_func_code_sec(macho_section_at_vm(m, m->syms[i].addr))) {
            if (push_u64(&list, &n, &cap, m->syms[i].addr) < 0) {
                free(list);
                return -1;
            }
        }
    }

    macho_export *exps = NULL;
    size_t nexps = 0;
    if (macho_exports(m, &exps, &nexps) == 0) {
        for (size_t i = 0; i < nexps; i++) {
            if (exps[i].flags & EXPORT_SYMBOL_FLAGS_REEXPORT)
                continue;
            if ((exps[i].flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE)
                continue;
            if (is_func_code_sec(macho_section_at_vm(m, exps[i].addr))) {
                if (push_u64(&list, &n, &cap, exps[i].addr) < 0) {
                    macho_exports_free(exps, nexps);
                    free(list);
                    return -1;
                }
            }
        }
        macho_exports_free(exps, nexps);
    }

    if (m->hdr->cputype == CPU_TYPE_ARM64) {
        for (int si = 1; si <= m->nsects; si++) {
            const struct section_64 *sec = m->sects[si];
            if (!is_code_sec(sec))
                continue;
            const uint8_t *code = macho_section_data(m, sec);
            if (!code || sec->size < 4)
                continue;
            for (uint64_t off = 0; off + 4 <= sec->size; off += 4) {
                uint64_t pc = sec->addr + off;
                arm64_insn in;
                if (arm64_decode(read_u32(code + off), pc, &in) < 0)
                    continue;
                if (in.flow == ARM64_FLOW_CALL && in.has_target &&
                    (in.target & 3u) == 0 && is_func_code_sec(macho_section_at_vm(m, in.target))) {
                    if (push_u64(&list, &n, &cap, in.target) < 0) {
                        free(list);
                        return -1;
                    }
                }
            }
        }
    }

    if (n > 1) {
        qsort(list, n, sizeof *list, cmp_u64);
        size_t uniq = 0;
        for (size_t i = 0; i < n; i++)
            if (!uniq || list[uniq - 1] != list[i])
                list[uniq++] = list[i];
        n = uniq;
    }
    *out = list;
    *count = n;
    return 0;
}

static int find_block_at(const cfg_block *blocks, size_t n, uint64_t addr)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (blocks[mid].start < addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < n && blocks[lo].start == addr ? (int)lo : -1;
}

void macho_cfg_free(macho_cfg *cfg)
{
    free(cfg->blocks);
    cfg->blocks = NULL;
    cfg->nblocks = 0;
}

int macho_build_cfg(const macho *m, uint64_t func_start, uint64_t func_end, macho_cfg *out)
{
    memset(out, 0, sizeof *out);
    if (m->hdr->cputype != CPU_TYPE_ARM64 || func_end <= func_start)
        return -1;

    uint64_t avail;
    const uint8_t *code = macho_vm_bytes(m, func_start, &avail);
    if (!code || avail < 4)
        return -1;
    uint64_t span = func_end - func_start;
    if (span > avail)
        span = avail;
    span &= ~3ull;
    if (span < 4)
        return -1;
    func_end = func_start + span;

    /* Pass 1: collect basic block leaders (entry, branch targets, instructions after branches). */
    uint64_t *leaders = NULL;
    size_t nlead = 0, cap = 0;
    if (push_u64(&leaders, &nlead, &cap, func_start) < 0)
        return -1;

    for (uint64_t off = 0; off + 4 <= span; off += 4) {
        uint64_t pc = func_start + off;
        arm64_insn in;
        arm64_decode(read_u32(code + off), pc, &in);
        if (in.flow == ARM64_FLOW_COND || in.flow == ARM64_FLOW_BRANCH) {
            if (in.has_target && in.target >= func_start && in.target < func_end &&
                ((in.target - func_start) & 3u) == 0) {
                if (push_u64(&leaders, &nlead, &cap, in.target) < 0) {
                    free(leaders);
                    return -1;
                }
            }
            if (pc + 4 < func_end && push_u64(&leaders, &nlead, &cap, pc + 4) < 0) {
                free(leaders);
                return -1;
            }
        } else if (in.flow == ARM64_FLOW_RET || in.flow == ARM64_FLOW_INDIRECT ||
                   in.flow == ARM64_FLOW_TRAP) {
            if (pc + 4 < func_end && push_u64(&leaders, &nlead, &cap, pc + 4) < 0) {
                free(leaders);
                return -1;
            }
        }
    }

    qsort(leaders, nlead, sizeof *leaders, cmp_u64);
    size_t nb = 0;
    for (size_t i = 0; i < nlead; i++)
        if (!nb || leaders[nb - 1] != leaders[i])
            leaders[nb++] = leaders[i];

    cfg_block *blocks = calloc(nb, sizeof *blocks);
    if (!blocks) {
        free(leaders);
        return -1;
    }
    for (size_t i = 0; i < nb; i++) {
        blocks[i].start = leaders[i];
        blocks[i].end = (i + 1 < nb) ? leaders[i + 1] : func_end;
        blocks[i].succ[0] = blocks[i].succ[1] = -1;
    }
    free(leaders);

    /* Pass 2: connect outgoing edges from each block's terminating instruction. */
    for (size_t i = 0; i < nb; i++) {
        uint64_t last_pc = blocks[i].end - 4;
        arm64_insn in;
        arm64_decode(read_u32(code + (last_pc - func_start)), last_pc, &in);

        switch (in.flow) {
        case ARM64_FLOW_COND:
            if (in.has_target) {
                blocks[i].succ[blocks[i].nsucc] = find_block_at(blocks, nb, in.target);
                blocks[i].succ_kind[blocks[i].nsucc] = CFG_EDGE_COND;
                blocks[i].succ_addr[blocks[i].nsucc] = in.target;
                blocks[i].nsucc++;
            }
            if (i + 1 < nb) {
                blocks[i].succ[blocks[i].nsucc] = (int)(i + 1);
                blocks[i].succ_kind[blocks[i].nsucc] = CFG_EDGE_FALLTHROUGH;
                blocks[i].succ_addr[blocks[i].nsucc] = blocks[i + 1].start;
                blocks[i].nsucc++;
            }
            break;
        case ARM64_FLOW_BRANCH:
            if (in.has_target) {
                blocks[i].succ[0] = find_block_at(blocks, nb, in.target);
                blocks[i].succ_kind[0] = CFG_EDGE_UNCOND;
                blocks[i].succ_addr[0] = in.target;
                blocks[i].nsucc = 1;
            }
            break;
        case ARM64_FLOW_RET:
            blocks[i].ends_ret = 1;
            break;
        case ARM64_FLOW_INDIRECT:
            blocks[i].ends_indirect = 1;
            break;
        case ARM64_FLOW_TRAP:
            blocks[i].ends_trap = 1;
            break;
        default:
            if (i + 1 < nb) {
                blocks[i].succ[0] = (int)(i + 1);
                blocks[i].succ_kind[0] = CFG_EDGE_FALLTHROUGH;
                blocks[i].succ_addr[0] = blocks[i + 1].start;
                blocks[i].nsucc = 1;
            }
            break;
        }
    }

    out->start = func_start;
    out->end = func_end;
    out->blocks = blocks;
    out->nblocks = nb;
    return 0;
}
