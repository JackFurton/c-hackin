#include "macho.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__aarch64__) || defined(__arm64__)
#define HOST_CPUTYPE CPU_TYPE_ARM64
#else
#define HOST_CPUTYPE CPU_TYPE_X86_64
#endif

static int fail(macho *m, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(m->err, sizeof m->err, fmt, ap);
    va_end(ap);
    return -1;
}

/* The fat header is big-endian on every host, so assemble it a byte at a time. */
static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static uint64_t be64(const uint8_t *p)
{
    return (uint64_t)be32(p) << 32 | be32(p + 4);
}

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)p[0] | (uint16_t)p[1] << 8;
}

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t le64(const uint8_t *p)
{
    return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32;
}

/* Every read of file data goes through a bounds check: binaries are hostile input. */
const void *macho_at(const macho *m, uint64_t off, uint64_t len)
{
    if (off > m->size || len > m->size - off)
        return NULL;
    return m->base + off;
}

const char *macho_arch_name(int32_t cputype, int32_t cpusubtype)
{
    uint32_t sub = (uint32_t)cpusubtype & ~CPU_SUBTYPE_MASK;
    switch (cputype) {
    case CPU_TYPE_ARM64:  return sub == CPU_SUBTYPE_ARM64E ? "arm64e" : "arm64";
    case CPU_TYPE_X86_64: return sub == CPU_SUBTYPE_X86_64_H ? "x86_64h" : "x86_64";
    case CPU_TYPE_ARM:    return "arm";
    case CPU_TYPE_X86:    return "i386";
    }
    return "unknown";
}

const char *macho_lc_str(const struct load_command *lc, uint32_t off)
{
    if (off < sizeof *lc || off >= lc->cmdsize)
        return "<bad offset>";
    const char *s = (const char *)lc + off;
    return memchr(s, 0, lc->cmdsize - off) ? s : "<unterminated>";
}

/*
 * fat_header  { magic, nfat_arch }                                     8 bytes
 * fat_arch    { cputype, cpusubtype, offset, size, align }            20 bytes
 * fat_arch_64 { cputype, cpusubtype, offset64, size64, align, pad }   32 bytes
 */
static int pick_slice(macho *m, const char *want)
{
    const uint8_t *f = m->file;
    uint32_t magic = be32(f);

    if (magic != FAT_MAGIC && magic != FAT_MAGIC_64) {
        m->base = f;
        m->size = m->file_size;
        return 0;
    }
    if (m->file_size < 8)
        return fail(m, "truncated fat header");

    uint32_t n = be32(f + 4);
    /* Java .class files also start with 0xcafebabe; there this word is the class version (45+). */
    if (n == 0 || n > MACHO_MAX_SLICES)
        return fail(m, "fat magic but nfat_arch=%u, probably not a Mach-O", n);
    size_t entsz = magic == FAT_MAGIC_64 ? 32 : 20;
    if (8 + n * entsz > m->file_size)
        return fail(m, "truncated fat arch table");

    int pick = -1;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *a = f + 8 + i * entsz;
        macho_slice *s = &m->slices[i];
        s->cputype = (int32_t)be32(a);
        s->cpusubtype = (int32_t)be32(a + 4);
        s->offset = magic == FAT_MAGIC_64 ? be64(a + 8) : be32(a + 8);
        s->size = magic == FAT_MAGIC_64 ? be64(a + 16) : be32(a + 12);
        if (s->offset > m->file_size || s->size > m->file_size - s->offset)
            return fail(m, "fat slice %u lies outside the file", i);
        if (pick < 0 && (want ? strcmp(want, macho_arch_name(s->cputype, s->cpusubtype)) == 0
                              : s->cputype == HOST_CPUTYPE))
            pick = (int)i;
    }
    m->nslices = (int)n;
    if (pick < 0) {
        if (want)
            return fail(m, "no %s slice in this fat file", want);
        pick = 0;
    }
    m->slice = pick;
    m->base = f + m->slices[pick].offset;
    m->size = m->slices[pick].size;
    return 0;
}

static int parse_header(macho *m, const char *want)
{
    const struct mach_header_64 *h = macho_at(m, 0, sizeof *h);
    if (!h)
        return fail(m, "too small for a Mach-O header");
    switch (h->magic) {
    case MH_MAGIC_64: break;
    case MH_MAGIC:    return fail(m, "32-bit Mach-O, only 64-bit is supported");
    case MH_CIGAM:
    case MH_CIGAM_64: return fail(m, "byte-swapped Mach-O, not supported");
    default:          return fail(m, "not a Mach-O file (magic 0x%08x)", h->magic);
    }
    const char *arch = macho_arch_name(h->cputype, h->cpusubtype);
    if (want && !m->nslices && strcmp(want, arch) != 0)
        return fail(m, "file is %s, not %s", arch, want);
    m->hdr = h;
    return 0;
}

#define NEED(type)                                                                   \
    do {                                                                             \
        if (lc->cmdsize < sizeof(type))                                              \
            return fail(m, "%s is too small (%u bytes)", #type, lc->cmdsize);       \
    } while (0)

static int index_load_command(macho *m, const struct load_command *lc)
{
    switch (lc->cmd) {
    case LC_SEGMENT_64: {
        NEED(struct segment_command_64);
        const struct segment_command_64 *seg = (const void *)lc;
        if (seg->nsects > (lc->cmdsize - sizeof *seg) / sizeof(struct section_64))
            return fail(m, "segment %.16s claims %u sections, cmdsize only fits fewer",
                        seg->segname, seg->nsects);
        if (seg->fileoff > m->size || seg->filesize > m->size - seg->fileoff)
            return fail(m, "segment %.16s extends past end of file", seg->segname);
        if (m->nsegs == MACHO_MAX_SEGS)
            return fail(m, "more than %d segments", MACHO_MAX_SEGS);
        m->segs[m->nsegs++] = seg;
        if (strncmp(seg->segname, "__TEXT", sizeof seg->segname) == 0)
            m->text = seg;
        const struct section_64 *sec = (const void *)(seg + 1);
        for (uint32_t j = 0; j < seg->nsects; j++) {
            if (m->nsects == 255)
                return fail(m, "more than 255 sections");
            m->sects[++m->nsects] = &sec[j];
        }
        return 0;
    }
    case LC_SYMTAB: {
        NEED(struct symtab_command);
        const struct symtab_command *st = (const void *)lc;
        m->nlist = macho_at(m, st->symoff, (uint64_t)st->nsyms * sizeof(struct nlist_64));
        m->strtab = macho_at(m, st->stroff, st->strsize);
        if (!m->nlist || !m->strtab)
            return fail(m, "symbol or string table extends past end of file");
        m->nsyms = st->nsyms;
        m->strsize = st->strsize;
        return 0;
    }
    /* Order matters: an import's library ordinal is its dylib's position in this list. */
    case LC_LOAD_DYLIB:
    case LC_LOAD_WEAK_DYLIB:
    case LC_REEXPORT_DYLIB:
    case LC_LAZY_LOAD_DYLIB:
    case LC_LOAD_UPWARD_DYLIB: {
        NEED(struct dylib_command);
        const struct dylib_command *d = (const void *)lc;
        if (m->ndylibs == MACHO_MAX_DYLIBS)
            return fail(m, "more than %d dylibs", MACHO_MAX_DYLIBS);
        macho_dylib *dl = &m->dylibs[++m->ndylibs];
        dl->name = macho_lc_str(lc, d->dylib.name);
        dl->cmd = lc->cmd;
        dl->current_version = d->dylib.current_version;
        dl->compat_version = d->dylib.compatibility_version;
        return 0;
    }
    case LC_MAIN:
        NEED(struct entry_point_command);
        m->has_entry = 1;
        m->entryoff = ((const struct entry_point_command *)(const void *)lc)->entryoff;
        return 0;
    case LC_FUNCTION_STARTS: {
        NEED(struct linkedit_data_command);
        const struct linkedit_data_command *ld = (const void *)lc;
        if (!macho_at(m, ld->dataoff, ld->datasize))
            return fail(m, "LC_FUNCTION_STARTS data extends past end of file");
        m->function_starts = ld;
        return 0;
    }
    case LC_DYLD_CHAINED_FIXUPS: {
        NEED(struct linkedit_data_command);
        const struct linkedit_data_command *ld = (const void *)lc;
        if (!macho_at(m, ld->dataoff, ld->datasize))
            return fail(m, "LC_DYLD_CHAINED_FIXUPS data extends past end of file");
        m->chained_fixups = ld;
        return 0;
    }
    case LC_DYLD_EXPORTS_TRIE: {
        NEED(struct linkedit_data_command);
        const struct linkedit_data_command *ld = (const void *)lc;
        if (!macho_at(m, ld->dataoff, ld->datasize))
            return fail(m, "LC_DYLD_EXPORTS_TRIE data extends past end of file");
        m->exports_off = ld->dataoff;
        m->exports_size = ld->datasize;
        return 0;
    }
    case LC_DYLD_INFO:
    case LC_DYLD_INFO_ONLY: {
        NEED(struct dyld_info_command);
        const struct dyld_info_command *di = (const void *)lc;
        if (di->export_size && !m->exports_size) {
            if (!macho_at(m, di->export_off, di->export_size))
                return fail(m, "LC_DYLD_INFO export trie extends past end of file");
            m->exports_off = di->export_off;
            m->exports_size = di->export_size;
        }
        return 0;
    }
    }
    return 0;
}

static int parse_load_commands(macho *m)
{
    const struct mach_header_64 *h = m->hdr;
    uint64_t off = sizeof *h;
    uint64_t end = off + h->sizeofcmds;

    if (end > m->size)
        return fail(m, "load commands extend past end of file");
    if (h->ncmds > h->sizeofcmds / sizeof(struct load_command))
        return fail(m, "ncmds=%u cannot fit in sizeofcmds=%u", h->ncmds, h->sizeofcmds);
    m->lcs = calloc(h->ncmds ? h->ncmds : 1, sizeof *m->lcs);
    if (!m->lcs)
        return fail(m, "out of memory");

    for (uint32_t i = 0; i < h->ncmds; i++) {
        if (end - off < sizeof(struct load_command))
            return fail(m, "load command %u starts past sizeofcmds", i);
        const struct load_command *lc = (const void *)(m->base + off);
        /* dyld rejects 64-bit load commands whose size isn't a multiple of 8 */
        if (lc->cmdsize < sizeof *lc || lc->cmdsize > end - off || lc->cmdsize % 8)
            return fail(m, "load command %u has bad cmdsize %u", i, lc->cmdsize);
        m->lcs[m->nlcs++] = lc;
        if (index_load_command(m, lc) < 0)
            return -1;
        off += lc->cmdsize;
    }
    return 0;
}

static const char *strtab_name(const macho *m, uint32_t strx)
{
    if (strx >= m->strsize)
        return "<bad strx>";
    const char *s = m->strtab + strx;
    return memchr(s, 0, m->strsize - strx) ? s : "<unterminated>";
}

static int cmp_sym(const void *a, const void *b)
{
    const macho_sym *x = a, *y = b;
    if (x->addr != y->addr)
        return x->addr < y->addr ? -1 : 1;
    return strcmp(x->name, y->name);
}

static int build_symbols(macho *m)
{
    if (!m->nsyms)
        return 0;
    m->syms = malloc(m->nsyms * sizeof *m->syms);
    if (!m->syms)
        return fail(m, "out of memory");
    for (uint32_t i = 0; i < m->nsyms; i++) {
        struct nlist_64 n; /* symoff is file-controlled and need not be 8-aligned */
        memcpy(&n, m->nlist + i * sizeof n, sizeof n);
        if (n.n_type & N_STAB)
            continue;
        macho_sym *s = &m->syms[m->nsorted++];
        s->name = strtab_name(m, n.n_strx);
        s->addr = n.n_value;
        s->type = n.n_type;
        s->sect = n.n_sect;
        s->desc = n.n_desc;
    }
    qsort(m->syms, m->nsorted, sizeof *m->syms, cmp_sym);
    return 0;
}

/* Hostile fat offsets can leave the image misaligned for our struct casts; copy it rather than reject it. */
static int align_image(macho *m)
{
    if (((uintptr_t)m->base & 7) == 0)
        return 0;
    uint8_t *copy = malloc(m->size ? m->size : 1);
    if (!copy)
        return fail(m, "out of memory");
    memcpy(copy, m->base, m->size);
    m->owned = copy;
    m->base = copy;
    return 0;
}

static int parse(macho *m, const char *arch)
{
    if (pick_slice(m, arch) < 0 || align_image(m) < 0 || parse_header(m, arch) < 0 ||
        parse_load_commands(m) < 0 || build_symbols(m) < 0) {
        macho_close(m);
        return -1;
    }
    return 0;
}

int macho_open(macho *m, const char *path, const char *arch)
{
    memset(m, 0, sizeof *m);
    m->path = path;

    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return fail(m, "%s: %s", path, strerror(errno));
    struct stat st;
    if (fstat(fd, &st) < 0) {
        int e = errno;
        close(fd);
        return fail(m, "%s: %s", path, strerror(e));
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 4) {
        close(fd);
        return fail(m, "%s: not a regular file big enough to be a binary", path);
    }
    void *p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return fail(m, "%s: mmap: %s", path, strerror(errno));
    m->file = p;
    m->file_size = (size_t)st.st_size;
    m->mapped = 1;
    return parse(m, arch);
}

int macho_open_mem(macho *m, const uint8_t *data, size_t size, const char *arch)
{
    memset(m, 0, sizeof *m);
    m->path = "<memory>";
    if (size < 4)
        return fail(m, "too small to be a binary");
    m->file = data;
    m->file_size = size;
    return parse(m, arch);
}

void macho_close(macho *m)
{
    if (m->mapped)
        munmap((void *)m->file, m->file_size);
    free(m->owned);
    free(m->lcs);
    free(m->syms);
    m->file = NULL;
    m->mapped = 0;
    m->owned = NULL;
    m->lcs = NULL;
    m->syms = NULL;
}

const uint8_t *macho_vm_bytes(const macho *m, uint64_t addr, uint64_t *avail)
{
    for (int i = 0; i < m->nsegs; i++) {
        const struct segment_command_64 *s = m->segs[i];
        if (addr >= s->vmaddr && addr - s->vmaddr < s->filesize) {
            uint64_t delta = addr - s->vmaddr;
            *avail = s->filesize - delta;
            return m->base + s->fileoff + delta;
        }
    }
    *avail = 0;
    return NULL;
}

int macho_off_to_vm(const macho *m, uint64_t off, uint64_t *addr)
{
    for (int i = 0; i < m->nsegs; i++) {
        const struct segment_command_64 *s = m->segs[i];
        if (off >= s->fileoff && off - s->fileoff < s->filesize) {
            *addr = s->vmaddr + (off - s->fileoff);
            return 0;
        }
    }
    return -1;
}

const struct section_64 *macho_section_at_vm(const macho *m, uint64_t addr)
{
    for (int i = 1; i <= m->nsects; i++) {
        const struct section_64 *s = m->sects[i];
        if (addr >= s->addr && addr - s->addr < s->size)
            return s;
    }
    return NULL;
}

const struct section_64 *macho_section_named(const macho *m, const char *seg, const char *sect)
{
    for (int i = 1; i <= m->nsects; i++) {
        const struct section_64 *s = m->sects[i];
        if (strncmp(s->segname, seg, sizeof s->segname) == 0 &&
            strncmp(s->sectname, sect, sizeof s->sectname) == 0)
            return s;
    }
    return NULL;
}

const uint8_t *macho_section_data(const macho *m, const struct section_64 *s)
{
    switch (s->flags & SECTION_TYPE) {
    case S_ZEROFILL:
    case S_GB_ZEROFILL:
    case S_THREAD_LOCAL_ZEROFILL:
        return NULL;
    }
    return macho_at(m, s->offset, s->size);
}

/* Several symbols can share an address; prefer the exported one. */
const macho_sym *macho_sym_at(const macho *m, uint64_t addr)
{
    size_t lo = 0, hi = m->nsorted;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (m->syms[mid].addr < addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    const macho_sym *best = NULL;
    for (size_t i = lo; i < m->nsorted && m->syms[i].addr == addr; i++) {
        const macho_sym *s = &m->syms[i];
        if ((s->type & N_TYPE) != N_SECT)
            continue;
        if (!best || ((s->type & N_EXT) && !(best->type & N_EXT)))
            best = s;
    }
    return best;
}

const macho_sym *macho_sym_named(const macho *m, const char *name)
{
    for (size_t i = 0; i < m->nsorted; i++)
        if (strcmp(m->syms[i].name, name) == 0)
            return &m->syms[i];
    return NULL;
}

static int uleb128(const uint8_t **pp, const uint8_t *end, uint64_t *out)
{
    uint64_t v = 0;
    unsigned shift = 0;
    for (const uint8_t *p = *pp; p < end;) {
        uint8_t b = *p++;
        if (shift > 63 || (shift == 63 && (b & 0x7e)))
            return -1;
        v |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) {
            *pp = p;
            *out = v;
            return 0;
        }
        shift += 7;
    }
    return -1;
}

/*
 * LC_FUNCTION_STARTS is a run of ULEB128 deltas: the first is relative to the
 * start of __TEXT, each later one to the previous function. The linker emits
 * it so tools can unwind and symbolicate, and `strip` leaves it in place.
 */
int macho_function_starts(const macho *m, uint64_t **out, size_t *count)
{
    *out = NULL;
    *count = 0;
    if (!m->function_starts || !m->text)
        return 0;

    const uint8_t *p = m->base + m->function_starts->dataoff;
    const uint8_t *end = p + m->function_starts->datasize;
    uint64_t addr = m->text->vmaddr;
    size_t cap = 0;

    while (p < end) {
        uint64_t delta;
        if (uleb128(&p, end, &delta) < 0) {
            free(*out);
            *out = NULL;
            *count = 0;
            return -1;
        }
        if (delta == 0) /* zero padding up to pointer alignment */
            break;
        addr += delta;
        if (*count == cap) {
            cap = cap ? cap * 2 : 64;
            uint64_t *grown = realloc(*out, cap * sizeof **out);
            if (!grown) {
                free(*out);
                *out = NULL;
                *count = 0;
                return -1;
            }
            *out = grown;
        }
        (*out)[(*count)++] = addr;
    }
    return 0;
}

typedef struct {
    const char *name;
    int32_t     lib_ordinal;
    int64_t     addend;
    int         weak;
} chained_import;

static int read_chained_import(const uint8_t *imps, uint32_t fmt, uint32_t idx,
                               const char *syms, size_t syms_len, chained_import *out)
{
    uint32_t name_off;
    switch (fmt) {
    case DYLD_CHAINED_IMPORT: {
        uint32_t w = le32(imps + (size_t)idx * 4);
        out->lib_ordinal = (int8_t)(w & 0xffu);
        out->weak = (int)((w >> 8) & 1u);
        name_off = w >> 9;
        out->addend = 0;
        break;
    }
    case DYLD_CHAINED_IMPORT_ADDEND: {
        uint32_t w0 = le32(imps + (size_t)idx * 8);
        uint32_t w1 = le32(imps + (size_t)idx * 8 + 4);
        out->lib_ordinal = (int8_t)(w0 & 0xffu);
        out->weak = (int)((w0 >> 8) & 1u);
        name_off = w0 >> 9;
        out->addend = (int32_t)w1;
        break;
    }
    case DYLD_CHAINED_IMPORT_ADDEND64: {
        uint64_t w0 = le64(imps + (size_t)idx * 16);
        uint64_t w1 = le64(imps + (size_t)idx * 16 + 8);
        out->lib_ordinal = (int16_t)(w0 & 0xffffu);
        out->weak = (int)((w0 >> 16) & 1u);
        name_off = (uint32_t)(w0 >> 32);
        out->addend = (int64_t)w1;
        break;
    }
    default:
        return -1;
    }
    if (name_off >= syms_len || !memchr(syms + name_off, 0, syms_len - name_off))
        out->name = "<bad import>";
    else
        out->name = syms + name_off;
    return 0;
}

static int cmp_fixup(const void *a, const void *b)
{
    const macho_fixup *x = a, *y = b;
    if (x->addr != y->addr)
        return x->addr < y->addr ? -1 : 1;
    return 0;
}

static int cmp_stub(const void *a, const void *b)
{
    const macho_stub *x = a, *y = b;
    if (x->addr != y->addr)
        return x->addr < y->addr ? -1 : 1;
    return 0;
}

/*
 * LC_DYLD_CHAINED_FIXUPS encodes every rebase and import bind by threading
 * intrusive linked lists through the pointer slots themselves (one chain per
 * page in each fixed-up segment).
 */
int macho_chained_fixups(const macho *m, macho_fixup **out, size_t *count)
{
    *out = NULL;
    *count = 0;
    if (!m->chained_fixups)
        return 0;

    const uint8_t *blob = m->base + m->chained_fixups->dataoff;
    size_t blen = m->chained_fixups->datasize;
    if (blen < sizeof(struct dyld_chained_fixups_header))
        return -1;

    struct dyld_chained_fixups_header hdr;
    memcpy(&hdr, blob, sizeof hdr);
    if (hdr.fixups_version != 0 || hdr.symbols_format != 0)
        return -1;
    if (hdr.starts_offset > blen || hdr.imports_offset > blen || hdr.symbols_offset > blen)
        return -1;

    size_t imp_stride;
    switch (hdr.imports_format) {
    case DYLD_CHAINED_IMPORT:          imp_stride = 4; break;
    case DYLD_CHAINED_IMPORT_ADDEND:   imp_stride = 8; break;
    case DYLD_CHAINED_IMPORT_ADDEND64: imp_stride = 16; break;
    default: return -1;
    }
    if ((uint64_t)hdr.imports_count * imp_stride > blen - hdr.imports_offset)
        return -1;

    const uint8_t *imps = blob + hdr.imports_offset;
    const char *syms = (const char *)(blob + hdr.symbols_offset);
    size_t syms_len = blen - hdr.symbols_offset;

    size_t starts_avail = blen - hdr.starts_offset;
    if (starts_avail < 4)
        return -1;
    const uint8_t *starts = blob + hdr.starts_offset;
    uint32_t seg_count = le32(starts);
    if ((uint64_t)seg_count * 4 > starts_avail - 4)
        return -1;

    uint64_t base_vm = m->text ? m->text->vmaddr : 0;
    macho_fixup *list = NULL;
    size_t n = 0, cap = 0;

    for (uint32_t si = 0; si < seg_count && si < (uint32_t)m->nsegs; si++) {
        uint32_t seg_info_off = le32(starts + 4 + (size_t)si * 4);
        if (seg_info_off == 0)
            continue;
        if (seg_info_off > starts_avail || starts_avail - seg_info_off < 22)
            goto bad;

        const uint8_t *sp = starts + seg_info_off;
        uint16_t page_size = le16(sp + 4);
        uint16_t ptr_fmt = le16(sp + 6);
        uint16_t page_count = le16(sp + 20);
        if (page_size < 0x1000 || (page_size & (page_size - 1)) != 0)
            goto bad;
        if ((uint64_t)page_count * 2 > starts_avail - seg_info_off - 22)
            goto bad;

        uint64_t stride;
        int is_arm64e;
        switch (ptr_fmt) {
        case DYLD_CHAINED_PTR_64:
        case DYLD_CHAINED_PTR_64_OFFSET:
            stride = 4;
            is_arm64e = 0;
            break;
        case DYLD_CHAINED_PTR_ARM64E:
        case DYLD_CHAINED_PTR_ARM64E_USERLAND:
        case DYLD_CHAINED_PTR_ARM64E_USERLAND24:
            stride = 8;
            is_arm64e = 1;
            break;
        case DYLD_CHAINED_PTR_ARM64E_KERNEL:
        case DYLD_CHAINED_PTR_ARM64E_FIRMWARE:
            stride = 4;
            is_arm64e = 1;
            break;
        default:
            goto bad;
        }

        const struct segment_command_64 *seg = m->segs[si];
        for (uint32_t pi = 0; pi < page_count; pi++) {
            uint16_t pstart = le16(sp + 22 + (size_t)pi * 2);
            if (pstart == DYLD_CHAINED_PTR_START_NONE || (pstart & DYLD_CHAINED_PTR_START_MULTI))
                continue;
            if (pstart >= page_size)
                goto bad;

            uint64_t page_base = (uint64_t)pi * page_size;
            if (page_base >= seg->filesize)
                break;
            uint64_t page_end = page_base + page_size;
            uint64_t off = page_base + pstart;

            for (;;) {
                if (off > seg->filesize || seg->filesize - off < 8 || off >= page_end)
                    break;
                uint64_t raw = le64(m->base + seg->fileoff + off);
                macho_fixup f;
                memset(&f, 0, sizeof f);
                f.addr = seg->vmaddr + off;

                uint64_t next;
                uint32_t ordinal = 0;
                int64_t inline_addend = 0;

                if (is_arm64e) {
                    f.is_auth = (int)((raw >> 63) & 1u);
                    f.is_bind = (int)((raw >> 62) & 1u);
                    next = (raw >> 51) & 0x7ffu;
                    if (f.is_bind) {
                        ordinal = ptr_fmt == DYLD_CHAINED_PTR_ARM64E_USERLAND24
                                      ? (uint32_t)(raw & 0xffffffu)
                                      : (uint32_t)(raw & 0xffffu);
                        if (f.is_auth) {
                            f.key = (uint8_t)((raw >> 49) & 3u);
                            f.addr_div = (uint8_t)((raw >> 48) & 1u);
                            f.diversity = (uint16_t)((raw >> 32) & 0xffffu);
                        } else {
                            uint64_t a19 = (raw >> 32) & 0x7ffffu;
                            inline_addend = (int64_t)(a19 ^ 0x40000u) - (int64_t)0x40000;
                        }
                    } else if (f.is_auth) {
                        uint64_t t32 = raw & 0xffffffffu;
                        f.target = ptr_fmt == DYLD_CHAINED_PTR_ARM64E_FIRMWARE ? t32 : base_vm + t32;
                        f.key = (uint8_t)((raw >> 49) & 3u);
                        f.addr_div = (uint8_t)((raw >> 48) & 1u);
                        f.diversity = (uint16_t)((raw >> 32) & 0xffffu);
                    } else {
                        uint64_t t43 = raw & 0x7ffffffffffULL;
                        uint64_t high8 = (raw >> 43) & 0xffu;
                        int is_off = ptr_fmt != DYLD_CHAINED_PTR_ARM64E &&
                                     ptr_fmt != DYLD_CHAINED_PTR_ARM64E_FIRMWARE;
                        f.target = (is_off ? base_vm + t43 : t43) | (high8 << 56);
                    }
                } else {
                    f.is_bind = (int)((raw >> 63) & 1u);
                    next = (raw >> 51) & 0xfffu;
                    if (f.is_bind) {
                        ordinal = (uint32_t)(raw & 0xffffffu);
                        inline_addend = (int64_t)((raw >> 24) & 0xffu);
                    } else {
                        uint64_t t36 = raw & 0xfffffffffULL;
                        uint64_t high8 = (raw >> 36) & 0xffu;
                        uint64_t addr = ptr_fmt == DYLD_CHAINED_PTR_64_OFFSET ? base_vm + t36 : t36;
                        f.target = addr | (high8 << 56);
                    }
                }

                if (f.is_bind) {
                    if (ordinal >= hdr.imports_count)
                        goto bad;
                    chained_import imp;
                    if (read_chained_import(imps, hdr.imports_format, ordinal, syms, syms_len, &imp) < 0)
                        goto bad;
                    f.name = imp.name;
                    f.lib_ordinal = imp.lib_ordinal;
                    f.weak = imp.weak;
                    f.addend = (int64_t)((uint64_t)imp.addend + (uint64_t)inline_addend);
                }

                if (n == cap) {
                    cap = cap ? cap * 2 : 64;
                    macho_fixup *grown = realloc(list, cap * sizeof *list);
                    if (!grown)
                        goto bad;
                    list = grown;
                }
                list[n++] = f;

                if (next == 0)
                    break;
                uint64_t step = next * stride;
                if (step > page_end - off || step > seg->filesize - off)
                    break;
                off += step;
            }
        }
    }

    if (n > 1)
        qsort(list, n, sizeof *list, cmp_fixup);
    *out = list;
    *count = n;
    return 0;

bad:
    free(list);
    return -1;
}

static const macho_fixup *find_fixup(const macho_fixup *fixups, size_t n, uint64_t addr)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (fixups[mid].addr < addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < n && fixups[lo].addr == addr ? &fixups[lo] : NULL;
}

/*
 * Decode one arm64/arm64e stub to find the GOT slot it loads through:
 *   __stubs:      adrp x16, page; ldr x16, [x16, #off]; br x16
 *   __auth_stubs: adrp x17, page; add x17, x17, #off; ldr x16, [x17]; braa x16, x17
 */
static int decode_arm64_stub(const uint8_t *code, uint32_t stride, uint64_t stub_addr, uint64_t *got_addr)
{
    uint64_t reg[31] = {0};
    uint32_t known = 0;

    for (uint32_t off = 0; off + 4 <= stride; off += 4) {
        uint32_t w = le32(code + off);
        uint64_t pc = stub_addr + off;
        if ((w & 0x9f000000u) == 0x90000000u) { /* adrp Xd, page */
            unsigned rd = w & 31u;
            uint32_t imm21 = (((w >> 5) & 0x7ffffu) << 2) | ((w >> 29) & 3u);
            int64_t simm = (int64_t)(imm21 ^ 0x100000u) - (int64_t)0x100000;
            if (rd < 31) {
                reg[rd] = (pc & ~0xfffULL) + ((uint64_t)simm << 12);
                known |= 1u << rd;
            }
        } else if ((w & 0xff800000u) == 0x91000000u) { /* add Xd, Xn, #imm12{, lsl #12} */
            unsigned rd = w & 31u, rn = (w >> 5) & 31u;
            uint64_t imm12 = (w >> 10) & 0xfffu;
            if (w & (1u << 22))
                imm12 <<= 12;
            if (rd < 31 && rn < 31 && (known & (1u << rn))) {
                reg[rd] = reg[rn] + imm12;
                known |= 1u << rd;
            }
        } else if ((w & 0xffc00000u) == 0xf9400000u) { /* ldr Xt, [Xn, #pimm] */
            unsigned rn = (w >> 5) & 31u;
            uint64_t imm12 = (w >> 10) & 0xfffu;
            if (rn < 31 && (known & (1u << rn))) {
                *got_addr = reg[rn] + (imm12 << 3);
                return 0;
            }
        }
    }
    return -1;
}

int macho_stubs(const macho *m, macho_stub **out, size_t *count)
{
    *out = NULL;
    *count = 0;
    if (m->hdr->cputype != CPU_TYPE_ARM64)
        return 0;

    macho_fixup *fixups = NULL;
    size_t nfixups = 0;
    if (macho_chained_fixups(m, &fixups, &nfixups) < 0)
        return -1;

    macho_stub *list = NULL;
    size_t n = 0, cap = 0;

    for (int i = 1; i <= m->nsects; i++) {
        const struct section_64 *sec = m->sects[i];
        if ((sec->flags & SECTION_TYPE) != S_SYMBOL_STUBS)
            continue;
        uint32_t stride = sec->reserved2;
        if (stride < 12 || stride > 32 || (stride & 3u) != 0)
            continue;
        const uint8_t *data = macho_section_data(m, sec);
        if (!data)
            continue;

        for (uint64_t off = 0; off + stride <= sec->size; off += stride) {
            uint64_t got_addr;
            if (decode_arm64_stub(data + off, stride, sec->addr + off, &got_addr) < 0)
                continue;
            const macho_fixup *f = find_fixup(fixups, nfixups, got_addr);
            if (!f || !f->is_bind)
                continue;
            if (n == cap) {
                cap = cap ? cap * 2 : 32;
                macho_stub *grown = realloc(list, cap * sizeof *list);
                if (!grown) {
                    free(list);
                    free(fixups);
                    return -1;
                }
                list = grown;
            }
            list[n++] = (macho_stub){
                .addr = sec->addr + off,
                .got_addr = got_addr,
                .name = f->name,
                .lib_ordinal = f->lib_ordinal,
                .weak = f->weak,
            };
        }
    }

    free(fixups);
    if (n > 1)
        qsort(list, n, sizeof *list, cmp_stub);
    *out = list;
    *count = n;
    return 0;
}

#define TRIE_MAX_DEPTH  256
#define TRIE_MAX_PREFIX 65536

typedef struct {
    const uint8_t *base;
    const uint8_t *end;
    uint64_t       base_vm;
    macho_export  *list;
    size_t         n;
    size_t         cap;
    char          *prefix;
    size_t         plen;
    size_t         pcap;
    size_t         anc[TRIE_MAX_DEPTH];
    size_t         visits;
    size_t         max_visits;
} trie_ctx;

static int trie_walk(trie_ctx *w, size_t off, size_t depth)
{
    if (depth >= TRIE_MAX_DEPTH || ++w->visits > w->max_visits)
        return -1;
    for (size_t i = 0; i < depth; i++)
        if (w->anc[i] == off)
            return -1;
    w->anc[depth] = off;

    const uint8_t *p = w->base + off;
    if (p >= w->end)
        return -1;

    uint64_t term_sz;
    if (uleb128(&p, w->end, &term_sz) < 0 || term_sz > (uint64_t)(w->end - p))
        return -1;

    if (term_sz > 0) {
        const uint8_t *tp = p;
        const uint8_t *tend = p + term_sz;
        uint64_t flags;
        if (uleb128(&tp, tend, &flags) < 0)
            return -1;

        macho_export e;
        memset(&e, 0, sizeof e);
        e.flags = flags;

        if (flags & EXPORT_SYMBOL_FLAGS_REEXPORT) {
            if (uleb128(&tp, tend, &e.lib_ordinal) < 0)
                return -1;
            const uint8_t *nul = memchr(tp, 0, (size_t)(tend - tp));
            if (!nul)
                return -1;
            if (*tp)
                e.import_name = (const char *)tp;
        } else {
            uint64_t sym_off;
            if (uleb128(&tp, tend, &sym_off) < 0)
                return -1;
            if ((flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE)
                e.addr = sym_off;
            else
                e.addr = w->base_vm + sym_off;
            if (flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) {
                uint64_t res_off;
                if (uleb128(&tp, tend, &res_off) < 0)
                    return -1;
                e.resolver = w->base_vm + res_off;
            }
        }

        e.name = malloc(w->plen + 1);
        if (!e.name)
            return -1;
        memcpy(e.name, w->prefix, w->plen);
        e.name[w->plen] = '\0';

        if (w->n == w->cap) {
            size_t ncap = w->cap ? w->cap * 2 : 64;
            macho_export *grown = realloc(w->list, ncap * sizeof *grown);
            if (!grown) {
                free(e.name);
                return -1;
            }
            w->list = grown;
            w->cap = ncap;
        }
        w->list[w->n++] = e;
        p = tend;
    }

    if (p >= w->end)
        return 0;
    uint8_t nchildren = *p++;
    size_t saved = w->plen;

    for (unsigned i = 0; i < nchildren; i++) {
        const uint8_t *nul = memchr(p, 0, (size_t)(w->end - p));
        if (!nul)
            return -1;
        size_t elen = (size_t)(nul - p);
        const uint8_t *edge = p;
        p = nul + 1;

        uint64_t child_off;
        if (uleb128(&p, w->end, &child_off) < 0)
            return -1;
        if (child_off == 0 || child_off >= (uint64_t)(w->end - w->base))
            return -1;
        if (saved + elen > TRIE_MAX_PREFIX)
            return -1;
        if (saved + elen > w->pcap) {
            size_t ncap = w->pcap ? w->pcap * 2 : 256;
            while (ncap < saved + elen)
                ncap *= 2;
            char *grown = realloc(w->prefix, ncap);
            if (!grown)
                return -1;
            w->prefix = grown;
            w->pcap = ncap;
        }
        memcpy(w->prefix + saved, edge, elen);
        w->plen = saved + elen;

        if (trie_walk(w, (size_t)child_off, depth + 1) < 0)
            return -1;
        w->plen = saved;
    }
    return 0;
}

static int cmp_export(const void *a, const void *b)
{
    const macho_export *x = a, *y = b;
    if (x->addr != y->addr)
        return x->addr < y->addr ? -1 : 1;
    return strcmp(x->name, y->name);
}

void macho_exports_free(macho_export *exports, size_t count)
{
    if (!exports)
        return;
    for (size_t i = 0; i < count; i++)
        free(exports[i].name);
    free(exports);
}

/*
 * LC_DYLD_EXPORTS_TRIE (and LC_DYLD_INFO's export_off/export_size) stores
 * exported symbols in a ULEB128-encoded prefix trie that survives `strip`.
 */
int macho_exports(const macho *m, macho_export **out, size_t *count)
{
    *out = NULL;
    *count = 0;
    if (!m->exports_size)
        return 0;

    trie_ctx w;
    memset(&w, 0, sizeof w);
    w.base = m->base + m->exports_off;
    w.end = w.base + m->exports_size;
    w.base_vm = m->text ? m->text->vmaddr : 0;
    w.max_visits = (size_t)m->exports_size + 1024;

    if (trie_walk(&w, 0, 0) < 0) {
        free(w.prefix);
        macho_exports_free(w.list, w.n);
        return -1;
    }
    free(w.prefix);

    if (w.n > 1)
        qsort(w.list, w.n, sizeof *w.list, cmp_export);
    *out = w.list;
    *count = w.n;
    return 0;
}
