#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "analysis.h"
#include "arm64.h"
#include "macho.h"

static const char *basename_of(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static void print_version(uint32_t v)
{
    printf("%u.%u.%u", v >> 16, (v >> 8) & 0xff, v & 0xff);
}

static const char *filetype_name(uint32_t t)
{
    switch (t) {
    case MH_OBJECT:      return "MH_OBJECT (relocatable .o)";
    case MH_EXECUTE:     return "MH_EXECUTE (executable)";
    case MH_CORE:        return "MH_CORE (core dump)";
    case MH_DYLIB:       return "MH_DYLIB (shared library)";
    case MH_DYLINKER:    return "MH_DYLINKER (dyld itself)";
    case MH_BUNDLE:      return "MH_BUNDLE (loadable plugin)";
    case MH_DSYM:        return "MH_DSYM (debug info only)";
    case MH_KEXT_BUNDLE: return "MH_KEXT_BUNDLE (kernel extension)";
    case MH_FILESET:     return "MH_FILESET (kernel collection)";
    }
    return "unknown";
}

static const char *platform_name(uint32_t p)
{
    static const char *names[] = {
        NULL, "macOS", "iOS", "tvOS", "watchOS", "bridgeOS", "Mac Catalyst",
        "iOS simulator", "tvOS simulator", "watchOS simulator", "DriverKit",
        "visionOS", "visionOS simulator",
    };
    return p < sizeof names / sizeof *names && names[p] ? names[p] : "unknown";
}

static void print_flags(uint32_t flags)
{
    static const struct { uint32_t bit; const char *name; } table[] = {
        {MH_NOUNDEFS, "NOUNDEFS"},
        {MH_DYLDLINK, "DYLDLINK"},
        {MH_TWOLEVEL, "TWOLEVEL"},
        {MH_SUBSECTIONS_VIA_SYMBOLS, "SUBSECTIONS_VIA_SYMBOLS"},
        {MH_WEAK_DEFINES, "WEAK_DEFINES"},
        {MH_BINDS_TO_WEAK, "BINDS_TO_WEAK"},
        {MH_ALLOW_STACK_EXECUTION, "ALLOW_STACK_EXECUTION"},
        {MH_PIE, "PIE"},
        {MH_HAS_TLV_DESCRIPTORS, "HAS_TLV_DESCRIPTORS"},
        {MH_NO_HEAP_EXECUTION, "NO_HEAP_EXECUTION"},
        {MH_APP_EXTENSION_SAFE, "APP_EXTENSION_SAFE"},
        {MH_DYLIB_IN_CACHE, "DYLIB_IN_CACHE"},
    };
    for (size_t i = 0; i < sizeof table / sizeof *table; i++) {
        if (flags & table[i].bit) {
            printf(" %s", table[i].name);
            flags &= ~table[i].bit;
        }
    }
    if (flags)
        printf(" 0x%x", flags);
    putchar('\n');
}

static const char *lc_name(uint32_t cmd)
{
    switch (cmd) {
    case LC_SEGMENT:                  return "LC_SEGMENT";
    case LC_SYMTAB:                   return "LC_SYMTAB";
    case LC_THREAD:                   return "LC_THREAD";
    case LC_UNIXTHREAD:               return "LC_UNIXTHREAD";
    case LC_DYSYMTAB:                 return "LC_DYSYMTAB";
    case LC_LOAD_DYLIB:               return "LC_LOAD_DYLIB";
    case LC_ID_DYLIB:                 return "LC_ID_DYLIB";
    case LC_LOAD_DYLINKER:            return "LC_LOAD_DYLINKER";
    case LC_ID_DYLINKER:              return "LC_ID_DYLINKER";
    case LC_SUB_FRAMEWORK:            return "LC_SUB_FRAMEWORK";
    case LC_LOAD_WEAK_DYLIB:          return "LC_LOAD_WEAK_DYLIB";
    case LC_SEGMENT_64:               return "LC_SEGMENT_64";
    case LC_ROUTINES_64:              return "LC_ROUTINES_64";
    case LC_UUID:                     return "LC_UUID";
    case LC_RPATH:                    return "LC_RPATH";
    case LC_CODE_SIGNATURE:           return "LC_CODE_SIGNATURE";
    case LC_SEGMENT_SPLIT_INFO:       return "LC_SEGMENT_SPLIT_INFO";
    case LC_REEXPORT_DYLIB:           return "LC_REEXPORT_DYLIB";
    case LC_LAZY_LOAD_DYLIB:          return "LC_LAZY_LOAD_DYLIB";
    case LC_ENCRYPTION_INFO:          return "LC_ENCRYPTION_INFO";
    case LC_DYLD_INFO:                return "LC_DYLD_INFO";
    case LC_DYLD_INFO_ONLY:           return "LC_DYLD_INFO_ONLY";
    case LC_LOAD_UPWARD_DYLIB:        return "LC_LOAD_UPWARD_DYLIB";
    case LC_VERSION_MIN_MACOSX:       return "LC_VERSION_MIN_MACOSX";
    case LC_VERSION_MIN_IPHONEOS:     return "LC_VERSION_MIN_IPHONEOS";
    case LC_FUNCTION_STARTS:          return "LC_FUNCTION_STARTS";
    case LC_DYLD_ENVIRONMENT:         return "LC_DYLD_ENVIRONMENT";
    case LC_MAIN:                     return "LC_MAIN";
    case LC_DATA_IN_CODE:             return "LC_DATA_IN_CODE";
    case LC_SOURCE_VERSION:           return "LC_SOURCE_VERSION";
    case LC_DYLIB_CODE_SIGN_DRS:      return "LC_DYLIB_CODE_SIGN_DRS";
    case LC_ENCRYPTION_INFO_64:       return "LC_ENCRYPTION_INFO_64";
    case LC_LINKER_OPTION:            return "LC_LINKER_OPTION";
    case LC_LINKER_OPTIMIZATION_HINT: return "LC_LINKER_OPTIMIZATION_HINT";
    case LC_NOTE:                     return "LC_NOTE";
    case LC_BUILD_VERSION:            return "LC_BUILD_VERSION";
    case LC_DYLD_EXPORTS_TRIE:        return "LC_DYLD_EXPORTS_TRIE";
    case LC_DYLD_CHAINED_FIXUPS:      return "LC_DYLD_CHAINED_FIXUPS";
    case LC_FILESET_ENTRY:            return "LC_FILESET_ENTRY";
    case LC_ATOM_INFO:                return "LC_ATOM_INFO";
    }
    return NULL;
}

static const char *section_type_name(uint32_t flags)
{
    switch (flags & SECTION_TYPE) {
    case S_REGULAR:                  return "regular";
    case S_ZEROFILL:                 return "zerofill";
    case S_CSTRING_LITERALS:         return "cstrings";
    case S_4BYTE_LITERALS:           return "4byte_literals";
    case S_8BYTE_LITERALS:           return "8byte_literals";
    case S_16BYTE_LITERALS:          return "16byte_literals";
    case S_LITERAL_POINTERS:         return "literal_ptrs";
    case S_NON_LAZY_SYMBOL_POINTERS: return "got";
    case S_LAZY_SYMBOL_POINTERS:     return "lazy_ptrs";
    case S_SYMBOL_STUBS:             return "stubs";
    case S_MOD_INIT_FUNC_POINTERS:   return "init_funcs";
    case S_MOD_TERM_FUNC_POINTERS:   return "term_funcs";
    case S_COALESCED:                return "coalesced";
    case S_GB_ZEROFILL:              return "gb_zerofill";
    case S_INTERPOSING:              return "interposing";
    case S_THREAD_LOCAL_REGULAR:     return "tlv_data";
    case S_THREAD_LOCAL_ZEROFILL:    return "tlv_zerofill";
    case S_THREAD_LOCAL_VARIABLES:   return "tlv_vars";
    case S_INIT_FUNC_OFFSETS:        return "init_offsets";
    }
    return "other";
}

static const char *prot_str(int32_t p)
{
    static char buf[4];
    buf[0] = p & VM_PROT_READ ? 'r' : '-';
    buf[1] = p & VM_PROT_WRITE ? 'w' : '-';
    buf[2] = p & VM_PROT_EXECUTE ? 'x' : '-';
    return buf;
}

#define AS(T, v)                                          \
    const T *v = (const T *)(const void *)lc;             \
    if (lc->cmdsize < sizeof(T)) {                        \
        printf("<truncated>");                            \
        return;                                           \
    }

static void lc_details(const struct load_command *lc)
{
    switch (lc->cmd) {
    case LC_SEGMENT_64: {
        AS(struct segment_command_64, s);
        printf("%-16.16s vm 0x%" PRIx64 "-0x%" PRIx64 "  file 0x%" PRIx64 "-0x%" PRIx64 "  %s  %u sects",
               s->segname, s->vmaddr, s->vmaddr + s->vmsize, s->fileoff, s->fileoff + s->filesize,
               prot_str(s->initprot), s->nsects);
        break;
    }
    case LC_SYMTAB: {
        AS(struct symtab_command, s);
        printf("%u symbols at 0x%x, strings 0x%x (%u bytes)", s->nsyms, s->symoff, s->stroff, s->strsize);
        break;
    }
    case LC_DYSYMTAB: {
        AS(struct dysymtab_command, d);
        printf("locals %u, exported %u, imported %u, indirect %u",
               d->nlocalsym, d->nextdefsym, d->nundefsym, d->nindirectsyms);
        break;
    }
    case LC_LOAD_DYLIB:
    case LC_LOAD_WEAK_DYLIB:
    case LC_REEXPORT_DYLIB:
    case LC_LAZY_LOAD_DYLIB:
    case LC_LOAD_UPWARD_DYLIB:
    case LC_ID_DYLIB: {
        AS(struct dylib_command, d);
        printf("%s  (", macho_lc_str(lc, d->dylib.name));
        print_version(d->dylib.current_version);
        putchar(')');
        break;
    }
    case LC_LOAD_DYLINKER:
    case LC_ID_DYLINKER: {
        AS(struct dylinker_command, d);
        printf("%s", macho_lc_str(lc, d->name));
        break;
    }
    case LC_RPATH: {
        AS(struct rpath_command, r);
        printf("%s", macho_lc_str(lc, r->path));
        break;
    }
    case LC_UUID: {
        AS(struct uuid_command, u);
        for (int i = 0; i < 16; i++)
            printf("%s%02X", i == 4 || i == 6 || i == 8 || i == 10 ? "-" : "", u->uuid[i]);
        break;
    }
    case LC_MAIN: {
        AS(struct entry_point_command, e);
        printf("entryoff 0x%" PRIx64 "  stacksize 0x%" PRIx64, e->entryoff, e->stacksize);
        break;
    }
    case LC_BUILD_VERSION: {
        AS(struct build_version_command, b);
        printf("%s min ", platform_name(b->platform));
        print_version(b->minos);
        printf("  sdk ");
        print_version(b->sdk);
        break;
    }
    case LC_SOURCE_VERSION: {
        AS(struct source_version_command, s);
        uint64_t v = s->version;
        printf("%" PRIu64 ".%" PRIu64 ".%" PRIu64 ".%" PRIu64 ".%" PRIu64,
               v >> 40, (v >> 30) & 0x3ff, (v >> 20) & 0x3ff, (v >> 10) & 0x3ff, v & 0x3ff);
        break;
    }
    case LC_ENCRYPTION_INFO_64: {
        AS(struct encryption_info_command_64, e);
        printf("cryptoff 0x%x  cryptsize 0x%x  cryptid %u%s", e->cryptoff, e->cryptsize, e->cryptid,
               e->cryptid ? "  (encrypted!)" : "");
        break;
    }
    case LC_DYLD_INFO:
    case LC_DYLD_INFO_ONLY: {
        AS(struct dyld_info_command, d);
        printf("rebase %u, bind %u, weak %u, lazy %u, export %u bytes",
               d->rebase_size, d->bind_size, d->weak_bind_size, d->lazy_bind_size, d->export_size);
        break;
    }
    case LC_CODE_SIGNATURE:
    case LC_FUNCTION_STARTS:
    case LC_DATA_IN_CODE:
    case LC_SEGMENT_SPLIT_INFO:
    case LC_DYLIB_CODE_SIGN_DRS:
    case LC_LINKER_OPTIMIZATION_HINT:
    case LC_DYLD_EXPORTS_TRIE:
    case LC_DYLD_CHAINED_FIXUPS:
    case LC_ATOM_INFO: {
        AS(struct linkedit_data_command, d);
        printf("__LINKEDIT 0x%x (%u bytes)", d->dataoff, d->datasize);
        break;
    }
    }
}

static int cmd_info(const macho *m, int argc, char **argv)
{
    (void)argc, (void)argv;
    const struct mach_header_64 *h = m->hdr;

    printf("file      %s\n", m->path);
    if (m->nslices) {
        printf("format    fat, %d slices:", m->nslices);
        for (int i = 0; i < m->nslices; i++)
            printf(" %s%s", macho_arch_name(m->slices[i].cputype, m->slices[i].cpusubtype),
                   i == m->slice ? "*" : "");
        printf("  (* selected, pick with -a)\n");
    } else {
        printf("format    thin 64-bit Mach-O\n");
    }
    printf("arch      %s\n", macho_arch_name(h->cputype, h->cpusubtype));
    printf("type      %s\n", filetype_name(h->filetype));
    printf("flags    ");
    print_flags(h->flags);
    printf("commands  %u (%u bytes)\n", h->ncmds, h->sizeofcmds);

    uint64_t entry;
    if (m->has_entry && macho_off_to_vm(m, m->entryoff, &entry) == 0) {
        const macho_sym *s = macho_sym_at(m, entry);
        printf("entry     0x%" PRIx64 "%s%s\n", entry, s ? "  " : "", s ? s->name : "");
    }

    for (uint32_t i = 0; i < m->nlcs; i++) {
        const struct load_command *lc = m->lcs[i];
        const char *label = NULL;
        switch (lc->cmd) {
        case LC_UUID:              label = "uuid"; break;
        case LC_BUILD_VERSION:     label = "platform"; break;
        case LC_LOAD_DYLINKER:     label = "loader"; break;
        case LC_RPATH:             label = "rpath"; break;
        case LC_CODE_SIGNATURE:    label = "codesig"; break;
        case LC_ENCRYPTION_INFO_64: label = "crypt"; break;
        }
        if (label) {
            printf("%-9s ", label);
            lc_details(lc);
            putchar('\n');
        }
    }

    printf("symbols   %zu (%u incl. debug stabs)\n", m->nsorted, m->nsyms);
    if (m->ndylibs)
        printf("libraries\n");
    for (int i = 1; i <= m->ndylibs; i++) {
        const macho_dylib *d = &m->dylibs[i];
        printf("  %2d  %s  ", i, d->name);
        print_version(d->current_version);
        if (d->cmd == LC_LOAD_WEAK_DYLIB)
            printf("  (weak)");
        else if (d->cmd == LC_REEXPORT_DYLIB)
            printf("  (re-export)");
        putchar('\n');
    }
    return 0;
}

static int cmd_lc(const macho *m, int argc, char **argv)
{
    (void)argc, (void)argv;
    for (uint32_t i = 0; i < m->nlcs; i++) {
        const struct load_command *lc = m->lcs[i];
        const char *name = lc_name(lc->cmd);
        char unknown[24];
        if (!name) {
            snprintf(unknown, sizeof unknown, "LC_0x%x", lc->cmd);
            name = unknown;
        }
        printf("%3u  0x%04tx  %-27s %5u  ", i, (const uint8_t *)lc - m->base, name, lc->cmdsize);
        lc_details(lc);
        putchar('\n');
    }
    return 0;
}

static int cmd_sections(const macho *m, int argc, char **argv)
{
    (void)argc, (void)argv;
    int idx = 1;
    for (int i = 0; i < m->nsegs; i++) {
        const struct segment_command_64 *seg = m->segs[i];
        printf("%-16.16s vm 0x%09" PRIx64 "-0x%09" PRIx64 "  file 0x%07" PRIx64 "-0x%07" PRIx64 "  %s\n",
               seg->segname, seg->vmaddr, seg->vmaddr + seg->vmsize, seg->fileoff,
               seg->fileoff + seg->filesize, prot_str(seg->initprot));
        for (uint32_t j = 0; j < seg->nsects; j++, idx++) {
            const struct section_64 *s = m->sects[idx];
            printf("  [%2d] %-18.16s 0x%09" PRIx64 "  size 0x%-7" PRIx64 " off 0x%-7x %-14s%s\n", idx,
                   s->sectname, s->addr, s->size, s->offset, section_type_name(s->flags),
                   s->flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) ? " code" : "");
        }
    }
    return 0;
}

static char sym_letter(const macho *m, const macho_sym *s)
{
    char c;
    switch (s->type & N_TYPE) {
    case N_UNDF: c = s->addr ? 'C' : 'U'; break; /* nonzero value: a common symbol */
    case N_ABS:  c = 'A'; break;
    case N_INDR: c = 'I'; break;
    case N_SECT: {
        const struct section_64 *sec = s->sect && s->sect <= m->nsects ? m->sects[s->sect] : NULL;
        if (!sec)
            c = '?';
        else if (sec->flags & S_ATTR_PURE_INSTRUCTIONS)
            c = 'T';
        else if (strncmp(sec->sectname, "__data", 16) == 0)
            c = 'D';
        else if (strncmp(sec->sectname, "__bss", 16) == 0)
            c = 'B';
        else
            c = 'S';
        break;
    }
    default: c = '?';
    }
    return (s->type & N_EXT) || c == '?' ? c : (char)tolower(c);
}

static const char *import_source(const macho *m, const macho_sym *s)
{
    if (!(m->hdr->flags & MH_TWOLEVEL))
        return "flat namespace";
    unsigned ord = GET_LIBRARY_ORDINAL(s->desc);
    switch (ord) {
    case SELF_LIBRARY_ORDINAL:   return "self";
    case DYNAMIC_LOOKUP_ORDINAL: return "dynamic lookup";
    case EXECUTABLE_ORDINAL:     return "main executable";
    }
    return (int)ord <= m->ndylibs ? basename_of(m->dylibs[ord].name) : "bad ordinal";
}

static int cmd_syms(const macho *m, int argc, char **argv)
{
    (void)argc, (void)argv;
    if (!m->nsorted) {
        puts("no symbols");
        return 0;
    }
    size_t defined = 0, imported = 0;
    for (size_t i = 0; i < m->nsorted; i++) {
        const macho_sym *s = &m->syms[i];
        int undef = (s->type & N_TYPE) == N_UNDF;
        if (undef)
            printf("%16s  %c %s  (%s)\n", "", sym_letter(m, s), s->name, import_source(m, s));
        else
            printf("%016" PRIx64 "  %c %s\n", s->addr, sym_letter(m, s), s->name);
        undef ? imported++ : defined++;
    }
    printf("\n%zu defined, %zu imported\n", defined, imported);
    return 0;
}

static const char *ordinal_dylib(const macho *m, int32_t ord)
{
    switch (ord) {
    case BIND_SPECIAL_DYLIB_SELF:            return "self";
    case BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE: return "main executable";
    case BIND_SPECIAL_DYLIB_FLAT_LOOKUP:     return "flat lookup";
    case BIND_SPECIAL_DYLIB_WEAK_LOOKUP:     return "weak lookup";
    }
    return ord >= 1 && ord <= m->ndylibs ? basename_of(m->dylibs[ord].name) : "bad ordinal";
}

static int stub_cmp_got(const void *a, const void *b)
{
    const macho_stub *x = a, *y = b;
    if (x->got_addr != y->got_addr)
        return x->got_addr < y->got_addr ? -1 : 1;
    if (x->addr != y->addr)
        return x->addr < y->addr ? -1 : 1;
    return 0;
}

static const macho_stub *find_stub_for_got(const macho_stub *stubs, size_t n, uint64_t got_addr)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (stubs[mid].got_addr < got_addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < n && stubs[lo].got_addr == got_addr ? &stubs[lo] : NULL;
}

static int cmd_imports(const macho *m, int argc, char **argv)
{
    (void)argc, (void)argv;
    if (!m->chained_fixups) {
        puts("no LC_DYLD_CHAINED_FIXUPS in this binary");
        return 0;
    }
    macho_fixup *fixups = NULL;
    size_t nfixups = 0;
    if (macho_chained_fixups(m, &fixups, &nfixups) < 0) {
        fprintf(stderr, "pry: malformed LC_DYLD_CHAINED_FIXUPS\n");
        return 1;
    }
    macho_stub *stubs = NULL;
    size_t nstubs = 0;
    if (macho_stubs(m, &stubs, &nstubs) < 0) {
        free(fixups);
        fprintf(stderr, "pry: failed to resolve stubs\n");
        return 1;
    }
    if (nstubs > 1)
        qsort(stubs, nstubs, sizeof *stubs, stub_cmp_got);

    size_t nbinds = 0, with_stub = 0;
    printf("%-18s  %-18s  %s\n", "STUB", "GOT", "SYMBOL");
    for (size_t i = 0; i < nfixups; i++) {
        const macho_fixup *f = &fixups[i];
        if (!f->is_bind)
            continue;
        const macho_stub *st = find_stub_for_got(stubs, nstubs, f->addr);
        if (st) {
            printf("0x%016" PRIx64 "  ", st->addr);
            with_stub++;
        } else {
            printf("%-18s  ", "-");
        }
        printf("0x%016" PRIx64 "  %s", f->addr, f->name);
        if (f->addend > 0)
            printf("+0x%" PRIx64, (uint64_t)f->addend);
        else if (f->addend < 0)
            printf("-0x%" PRIx64, -(uint64_t)f->addend);
        printf("  (%s)%s\n", ordinal_dylib(m, f->lib_ordinal), f->weak ? " [weak]" : "");
        nbinds++;
    }
    printf("\n%zu imports, %zu with stubs\n", nbinds, with_stub);
    free(stubs);
    free(fixups);
    return 0;
}

static int cmd_exports(const macho *m, int argc, char **argv)
{
    (void)argc, (void)argv;
    if (!m->exports_size) {
        puts("no exports trie in this binary");
        return 0;
    }
    macho_export *exps = NULL;
    size_t n = 0;
    if (macho_exports(m, &exps, &n) < 0) {
        fprintf(stderr, "pry: malformed exports trie\n");
        return 1;
    }

    printf("%-18s  %-16s  %s\n", "ADDRESS", "FLAGS", "NAME");
    for (size_t i = 0; i < n; i++) {
        const macho_export *e = &exps[i];
        if (e->flags & EXPORT_SYMBOL_FLAGS_REEXPORT)
            printf("%-18s  ", "-");
        else
            printf("0x%016" PRIx64 "  ", e->addr);

        char fbuf[64];
        size_t flen = 0;
        const char *kind = "unknown";
        if (e->flags & EXPORT_SYMBOL_FLAGS_REEXPORT) {
            kind = "reexport";
        } else {
            switch (e->flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) {
            case EXPORT_SYMBOL_FLAGS_KIND_REGULAR:      kind = "regular"; break;
            case EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL: kind = "tlv"; break;
            case EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE:     kind = "absolute"; break;
            }
        }
        flen += (size_t)snprintf(fbuf + flen, sizeof fbuf - flen, "%s", kind);
        if (e->flags & EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION && flen < sizeof fbuf)
            flen += (size_t)snprintf(fbuf + flen, sizeof fbuf - flen, ",weak");
        if (e->flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER && flen < sizeof fbuf)
            flen += (size_t)snprintf(fbuf + flen, sizeof fbuf - flen, ",stub+resolver");
        if (e->flags & EXPORT_SYMBOL_FLAGS_STATIC_RESOLVER && flen < sizeof fbuf)
            flen += (size_t)snprintf(fbuf + flen, sizeof fbuf - flen, ",static_resolver");
        printf("%-16s  %s", fbuf, e->name);

        if (e->flags & EXPORT_SYMBOL_FLAGS_REEXPORT) {
            const char *lib = e->lib_ordinal >= 1 && e->lib_ordinal <= (uint64_t)m->ndylibs
                                  ? basename_of(m->dylibs[e->lib_ordinal].name)
                                  : "bad ordinal";
            printf(" -> %s (%s)", e->import_name ? e->import_name : e->name, lib);
        } else if (e->flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) {
            printf("  (resolver 0x%" PRIx64 ")", e->resolver);
        }
        putchar('\n');
    }
    printf("\n%zu exports\n", n);
    macho_exports_free(exps, n);
    return 0;
}

static const macho_export *find_export_at(const macho_export *exps, size_t n, uint64_t addr)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (exps[mid].addr < addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    for (size_t i = lo; i < n && exps[i].addr == addr; i++) {
        if (exps[i].flags & EXPORT_SYMBOL_FLAGS_REEXPORT)
            continue;
        if ((exps[i].flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE)
            continue;
        return &exps[i];
    }
    return NULL;
}

static int cmd_funcs(const macho *m, int argc, char **argv)
{
    (void)argc, (void)argv;
    if (!m->function_starts) {
        puts("no LC_FUNCTION_STARTS in this binary");
        return 0;
    }
    uint64_t *starts;
    size_t n;
    if (macho_function_starts(m, &starts, &n) < 0) {
        fprintf(stderr, "pry: malformed LC_FUNCTION_STARTS\n");
        return 1;
    }
    macho_export *exps = NULL;
    size_t nexps = 0;
    if (macho_exports(m, &exps, &nexps) < 0)
        nexps = 0;

    size_t unnamed = 0;
    printf("%-18s %8s  %s\n", "ADDRESS", "SIZE", "NAME");
    for (size_t i = 0; i < n; i++) {
        /* A function runs to the next start or the end of its section, whichever is first. */
        const struct section_64 *sec = macho_section_at_vm(m, starts[i]);
        uint64_t end = sec ? sec->addr + sec->size : starts[i];
        if (i + 1 < n && starts[i + 1] < end)
            end = starts[i + 1];

        const macho_sym *s = macho_sym_at(m, starts[i]);
        const macho_export *e = s ? NULL : find_export_at(exps, nexps, starts[i]);
        printf("0x%016" PRIx64 " %8" PRIu64 "  ", starts[i], end - starts[i]);
        if (s) {
            puts(s->name);
        } else if (e) {
            puts(e->name);
        } else {
            printf("sub_%" PRIx64 "\n", starts[i]);
            unnamed++;
        }
    }
    printf("\n%zu functions, %zu without a symbol\n", n, unnamed);
    macho_exports_free(exps, nexps);
    free(starts);
    return 0;
}

static void print_escaped(const uint8_t *s, size_t n)
{
    putchar('"');
    for (size_t i = 0; i < n; i++) {
        uint8_t c = s[i];
        switch (c) {
        case '\n': fputs("\\n", stdout); break;
        case '\t': fputs("\\t", stdout); break;
        case '\r': fputs("\\r", stdout); break;
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        default:
            if (c >= 0x20 && c < 0x7f)
                putchar(c);
            else
                printf("\\x%02x", c);
        }
    }
    putchar('"');
}

static int is_code(const struct section_64 *s)
{
    return (s->flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) != 0;
}

static int is_printable_str(uint8_t c)
{
    return (c >= 0x20 && c < 0x7f) || c == '\t';
}

static void print_string_hit(const struct section_64 *sec, uint64_t off, const uint8_t *s, uint64_t len)
{
    printf("0x%09" PRIx64 "  %.16s,%-12.16s ", sec->addr + off, sec->segname, sec->sectname);
    print_escaped(s, len);
    putchar('\n');
}

static int cmd_strings_raw(const char *arch, int argc, char **argv)
{
    int scan_all = 0;
    uint64_t min_len = 4;
    const char *path = NULL;
    int end_opts = 0;

    for (int i = 0; i < argc; i++) {
        if (!end_opts && !strcmp(argv[i], "--")) {
            end_opts = 1;
        } else if (!end_opts && !strcmp(argv[i], "-a")) {
            scan_all = 1;
        } else if (!end_opts && !strcmp(argv[i], "-n") && i + 1 < argc) {
            const char *arg = argv[++i];
            char *end;
            unsigned long long v = strtoull(arg, &end, 0);
            if (!isdigit((unsigned char)arg[0]) || *end || v == 0) {
                fprintf(stderr, "pry: bad minimum string length %s\n", arg);
                return 2;
            }
            min_len = v;
        } else if (!end_opts && argv[i][0] == '-') {
            fprintf(stderr, "usage: pry strings [-a] [-n min] <file>\n");
            return 2;
        } else if (!path) {
            path = argv[i];
        } else {
            fprintf(stderr, "usage: pry strings [-a] [-n min] <file>\n");
            return 2;
        }
    }
    if (!path) {
        fprintf(stderr, "usage: pry strings [-a] [-n min] <file>\n");
        return 2;
    }

    macho m;
    if (macho_open(&m, path, arch) < 0) {
        fprintf(stderr, "pry: %s\n", m.err);
        return 1;
    }

    for (int i = 1; i <= m.nsects; i++) {
        const struct section_64 *sec = m.sects[i];
        if (!scan_all) {
            if ((sec->flags & SECTION_TYPE) != S_CSTRING_LITERALS)
                continue;
            const uint8_t *d = macho_section_data(&m, sec);
            if (!d)
                continue;
            for (uint64_t off = 0; off < sec->size;) {
                uint64_t start = off;
                while (off < sec->size && d[off])
                    off++;
                if (off > start)
                    print_string_hit(sec, start, d + start, off - start);
                off++;
            }
        } else {
            if (is_code(sec))
                continue;
            const uint8_t *d = macho_section_data(&m, sec);
            if (!d)
                continue;
            for (uint64_t off = 0; off < sec->size;) {
                while (off < sec->size && !is_printable_str(d[off]))
                    off++;
                uint64_t start = off;
                while (off < sec->size && is_printable_str(d[off]))
                    off++;
                if (off - start >= min_len)
                    print_string_hit(sec, start, d + start, off - start);
            }
        }
    }
    macho_close(&m);
    return 0;
}

static void hexdump(const uint8_t *p, uint64_t len, uint64_t addr)
{
    for (uint64_t i = 0; i < len; i += 16) {
        printf("%016" PRIx64 "  ", addr + i);
        for (int j = 0; j < 16; j++) {
            if (i + j < len)
                printf("%02x ", p[i + j]);
            else
                fputs("   ", stdout);
            if (j == 7)
                putchar(' ');
        }
        fputs(" |", stdout);
        for (uint64_t j = 0; j < 16 && i + j < len; j++)
            putchar(p[i + j] >= 0x20 && p[i + j] < 0x7f ? p[i + j] : '.');
        puts("|");
    }
}

/* Resolves "addr", "symbol" or "seg,sect". *sect_size is the section's size for
   seg,sect and 0 otherwise, so callers can default to "the whole thing". */
static int parse_target(const macho *m, const char *t, uint64_t *addr, uint64_t *sect_size)
{
    *sect_size = 0;
    const char *comma = strchr(t, ',');
    if (comma) {
        char seg[17] = {0};
        size_t sl = (size_t)(comma - t);
        if (sl > 16) {
            fprintf(stderr, "pry: segment name too long\n");
            return -1;
        }
        memcpy(seg, t, sl);
        const struct section_64 *s = macho_section_named(m, seg, comma + 1);
        if (!s) {
            fprintf(stderr, "pry: no section %s\n", t);
            return -1;
        }
        *addr = s->addr;
        *sect_size = s->size;
    } else if (isdigit((unsigned char)t[0])) {
        char *end;
        *addr = strtoull(t, &end, 0);
        if (*end) {
            fprintf(stderr, "pry: bad address %s\n", t);
            return -1;
        }
    } else {
        const macho_sym *s = macho_sym_named(m, t);
        if (!s || (s->type & N_TYPE) != N_SECT) {
            fprintf(stderr, "pry: no defined symbol %s\n", t);
            return -1;
        }
        *addr = s->addr;
    }
    return 0;
}

static int cmd_hex(const macho *m, int argc, char **argv)
{
    if (argc < 1) {
        fprintf(stderr, "usage: pry hex <file> <addr | symbol | seg,sect> [len]\n");
        return 2;
    }
    uint64_t addr, len;
    if (parse_target(m, argv[0], &addr, &len) < 0)
        return 1;
    if (argc > 1)
        len = strtoull(argv[1], NULL, 0);
    else if (!len)
        len = 128;

    uint64_t avail;
    const uint8_t *p = macho_vm_bytes(m, addr, &avail);
    if (!p) {
        fprintf(stderr, "pry: 0x%" PRIx64 " has no file bytes (unmapped or zero-fill)\n", addr);
        return 1;
    }
    if (len > avail)
        len = avail;
    hexdump(p, len, addr);
    return 0;
}

/* Every address worth a name: defined symbols, exports trie entries, resolved
   import stubs, and function starts that lost theirs to strip (name == NULL,
   printed as sub_<addr>). Sorted, one per address (higher prio wins). */
typedef struct {
    uint64_t    addr;
    const char *name;
    int         prio;
} label;

typedef struct {
    label        *v;
    size_t        n;
    macho_export *exps;
    size_t        nexps;
} labels;

static int label_cmp(const void *a, const void *b)
{
    const label *x = a, *y = b;
    if (x->addr != y->addr)
        return x->addr < y->addr ? -1 : 1;
    return y->prio - x->prio;
}

static void free_labels(labels *L)
{
    free(L->v);
    macho_exports_free(L->exps, L->nexps);
    L->v = NULL;
    L->exps = NULL;
    L->n = L->nexps = 0;
}

static labels build_labels(const macho *m)
{
    uint64_t *starts = NULL;
    size_t nstarts = 0;
    if (macho_function_starts(m, &starts, &nstarts) < 0)
        nstarts = 0;

    macho_stub *stubs = NULL;
    size_t nstubs = 0;
    if (macho_stubs(m, &stubs, &nstubs) < 0)
        nstubs = 0;

    macho_export *exps = NULL;
    size_t nexps = 0;
    if (macho_exports(m, &exps, &nexps) < 0)
        nexps = 0;

    labels L = {malloc((m->nsorted + nexps + nstubs + nstarts + 1) * sizeof(label)), 0, exps, nexps};
    if (!L.v) {
        free(starts);
        free(stubs);
        macho_exports_free(exps, nexps);
        L.exps = NULL;
        L.nexps = 0;
        return L;
    }
    for (size_t i = 0; i < m->nsorted; i++)
        if ((m->syms[i].type & N_TYPE) == N_SECT) {
            const macho_sym *best = macho_sym_at(m, m->syms[i].addr);
            if (best)
                L.v[L.n++] = (label){m->syms[i].addr, best->name, 4};
        }
    for (size_t i = 0; i < nexps; i++) {
        if (exps[i].flags & EXPORT_SYMBOL_FLAGS_REEXPORT)
            continue;
        if ((exps[i].flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE)
            continue;
        L.v[L.n++] = (label){exps[i].addr, exps[i].name, 3};
    }
    for (size_t i = 0; i < nstubs; i++)
        L.v[L.n++] = (label){stubs[i].addr, stubs[i].name, 2};
    for (size_t i = 0; i < nstarts; i++)
        L.v[L.n++] = (label){starts[i], NULL, 1};
    free(starts);
    free(stubs);

    qsort(L.v, L.n, sizeof(label), label_cmp);
    size_t out = 0;
    for (size_t i = 0; i < L.n; i++)
        if (!out || L.v[out - 1].addr != L.v[i].addr)
            L.v[out++] = L.v[i];
    L.n = out;
    return L;
}

/* The last label at or before addr, or NULL. */
static const label *label_before(const labels *L, uint64_t addr)
{
    size_t lo = 0, hi = L->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (L->v[mid].addr <= addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo ? &L->v[lo - 1] : NULL;
}

static void print_label_name(const label *l)
{
    if (l->name)
        fputs(l->name, stdout);
    else
        printf("sub_%" PRIx64, l->addr);
}

/* " <_main+0x50>", or " <__stubs+0xc>" when nothing in that section has a name. */
static void print_symbolic(const macho *m, const labels *L, uint64_t addr)
{
    const struct section_64 *sec = macho_section_at_vm(m, addr);
    if (!sec)
        return;
    const label *l = label_before(L, addr);
    fputs(" <", stdout);
    if (l && l->addr >= sec->addr) {
        print_label_name(l);
        if (addr != l->addr)
            printf("+0x%" PRIx64, addr - l->addr);
    } else {
        printf("%.16s", sec->sectname);
        if (addr != sec->addr)
            printf("+0x%" PRIx64, addr - sec->addr);
    }
    putchar('>');
}

static void disasm(const macho *m, const labels *L, uint64_t addr, uint64_t end, uint64_t count)
{
    uint64_t avail;
    const uint8_t *p = macho_vm_bytes(m, addr, &avail);
    if (!p) {
        printf("0x%" PRIx64 " has no file bytes\n", addr);
        return;
    }
    if (end - addr > avail)
        end = addr + avail;

    for (uint64_t n = 0; n < count && end - addr >= 4; n++, addr += 4, p += 4) {
        const label *l = label_before(L, addr);
        if (l && l->addr == addr) {
            putchar('\n');
            print_label_name(l);
            puts(":");
        }
        uint32_t word = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
        arm64_insn in;
        arm64_decode(word, addr, &in);
        printf("%9" PRIx64 "  %08x  ", addr, word);
        if (in.operands[0])
            printf("%-8s %s", in.mnemonic, in.operands);
        else
            fputs(in.mnemonic, stdout);
        if (in.has_target)
            print_symbolic(m, L, in.target);
        if (in.comment[0])
            printf("  ; %s", in.comment);
        putchar('\n');
    }
}

static int cmd_disasm(const macho *m, int argc, char **argv)
{
    if (m->hdr->cputype != CPU_TYPE_ARM64) {
        fprintf(stderr, "pry: disasm only decodes arm64 so far, this is %s\n",
                macho_arch_name(m->hdr->cputype, m->hdr->cpusubtype));
        return 1;
    }
    labels L = build_labels(m);
    if (!L.v) {
        fprintf(stderr, "pry: out of memory\n");
        return 1;
    }
    uint64_t count = argc > 1 ? strtoull(argv[1], NULL, 0) : UINT64_MAX;
    int rc = 0;

    if (argc < 1) {
        int first = 1;
        for (int i = 1; i <= m->nsects; i++) {
            const struct section_64 *s = m->sects[i];
            if (!is_code(s))
                continue;
            printf("%s%.16s,%.16s:\n", first ? "" : "\n", s->segname, s->sectname);
            disasm(m, &L, s->addr, s->addr + s->size, count);
            first = 0;
        }
    } else {
        uint64_t addr, size;
        if (parse_target(m, argv[0], &addr, &size) < 0) {
            rc = 1;
        } else {
            const struct section_64 *s = macho_section_at_vm(m, addr);
            uint64_t end = s ? s->addr + s->size : UINT64_MAX;
            if (size) {
                end = addr + size;
            } else if (argc < 2) { /* a symbol or address runs to the next label */
                size_t i = 0;
                while (i < L.n && L.v[i].addr <= addr)
                    i++;
                if (i < L.n && L.v[i].addr < end)
                    end = L.v[i].addr;
            }
            disasm(m, &L, addr, end, count);
        }
    }
    free_labels(&L);
    return rc;
}

static int resolve_xref_target(const macho *m, const labels *L, const char *arg, uint64_t *addr)
{
    if (isdigit((unsigned char)arg[0])) {
        char *end;
        *addr = strtoull(arg, &end, 0);
        if (*end) {
            fprintf(stderr, "pry: bad address %s\n", arg);
            return -1;
        }
        return 0;
    }
    for (size_t i = 0; i < L->n; i++) {
        if (L->v[i].name && strcmp(L->v[i].name, arg) == 0) {
            *addr = L->v[i].addr;
            return 0;
        }
    }
    macho_fixup *fixups = NULL;
    size_t nfixups = 0;
    if (macho_chained_fixups(m, &fixups, &nfixups) == 0) {
        for (size_t i = 0; i < nfixups; i++) {
            if (fixups[i].is_bind && fixups[i].name && strcmp(fixups[i].name, arg) == 0) {
                *addr = fixups[i].addr;
                free(fixups);
                return 0;
            }
        }
        free(fixups);
    }
    fprintf(stderr, "pry: no symbol or address %s\n", arg);
    return -1;
}

static void format_location(const macho *m, const labels *L, uint64_t addr, char *buf, size_t sz)
{
    const struct section_64 *sec = macho_section_at_vm(m, addr);
    const label *l = label_before(L, addr);
    if (l && (!sec || l->addr >= sec->addr)) {
        if (l->name) {
            if (addr == l->addr)
                snprintf(buf, sz, "%s", l->name);
            else
                snprintf(buf, sz, "%s+0x%" PRIx64, l->name, addr - l->addr);
        } else {
            if (addr == l->addr)
                snprintf(buf, sz, "sub_%" PRIx64, l->addr);
            else
                snprintf(buf, sz, "sub_%" PRIx64 "+0x%" PRIx64, l->addr, addr - l->addr);
        }
    } else if (sec) {
        if (addr == sec->addr)
            snprintf(buf, sz, "%.16s", sec->sectname);
        else
            snprintf(buf, sz, "%.16s+0x%" PRIx64, sec->sectname, addr - sec->addr);
    } else {
        snprintf(buf, sz, "0x%" PRIx64, addr);
    }
}

static void preview_target_string(const macho *m, uint64_t addr)
{
    const struct section_64 *sec = macho_section_at_vm(m, addr);
    if (!sec || is_code(sec))
        return;
    uint64_t avail;
    const uint8_t *p = macho_vm_bytes(m, addr, &avail);
    if (!p || !avail)
        return;
    uint64_t max = sec->addr + sec->size - addr;
    if (avail > max)
        avail = max;
    uint64_t len = 0;
    while (len < avail && len < 64 && p[len] && (is_printable_str(p[len]) || p[len] == '\n' || p[len] == '\r'))
        len++;
    if (len >= 2 && (len == 64 || (len < avail && p[len] == 0))) {
        fputs("  ", stdout);
        print_escaped(p, len);
    }
}

static int cmd_xrefs(const macho *m, int argc, char **argv)
{
    if (argc < 1) {
        fprintf(stderr, "usage: pry xrefs <file> <addr | symbol>\n");
        return 2;
    }
    if (m->hdr->cputype != CPU_TYPE_ARM64) {
        fprintf(stderr, "pry: xrefs only supports arm64 so far, this is %s\n",
                macho_arch_name(m->hdr->cputype, m->hdr->cpusubtype));
        return 1;
    }
    labels L = build_labels(m);
    if (!L.v) {
        fprintf(stderr, "pry: out of memory\n");
        return 1;
    }

    uint64_t target;
    if (resolve_xref_target(m, &L, argv[0], &target) < 0) {
        free_labels(&L);
        return 1;
    }

    macho_xref *xrefs = NULL;
    size_t n = 0;
    if (macho_xrefs(m, 1, target, &xrefs, &n) < 0) {
        fprintf(stderr, "pry: out of memory\n");
        free_labels(&L);
        return 1;
    }

    printf("target  0x%" PRIx64, target);
    const label *tl = label_before(&L, target);
    const struct section_64 *tsec = macho_section_at_vm(m, target);
    if (tl && tl->addr == target) {
        fputs("  ", stdout);
        print_label_name(tl);
    } else if (tsec) {
        printf("  %.16s,%.16s", tsec->segname, tsec->sectname);
    }
    preview_target_string(m, target);
    putchar('\n');

    if (n) {
        printf("\n%-18s  %-6s  %-22s  %s\n", "ADDRESS", "KIND", "LOCATION", "INSTRUCTION");
        for (size_t i = 0; i < n; i++) {
            char loc[64];
            format_location(m, &L, xrefs[i].from, loc, sizeof loc);
            printf("0x%016" PRIx64 "  %-6s  %-22s  ", xrefs[i].from, xref_kind_name(xrefs[i].kind), loc);

            uint64_t avail;
            const uint8_t *p = macho_vm_bytes(m, xrefs[i].from, &avail);
            if (p && avail >= 4) {
                uint32_t word = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
                                (uint32_t)p[3] << 24;
                arm64_insn in;
                arm64_decode(word, xrefs[i].from, &in);
                if (in.operands[0])
                    printf("%-8s %s", in.mnemonic, in.operands);
                else
                    fputs(in.mnemonic, stdout);
                if (in.has_target)
                    print_symbolic(m, &L, in.target);
            }
            putchar('\n');
        }
    }
    printf("\n%zu %s\n", n, n == 1 ? "xref" : "xrefs");
    free(xrefs);
    free_labels(&L);
    return 0;
}

static void print_dot_escaped(const char *s)
{
    for (; *s; s++) {
        if (*s == '"' || *s == '\\')
            putchar('\\');
        putchar(*s);
    }
}

static int parse_func_target(const macho *m, const labels *L, const char *arg, uint64_t *addr)
{
    if (strncmp(arg, "sub_", 4) == 0 && isxdigit((unsigned char)arg[4])) {
        char *end;
        *addr = strtoull(arg + 4, &end, 16);
        if (!*end)
            return 0;
    }
    return resolve_xref_target(m, L, arg, addr);
}

static int cmd_cfg(const macho *m, int argc, char **argv)
{
    if (argc < 1) {
        fprintf(stderr, "usage: pry cfg <file> <func | addr>\n");
        return 2;
    }
    if (m->hdr->cputype != CPU_TYPE_ARM64) {
        fprintf(stderr, "pry: cfg only supports arm64 so far, this is %s\n",
                macho_arch_name(m->hdr->cputype, m->hdr->cpusubtype));
        return 1;
    }
    labels L = build_labels(m);
    if (!L.v) {
        fprintf(stderr, "pry: out of memory\n");
        return 1;
    }

    uint64_t start;
    if (parse_func_target(m, &L, argv[0], &start) < 0) {
        free_labels(&L);
        return 1;
    }

    const struct section_64 *sec = macho_section_at_vm(m, start);
    if (!sec || !is_code(sec)) {
        fprintf(stderr, "pry: 0x%" PRIx64 " is not in a code section\n", start);
        free_labels(&L);
        return 1;
    }

    uint64_t *funcs = NULL;
    size_t nfuncs = 0;
    if (macho_discover_funcs(m, &funcs, &nfuncs) < 0) {
        fprintf(stderr, "pry: out of memory\n");
        free_labels(&L);
        return 1;
    }

    uint64_t end = sec->addr + sec->size;
    for (size_t i = 0; i < nfuncs; i++) {
        if (funcs[i] > start && funcs[i] < end) {
            end = funcs[i];
            break;
        }
    }
    free(funcs);

    macho_cfg cfg;
    if (macho_build_cfg(m, start, end, &cfg) < 0) {
        fprintf(stderr, "pry: could not build CFG for 0x%" PRIx64 "\n", start);
        free_labels(&L);
        return 1;
    }

    uint64_t avail;
    const uint8_t *code = macho_vm_bytes(m, cfg.start, &avail);
    if (!code) {
        macho_cfg_free(&cfg);
        free_labels(&L);
        return 1;
    }

    char fname[64];
    format_location(m, &L, cfg.start, fname, sizeof fname);
    fputs("digraph \"", stdout);
    print_dot_escaped(fname);
    puts("\" {");
    puts("  node [shape=box, fontname=\"Menlo\", fontsize=10];");
    puts("  edge [fontname=\"Menlo\", fontsize=9];");

    for (size_t i = 0; i < cfg.nblocks; i++) {
        const cfg_block *b = &cfg.blocks[i];
        printf("  bb_%" PRIx64 " [label=\"0x%" PRIx64 ":\\l", b->start, b->start);
        for (uint64_t pc = b->start; pc < b->end; pc += 4) {
            const uint8_t *p = code + (pc - cfg.start);
            uint32_t word = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
                            (uint32_t)p[3] << 24;
            arm64_insn in;
            arm64_decode(word, pc, &in);
            char line[256];
            size_t len;
            if (in.operands[0])
                len = (size_t)snprintf(line, sizeof line, "%9" PRIx64 "  %-8s %s", pc, in.mnemonic, in.operands);
            else
                len = (size_t)snprintf(line, sizeof line, "%9" PRIx64 "  %s", pc, in.mnemonic);
            if (in.has_target && len < sizeof line) {
                char sym[64];
                format_location(m, &L, in.target, sym, sizeof sym);
                snprintf(line + len, sizeof line - len, " <%s>", sym);
            }
            print_dot_escaped(line);
            fputs("\\l", stdout);
        }
        puts("\"];");
    }

    for (size_t i = 0; i < cfg.nblocks; i++) {
        const cfg_block *b = &cfg.blocks[i];
        for (int e = 0; e < b->nsucc; e++) {
            const char *attrs = "";
            if (b->succ_kind[e] == CFG_EDGE_COND)
                attrs = " [color=\"green4\", label=\"taken\"]";
            else if (b->succ_kind[e] == CFG_EDGE_UNCOND)
                attrs = " [color=\"steelblue\"]";
            else if (b->nsucc == 2)
                attrs = " [color=\"crimson\", label=\"fallthrough\"]";

            if (b->succ[e] >= 0) {
                printf("  bb_%" PRIx64 " -> bb_%" PRIx64 "%s;\n",
                       b->start, cfg.blocks[b->succ[e]].start, attrs);
            } else {
                char ext[64];
                format_location(m, &L, b->succ_addr[e], ext, sizeof ext);
                printf("  ext_%" PRIx64 " [shape=ellipse, style=dashed, label=\"", b->succ_addr[e]);
                print_dot_escaped(ext);
                puts("\"];");
                printf("  bb_%" PRIx64 " -> ext_%" PRIx64 " [style=dashed];\n", b->start, b->succ_addr[e]);
            }
        }
        if (b->ends_indirect) {
            printf("  ind_%" PRIx64 " [shape=ellipse, style=dashed, label=\"unresolved indirect\"];\n",
                   b->start);
            printf("  bb_%" PRIx64 " -> ind_%" PRIx64 " [style=dashed];\n", b->start, b->start);
        }
    }

    puts("}");
    macho_cfg_free(&cfg);
    free_labels(&L);
    return 0;
}

static const struct {
    const char *name;
    int (*fn)(const macho *, int, char **);
    int (*raw_fn)(const char *, int, char **);
    const char *help;
} commands[] = {
    {"info",     cmd_info,     NULL,            "header, arch, entry point, linked libraries"},
    {"lc",       cmd_lc,       NULL,            "every load command, in file order"},
    {"sections", cmd_sections, NULL,            "segments and the sections inside them"},
    {"syms",     cmd_syms,     NULL,            "symbol table sorted by address, imports with their dylib"},
    {"imports",  cmd_imports,  NULL,            "chained fixup imports with GOT and stub addresses"},
    {"exports",  cmd_exports,  NULL,            "exported symbols from the exports trie"},
    {"funcs",    cmd_funcs,    NULL,            "function starts, which survive stripping"},
    {"strings",  NULL,         cmd_strings_raw, "C string literals (-a scans all data sections, -n min)"},
    {"hex",      cmd_hex,      NULL,            "hexdump: hex <file> <addr | symbol | seg,sect> [len]"},
    {"disasm",   cmd_disasm,   NULL,            "arm64 disassembly: disasm <file> [addr | symbol | seg,sect] [count]"},
    {"xrefs",    cmd_xrefs,    NULL,            "cross-references to an address or symbol"},
    {"cfg",      cmd_cfg,      NULL,            "control flow graph as Graphviz DOT: cfg <file> <func | addr>"},
};

static void usage(FILE *f)
{
    fprintf(f, "usage: pry [-a arch] <command> <file> [args]\n\ncommands:\n");
    for (size_t i = 0; i < sizeof commands / sizeof *commands; i++)
        fprintf(f, "  %-9s %s\n", commands[i].name, commands[i].help);
}

int main(int argc, char **argv)
{
    const char *arch = NULL;
    int i = 1;
    for (; i < argc && argv[i][0] == '-'; i++) {
        if ((!strcmp(argv[i], "-a") || !strcmp(argv[i], "--arch")) && i + 1 < argc) {
            arch = argv[++i];
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            usage(stdout);
            return 0;
        } else {
            usage(stderr);
            return 2;
        }
    }
    if (argc - i < 2) {
        usage(stderr);
        return 2;
    }

    const char *name = argv[i];
    for (size_t c = 0; c < sizeof commands / sizeof *commands; c++) {
        if (strcmp(commands[c].name, name) != 0)
            continue;
        if (commands[c].raw_fn)
            return commands[c].raw_fn(arch, argc - i - 1, argv + i + 1);
        macho m;
        if (macho_open(&m, argv[i + 1], arch) < 0) {
            fprintf(stderr, "pry: %s\n", m.err);
            return 1;
        }
        int rc = commands[c].fn(&m, argc - i - 2, argv + i + 2);
        macho_close(&m);
        return rc;
    }
    fprintf(stderr, "pry: unknown command '%s'\n", name);
    usage(stderr);
    return 2;
}
