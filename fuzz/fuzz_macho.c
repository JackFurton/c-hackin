#include <stdint.h>
#include <stdlib.h>

#include "../src/analysis.h"
#include "../src/arm64.h"
#include "../src/macho.h"

/* Exercise every query a command can make, since those read through parsed offsets. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* The decoder sees every word directly, whether or not the input parses. */
    arm64_insn in;
    for (size_t i = 0; i + 4 <= size; i += 4)
        arm64_decode((uint32_t)data[i] | (uint32_t)data[i + 1] << 8 | (uint32_t)data[i + 2] << 16 |
                         (uint32_t)data[i + 3] << 24,
                     i, &in);

    macho m;
    if (macho_open_mem(&m, data, size, NULL) < 0)
        return 0;

    uint64_t *starts;
    size_t n;
    if (macho_function_starts(&m, &starts, &n) == 0) {
        for (size_t i = 0; i < n; i++) {
            macho_sym_at(&m, starts[i]);
            macho_section_at_vm(&m, starts[i]);
        }
        free(starts);
    }
    macho_fixup *fixups;
    size_t nfixups;
    if (macho_chained_fixups(&m, &fixups, &nfixups) == 0) {
        volatile uint8_t sink = 0;
        for (size_t i = 0; i < nfixups; i++) {
            if (fixups[i].is_bind && fixups[i].name)
                for (const char *s = fixups[i].name; *s; s++)
                    sink ^= (uint8_t)*s;
        }
        (void)sink;
        free(fixups);
    }
    macho_stub *stubs;
    size_t nstubs;
    if (macho_stubs(&m, &stubs, &nstubs) == 0) {
        volatile uint8_t sink = 0;
        for (size_t i = 0; i < nstubs; i++) {
            if (stubs[i].name)
                sink ^= (uint8_t)stubs[i].name[0];
        }
        (void)sink;
        free(stubs);
    }
    macho_export *exps;
    size_t nexps;
    if (macho_exports(&m, &exps, &nexps) == 0) {
        volatile uint8_t sink = 0;
        for (size_t i = 0; i < nexps; i++) {
            for (const char *s = exps[i].name; s && *s; s++)
                sink ^= (uint8_t)*s;
            for (const char *s = exps[i].import_name; s && *s; s++)
                sink ^= (uint8_t)*s;
        }
        (void)sink;
        macho_exports_free(exps, nexps);
    }
    macho_xref *xrefs;
    size_t nxrefs;
    if (macho_xrefs(&m, 0, 0, &xrefs, &nxrefs) == 0)
        free(xrefs);
    uint64_t *funcs;
    size_t nfuncs;
    if (macho_discover_funcs(&m, &funcs, &nfuncs) == 0) {
        for (size_t i = 0; i < nfuncs && i < 8; i++) {
            const struct section_64 *sec = macho_section_at_vm(&m, funcs[i]);
            if (!sec)
                continue;
            uint64_t end = sec->addr + sec->size;
            if (i + 1 < nfuncs && funcs[i + 1] < end)
                end = funcs[i + 1];
            macho_cfg cfg;
            if (macho_build_cfg(&m, funcs[i], end, &cfg) == 0)
                macho_cfg_free(&cfg);
        }
        free(funcs);
    }
    for (int i = 1; i <= m.nsects; i++) {
        const uint8_t *d = macho_section_data(&m, m.sects[i]);
        volatile uint8_t sink = 0;
        for (uint64_t j = 0; d && j < m.sects[i]->size; j++)
            sink ^= d[j];
        (void)sink;
    }
    for (size_t i = 0; i < m.nsorted; i++) {
        uint64_t avail;
        macho_vm_bytes(&m, m.syms[i].addr, &avail);
    }
    macho_close(&m);
    return 0;
}
