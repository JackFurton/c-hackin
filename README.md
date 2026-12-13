# pry

[![CI](https://github.com/JackFurton/c-hackin/actions/workflows/ci.yml/badge.svg)](https://github.com/JackFurton/c-hackin/actions/workflows/ci.yml)

A binary analysis tool written from scratch in C: loaders, disassemblers and
analysis passes, no libbfd/capstone/LIEF. Mach-O on arm64 first, since that's
what this machine runs.

```
make            # debug build with ASan/UBSan
make release    # optimized, no sanitizers
make samples    # crackme targets in build/samples
make test       # smoke tests against nm/otool (macOS)
make fuzz       # libFuzzer, needs brew llvm; FUZZ_SECONDS=600 for longer
make difftest   # random words through pry and llvm-objdump; DIFF_WORDS, DIFF_SEED
```

```
pry [-a arch] <command> <file> [args]

info       header, arch, entry point, linked libraries
lc         every load command, in file order
sections   segments and the sections inside them
syms       symbol table sorted by address, imports with their dylib
imports    chained fixup imports with GOT and stub addresses
exports    exported symbols from the exports trie
funcs      function starts, which survive stripping
strings    C string literals (-a scans all data sections, -n min)
hex        hexdump: hex <file> <addr | symbol | seg,sect> [len]
disasm     arm64 disassembly: disasm <file> [addr | symbol | seg,sect] [count]
xrefs      cross-references to an address or symbol
cfg        control flow graph as Graphviz DOT: cfg <file> <func | addr>
```

Fat binaries pick the host's slice by default; `-a x86_64` picks another.

`disasm` covers the integer ISA (branches, PAC, LSE atomics, loads/stores, data
processing), scalar floating-point, and core AdvSIMD/NEON (modified immediates,
copy/permute/extract/table, across-lanes, 2-reg misc, and 3-same). Its output is
meant to be diffed against llvm-objdump, and on random words nothing it decodes
differs. On `/bin/zsh` it decodes 99.99% of instructions (3 real instructions
left as `.word`).

## Roadmap

1. Mach-O loader: done (fat/thin, symbols, function starts, exports trie)
2. ARM64 disassembler, differential-tested against `llvm-objdump`: integer, scalar FP, and core AdvSIMD/NEON done
3. Chained fixups and stubs: done (`pry imports`, stub calls resolve in `disasm`)
4. Function discovery, basic blocks, CFG, xrefs: done (`pry xrefs`, `pry cfg`)
5. ELF loader, x86-64 decoder
6. IR lifting and a decompiler
