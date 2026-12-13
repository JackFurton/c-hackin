#!/usr/bin/env bash
# Checks pry against Apple's own tools on the sample binaries. macOS only.
set -uo pipefail
cd "$(dirname "$0")/.."

PRY=build/pry
S=build/samples/crackme0
failed=0

check() {
    local name=$1
    shift
    if "$@" >/dev/null 2>&1; then
        echo "ok    $name"
    else
        echo "FAIL  $name"
        failed=1
    fi
}

addrs() { "$PRY" funcs "$1" | grep -oE '^0x[0-9a-f]+'; }

check "syms match nm -n" \
    diff <("$PRY" syms $S | grep -E '^[0-9a-f]{16}' | awk '{print $1, $2, $3}') <(nm -n $S | grep -v ' U ')
check "sections match otool -l" \
    diff <("$PRY" sections $S | grep -oE '^ +\[ *[0-9]+\] +[^ ]+' | awk '{print $NF}') <(otool -l $S | awk '/sectname/ {print $2}')
check "load commands match otool -l" \
    diff <("$PRY" lc $S | awk '{print $3}') <(otool -l $S | awk '/^ +cmd / {print $2}')
check "imports name their dylib" grep -q '_strcmp  (libSystem.B.dylib)' <("$PRY" syms $S)
check "exports match dyld_info" \
    diff <(dyld_info -arch arm64 -exports $S | awk '/^ +0x/ { print $2 }' | sort) \
         <("$PRY" exports $S | awk '/^0x/ { print $3 }' | sort)
check "exports name stripped /bin/zsh functions" grep -qE '0x[0-9a-f]+ +[0-9]+ +_addbuiltins$' <("$PRY" funcs /bin/zsh)
check "entry point resolves to _main" grep -qE '^entry +0x[0-9a-f]+  _main$' <("$PRY" info $S)
check "funcs survive strip" diff <(addrs $S) <(addrs $S.stripped)
check "stripped funcs are unnamed" grep -q '2 functions, 2 without a symbol' <("$PRY" funcs $S.stripped)
check "strings finds literals" grep -q '"access granted"' <("$PRY" strings $S)
check "strings -a finds __const secret" grep -q '__TEXT,__const.*"hunter2"' <("$PRY" strings -a $S)
check "strings -a -n filters short runs" bash -c "! '$PRY' strings -a -n 8 '$S' | grep -q 'hunter2'"
check "hex resolves symbols" grep -qE '^[0-9a-f]{16}  ' <("$PRY" hex $S _main 16)
check "disasm resolves calls to symbols" grep -qE 'bl +0x[0-9a-f]+ <_check>$' <("$PRY" disasm $S _main)
check "disasm resolves stub calls" grep -qE 'bl +0x[0-9a-f]+ <_printf>$' <("$PRY" disasm $S _main)
check "disasm stops at the function's end" grep -qE ' ret$' <("$PRY" disasm $S _check | tail -1)
check "stripped disasm labels sub_" grep -qE '^sub_[0-9a-f]+:$' <("$PRY" disasm $S.stripped)
check "stripped disasm resolves stub calls" grep -qE 'bl +0x[0-9a-f]+ <_strcmp>$' <("$PRY" disasm $S.stripped)
check "imports match dyld_info" \
    diff <(dyld_info -arch arm64 -fixups $S | awk '/bind / { sub(/^.*\//, "", $5); print tolower($3), $5 }' | sort) \
         <("$PRY" imports $S | awk '/^(0x|-)/ { sub(/^0x0*/, "0x", $2); print tolower($2), $3 }' | sort)
check "imports survive strip" diff <("$PRY" imports $S) <("$PRY" imports $S.stripped)
check "arm64e auth stubs resolve" grep -qE '0x[0-9a-f]+ +0x[0-9a-f]+ +_strcoll +\(libSystem\.B\.dylib\)' <("$PRY" imports /bin/ls)
check "xrefs finds string via adrp+add" bash -c 'a=$("'"$PRY"'" strings -a "'"$S"'" | awk "/hunter2/ {print \$1}"); "'"$PRY"'" xrefs "'"$S"'" "$a" | grep -qE "data +_check\+0x"'
check "xrefs finds calls to local function" grep -qE 'call +_main\+0x.+bl +0x[0-9a-f]+ <_check>' <("$PRY" xrefs $S _check)
check "xrefs finds calls to imported stub" grep -qE 'call +_check\+0x.+bl +0x[0-9a-f]+ <_strcmp>' <("$PRY" xrefs $S _strcmp)
check "xrefs finds GOT data read in /bin/ls" grep -qE 'read +sub_[0-9a-f]+\+0x' <("$PRY" xrefs /bin/ls ___stderrp)
check "cfg emits Graphviz digraph for _main" grep -q '^digraph "_main" {' <("$PRY" cfg $S _main)
check "cfg recovers branch and fallthrough edges" bash -c '"'"$PRY"'" cfg "'"$S"'" _main | grep -q "label=\"taken\"" && "'"$PRY"'" cfg "'"$S"'" _main | grep -q "label=\"fallthrough\""'
check "cfg handles stripped sub_ targets" bash -c 'f=$("'"$PRY"'" funcs "'"$S"'.stripped" | awk "/^0x/ {print \$3; exit}"); "'"$PRY"'" cfg "'"$S"'.stripped" "$f" | grep -q "^digraph \"sub_"'
check "disasm refuses x86_64" bash -c "! '$PRY' -a x86_64 disasm /bin/ls 2>/dev/null"
check "fat file picks requested slice" grep -qE '^arch +x86_64$' <("$PRY" -a x86_64 info /bin/ls)
check "missing slice is an error" bash -c "! '$PRY' -a i386 info /bin/ls"
check "non-Mach-O is rejected" bash -c "'$PRY' info Makefile 2>&1 | grep -q 'not a Mach-O'"

exit $failed
