#!/bin/sh
# Prints the tools this image can run, one per line: "<tool><TAB><first line of
# its version output>". The Dockerfile writes it to /etc/codefix/runtimes, and
# the CodeFix agent lists exactly those lines in its prompt at the start of each
# run (agentic/cypherfix_codefix/sandbox_client.py read_runtimes).
#
# A tool is printed only when its version command really ran here, so the prompt
# can never promise a toolchain the image lacks. The candidates below include
# toolchains the image does not install today: they are listed the day a layer
# installs them, with no other change. A new toolchain not named here needs a
# line here too.

probe() {
    name=$1
    shift
    command -v "$1" >/dev/null 2>&1 || return 0
    out=$("$@" 2>&1 </dev/null) || return 0
    first=$(printf '%s\n' "$out" | sed -n 's/^[[:space:]]*//; /[^[:space:]]/{p;q;}')
    [ -n "$first" ] || return 0
    printf '%s\t%s\n' "$name" "$first"
}

probe node node --version
probe npm npm --version
probe npx npx --version
probe yarn yarn --version
probe pnpm pnpm --version
probe python3 python3 --version
probe pip3 pip3 --version
probe git git --version
probe rg rg --version
probe curl curl --version
probe make make --version
probe gcc gcc --version
probe g++ g++ --version
probe go go version
probe java java -version
probe mvn mvn --version
probe gradle gradle --version
probe ruby ruby --version
probe bundle bundle --version
probe php php --version
probe composer composer --version
probe dotnet dotnet --version
probe cargo cargo --version
probe jq jq --version
probe wget wget --version
probe unzip unzip -v
probe file file --version
exit 0
