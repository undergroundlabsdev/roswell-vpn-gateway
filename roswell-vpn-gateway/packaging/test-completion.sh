#!/bin/bash
# Tests the bash completion of the gateway's programs (D337) with the
# programs in <bin dir> ("make build" puts them in bin/), the way bash
# does it: bash-completion (Debian's package) loads the script from a
# completions directory by the program's name, and sudo's completion
# hands over to it. Needs bash-completion 2.12 or later.
# Usage: test-completion.sh <bin dir> <program>...   (the Makefile's CMDS)
set -u
BIN=$(cd "${1:?usage: test-completion.sh <bin dir> <program>...}" && pwd)
shift
PROGRAMS="$*"
[[ -n $PROGRAMS ]] || { echo "name the programs"; exit 2; }
SRC=$(cd "$(dirname "$0")" && pwd)
SCRIPT=$SRC/vgw.bash-completion
fail=0
bad() { echo "FAIL: $*"; fail=1; }

bash -n "$SCRIPT" || bad "bash -n"
# Every program is named on the script's complete line, and the package
# installs a completion file by its name.
named=" $(sed -n 's/.*complete -F _comp_cmd_roswell_vgw //p' "$SCRIPT") "
for p in $PROGRAMS; do
    [[ $named == *" $p "* ]] || bad "$p is not on the script's complete line"
    grep -Eq "dst: /usr/share/bash-completion/completions/$p([,}]|\$)" "$SRC/roswell-vpn-gateway.yaml" ||
        bad "the package installs no completion file for $p"
done
[[ -r /usr/share/bash-completion/bash_completion ]] || { echo "bash-completion is not installed"; exit 2; }

# The completions directory as the package lays it out: the script as vgw,
# the other names as links to it.
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
D=$T/data/bash-completion/completions
mkdir -p "$D" "$T/work"
cp "$SCRIPT" "$D/vgw"
for p in $PROGRAMS; do [[ $p == vgw ]] || ln -s vgw "$D/$p"; done
touch "$T/work/site.yaml" "$T/work/site.pem" "$T/work/other.txt"
mkdir "$T/work/sub"

export XDG_DATA_HOME=$T/data PATH=$BIN:/usr/bin:/bin
# shellcheck disable=SC1091
. /usr/share/bash-completion/bash_completion
cd "$T/work" || exit 2

# complete <line>: what Tab offers at the end of the line, sorted, on one line.
complete_line() {
    local line=$1
    COMP_LINE=$line COMP_POINT=${#line}
    read -ra COMP_WORDS <<<"$line"
    [[ $line == *' ' ]] && COMP_WORDS+=("")
    COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
    COMPREPLY=()
    local cmd=${COMP_WORDS[0]}
    _comp_complete_load "$cmd" "${COMP_WORDS[COMP_CWORD]}" "${COMP_WORDS[COMP_CWORD-1]}" >/dev/null 2>&1
    local spec func
    spec=$(complete -p -- "$cmd" 2>/dev/null) || spec=$(complete -p -- "${cmd##*/}" 2>/dev/null) ||
        { echo "(no completion for $cmd)"; return; }
    func=${spec#* -F }
    func=${func%% *}
    "$func" "$cmd" "${COMP_WORDS[COMP_CWORD]}" "${COMP_WORDS[COMP_CWORD-1]}"
    printf '%s\n' "${COMPREPLY[@]}" | sort | paste -sd' '
}

expect() {
    local got
    got=$(complete_line "$1")
    if [[ $got == "$2" ]]; then echo "ok   [$1] -> $got"; else bad "[$1] -> [$got], want [$2]"; fi
}

expect "vgw sh" "show"
expect "vgw show sta" "status"
expect "vgw cluster resolve " "mine theirs"
expect "vgw admin create bob --role " "admin auditor operator read-only superuser"
expect "vgw pki cert " "delete import issue show"
expect "vgw ping --c" "--count"
expect "vgw load " "other.txt revision site.pem site.yaml sub"
expect "vgw load si" "site.pem site.yaml"
expect "vgw bundle import s" "site.pem site.yaml sub"
expect "vgw capture --interface OUT-0001 --write si" "site.pem site.yaml"
expect "vgw vlan add enX1 " ""
expect "vgw show revision " ""
expect "$BIN/vgw sh" "show"
expect "sudo vgw sh" "show"
expect "sudo vgw show ike-log --" "--contains --interface --lines --other"
expect "sudo -u root vgw backup " "run status test"
expect "sudo vgw-init ap" "apply"
expect "vgw-init " "apply check confirm unit update version"
expect "vgw-init apply --" "--confirm-timeout --yes"
expect "vgw-watchdog " ""
expect "vgw-auth " ""
expect "sudo vgwd --o" "--once"

# Each service: its options as its own -h lists them.
for p in vgwd vgw-api vgw-web vgw-cluster vgw-setup; do
    want=$("$BIN/$p" -h 2>&1 </dev/null | sed -n 's/^  -\([a-z0-9-]*\).*/--\1/p' | sort | paste -sd' ')
    [[ -n $want ]] || bad "$p -h lists no option"
    expect "$p --" "$want"
    expect "$p " "$want"
done

# Without the program (not in PATH, not in /usr/sbin): nothing, and no error.
out=$(PATH=/usr/bin:/bin; complete_line "vgw-api -" 2>&1)
[[ $out == "" ]] || bad "no program: [$out]"

[[ $fail == 0 ]] && echo "all passed"
exit $fail
