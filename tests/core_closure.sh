#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${ODIN:-odin}
report=
while (($#)); do
    case $1 in
        --odin) compiler=$2; shift 2 ;;
        --report) report=$2; shift 2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
done
[[ -n $report ]] || { printf '%s\n' '--report is required' >&2; exit 2; }
mkdir -p -- "$(dirname -- "$report")"
work=$(mktemp -d "${TMPDIR:-/tmp}/auth-core-closure.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
mkdir "$work/core"
files=()
for source in "$root"/src/core/*.odin; do
    [[ $source != *_test.odin ]] || continue
    if grep '^import ' "$source" | grep -Ev '^import[[:space:]]+([[:alnum:]_]+[[:space:]]+)?"(core|base):[^"]+"[[:space:]]*$'; then
        printf 'Unexpected dependency in %s\n' "$source" >&2; exit 1
    fi
    if sed 's,//.*$,,' "$source" | grep -Eq 'context\.(user_ptr|allocator|temp_allocator|logger)'; then
        printf 'Implicit context dependency in %s\n' "$source" >&2; exit 1
    fi
    cp -- "$source" "$work/core/"
    files+=("$source")
done
cat > "$work/main.odin" <<'ODIN'
package main
import auth "core"
main :: proc() { assert(!auth.service_valid(nil)) }
ODIN
"$compiler" build "$work" -warnings-as-errors -out:"$work/consumer"
"$work/consumer"
linked=
if [[ $(uname -s) == Darwin ]]; then
    linked=$(otool -L "$work/consumer")
    if printf '%s' "$linked" | grep -Eiq 'libcurl|sqlite'; then
        printf 'Unexpected linked library: %s\n' "$linked" >&2; exit 1
    fi
fi
json_string() {
    local value=$1
    value=${value//\\/\\\\}; value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}; value=${value//$'\r'/\\r}; value=${value//$'\t'/\\t}
    printf '"%s"' "$value"
}
{
    printf '{"passed":true,"copied_files":%s,"files":{' "${#files[@]}"
    separator=
    for source in "${files[@]}"; do
        printf '%s' "$separator"; json_string "${source##*/}"
        printf ':"%s"' "$(shasum -a 256 "$source" | awk '{print $1}')"
        separator=,
    done
    printf '},"compiler":'; json_string "$("$compiler" version)"
    printf ',"linked_libraries":'; json_string "$linked"
    printf ',"scope":"build/import/link gate, not behavior certification"}\n'
} > "$report"
printf '%s\n' 'Physical core-only closure passed'
