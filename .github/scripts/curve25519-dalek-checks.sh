#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Keeps true the grounds on which deny.toml ignores RUSTSEC-2026-0620 for
# curve25519-dalek 4.1.3: the AVX-512 backend, the only one affected, is
# never built. 4.x selects it on a nightly compiler only; 5.x when a cfg,
# target features or a native target CPU ask for it. The advisory concerns
# points chosen by an attacker, which is what the server receives in OPAQUE.
#
# 1. None of the build settings that select that backend appears in a .cargo
#    directory at any depth (Cargo reads the one of the directory it builds
#    from), the workflows, composite actions (.github/actions), a
#    Dockerfile, a Cargo.toml, rust-toolchain.toml, a shell script or a
#    package.json (whose scripts may set RUSTFLAGS); a
#    nightly toolchain appears only in the Miri job of ci.yml and in the
#    fuzzing workflow, whose binaries are never shipped. Comment lines are
#    skipped.
# 2. No curve25519-dalek 5.x older than 5.1 (the fixed version) is in
#    Cargo.lock: the exception names the advisory, so it would cover them too.
#
# Usage: curve25519-dalek-checks.sh [repository root]   (default: .)
set -euo pipefail

root=${1:-.}
cd "$root"
status=0

# The files that may hold build settings, tracked or not (this script
# excepted: it names what it looks for).
files=()
while IFS= read -r file; do files+=("$file"); done < <(
    find . \( -name node_modules -o -name target -o -name .git \) -prune -o -type f \( \
        -path '*/.cargo/*' -o -path './.github/workflows/*' -o -path './.github/actions/*' \
        -o -name Dockerfile -o -name Cargo.toml -o -name rust-toolchain.toml \
        -o -name rust-toolchain -o -name '*.sh' -o -name package.json \
        \) ! -path './.github/scripts/curve25519-dalek-checks.sh' -print | sort
)
echo "files searched: ${#files[@]}"
# Witnesses: the search sees the workspace manifest, the toolchain file, the
# scripts of the deployment and the UI's package.json.
printf '%s\n' "${files[@]}" | grep -qx './Cargo.toml'
printf '%s\n' "${files[@]}" | grep -qx './rust-toolchain.toml'
printf '%s\n' "${files[@]}" | grep -qx './deploy/scripts/init.sh'
printf '%s\n' "${files[@]}" | grep -qx './apps/desktop/package.json'

# Prints "file:line:job:text" for every line that is not a comment. The job
# is the YAML key under `jobs:` for workflows, empty elsewhere.
lines() {
    awk '
        FNR == 1 { job = ""; in_jobs = 0 }
        /^[^[:space:]#]/ { in_jobs = ($0 ~ /^jobs:/); job = "" }
        in_jobs && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { job = $1; sub(/:$/, "", job) }
        /^[[:space:]]*#/ { next }
        { print FILENAME ":" FNR ":" job ":" $0 }
    ' "${files[@]}"
}

found=$(lines | grep -iE 'curve25519_dalek_backend|avx512|target-cpu[[:space:]"]*=[[:space:]"]*native' || true)
if [ -n "$found" ]; then
    echo "settings that may select curve25519-dalek's AVX-512 backend:"
    echo "$found"
    status=1
fi

nightly=$(lines | grep -i 'nightly' || true)
# Witness: the search does find the Miri job's nightly toolchain.
if ! echo "$nightly" | grep -qE '^\./\.github/workflows/ci\.yml:[0-9]+:miri:'; then
    echo "no nightly toolchain found in the Miri job: the search is broken"
    status=1
fi
refused=$(echo "$nightly" | grep -vE '^\./\.github/workflows/ci\.yml:[0-9]+:miri:|^\./\.github/workflows/fuzz\.yml:' | grep . || true)
if [ -n "$refused" ]; then
    echo "a nightly toolchain outside the Miri job and the fuzzing workflow:"
    echo "$refused"
    status=1
fi

# Every version of curve25519-dalek in the lock file.
versions=$(awk '
    /^\[\[package\]\]/ { name = "" }
    /^name = / { name = $3; gsub(/"/, "", name) }
    /^version = / && name == "curve25519-dalek" { v = $3; gsub(/"/, "", v); print v }
' Cargo.lock)
echo "curve25519-dalek in Cargo.lock: $(echo "$versions" | tr '\n' ' ')"
# Witness: the lock file is read.
if [ -z "$versions" ]; then
    echo "curve25519-dalek not found in Cargo.lock: the search is broken"
    status=1
fi
for version in $versions; do
    major=${version%%.*}
    rest=${version#*.}
    minor=${rest%%.*}
    if [ "$major" = 5 ] && [ "$minor" -lt 1 ]; then
        echo "curve25519-dalek $version is affected by RUSTSEC-2026-0620: update to 5.1 or later"
        status=1
    fi
done

exit "$status"
