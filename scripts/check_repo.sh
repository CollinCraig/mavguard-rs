#!/usr/bin/env bash
# Repository hygiene gate. Run before every commit:
#
#   scripts/check_repo.sh
#
# Scans every file git would publish (tracked files plus untracked files that
# are not ignored) and fails on:
#   1. the Unicode em dash (U+2014), which this project does not use
#   2. machine-specific paths (home directories, drive letters, WSL mounts)
#   3. private, link-local or carrier-grade NAT addresses and tailnet names
#   4. anything that looks like a credential
#   5. email addresses
#   6. build or simulator artifacts that should never be committed
#
# The patterns below are assembled from pieces so that this file passes its
# own checks.

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

fail=0
report() {
    echo "FAIL: $1"
    fail=1
}

mapfile -t files < <(git ls-files --cached --others --exclude-standard)
if [ "${#files[@]}" -eq 0 ]; then
    echo "no files to check"
    exit 1
fi

# 1. Em dash, matched by its UTF-8 bytes.
emdash=$(printf '\342\200\224')
if LC_ALL=C grep -n -I -F -- "$emdash" "${files[@]}" /dev/null; then
    report "em dash (U+2014) found"
fi

# 2 to 5. Text patterns, extended regular expressions.
home_dir='/(home|Users)/[A-Za-z0-9._-]+'
patterns=(
    "machine path|${home_dir}/|[A-Za-z]:[\\/]+Users[\\/]|/mnt/[a-z]/"
    "private address|(^|[^0-9.])(10\.[0-9]+\.[0-9]+\.[0-9]+|192\.168\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+|169\.254\.[0-9]+\.[0-9]+|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+)([^0-9.]|\$)"
    "tailnet name|[A-Za-z0-9-]+\.ts\.net"
    "credential|BEGIN [A-Z ]*PRIVATE KEY|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}"
    "credential assignment|(password|passwd|secret|api[_-]?key|token)[\"']?[[:space:]]*[:=][[:space:]]*[\"'][^\"']{6,}[\"']"
    "email address|[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"
)
for entry in "${patterns[@]}"; do
    label=${entry%%|*}
    regex=${entry#*|}
    if grep -n -I -i -E -- "$regex" "${files[@]}" /dev/null; then
        report "$label found"
    fi
done

# 6. Artifacts.
for f in "${files[@]}"; do
    case "$f" in
        target/* | */target/* | *.jsonl | *.tlog | *.tlog.raw | *.BIN | *.bin | eeprom.bin | \
            logs/* | terrain/* | mav.parm | *.o | *.rlib | *.so | *.exe)
            report "artifact tracked: $f"
            ;;
    esac
done

if [ "$fail" -ne 0 ]; then
    echo "repository check FAILED"
    exit 1
fi
echo "repository check passed: ${#files[@]} files, no em dashes, no machine paths, no private addresses, no credentials"
