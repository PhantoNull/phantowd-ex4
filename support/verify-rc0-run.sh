#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu
export GIT_NO_REPLACE_OBJECTS=1

if [ "$#" -ne 4 ]; then
    echo "Usage: $0 EXTRACTED-ARTIFACT-DIR EXACT-CHECKOUT RUN-ID RUN-ATTEMPT" >&2
    exit 2
fi
for number in "$3" "$4"; do
    case "$number" in
        ''|0*|*[!0123456789]*) echo 'Run ID and attempt must be positive decimal integers' >&2; exit 2 ;;
    esac
done
run_id=$3
attempt=$4
if [ ! -d "$1" ] || [ -L "$1" ]; then
    echo 'A regular directory of extracted RC0 artifacts is required' >&2
    exit 1
fi
artifacts=$(realpath -- "$1")
cd -- "$2"
checkout=$(pwd -P)
if [ "$(git rev-parse --show-toplevel)" != "$checkout" ]; then
    echo 'Use the root of the exact trusted RC0 checkout' >&2
    exit 1
fi
commit=$(git rev-parse --verify 'HEAD^{commit}')
tree=$(git rev-parse --verify "$commit^{tree}")
if ! git diff --quiet "$commit" -- support .github/workflows/rc0-reproducibility.yml; then
    echo 'The RC0 verification tools must match the exact checkout' >&2
    exit 1
fi
workflow=$(git show "$commit:.github/workflows/rc0-reproducibility.yml")
case "$workflow" in
    *'--verify-trial-preparation-boot '*) trial_check=trial-preparation-boot ;;
    *'--verify-trial-post-reboot '*) trial_check=trial-post-reboot ;;
    *) echo 'The recorded RC0 workflow has no supported update-trial comparison' >&2; exit 1 ;;
esac

checker=support/rc0-reproducibility-receipt.sh
comparison="$artifacts/phantowd-rc0-reproducibility-$attempt"
receipt="$comparison/rc0-reproducibility.txt"
if [ ! -f "$receipt" ] || [ -L "$receipt" ] || [ -L "$comparison" ]; then
    echo 'A regular hosted full RC0 comparison receipt is required' >&2
    exit 1
fi
images="$artifacts/phantowd-rc0-images-$attempt"
reproduced=$(sh "$checker" "$images-one" "$images-two" "$run_id" "$attempt")
if ! printf '%s\n' "$reproduced" | cmp -s -- "$receipt" -; then
    echo 'The locally reconstructed comparison differs from the hosted receipt' >&2
    exit 1
fi

for lane in one two; do
    for evidence in mixed:mixed-resources "$trial_check:update-trial" network-trial:network-trial \
        cooling-hold:cooling-hold initial-recovery:initial-recovery tls-persistence:tls-persistence nas-restore:nas-restore; do
        sh "$checker" "--verify-${evidence%%:*}" \
            "$artifacts/phantowd-rc0-${evidence#*:}-$attempt-$lane" "$receipt" "$run_id" "$attempt" "$lane" >&2
    done
done

digest=$(printf '%s\n' "$reproduced" | sha256sum)
printf '%s\n' format=phantowd-rc0-verified-run-v1 "commit=$commit" "tree=$tree" \
    "run_id=$run_id" "run_attempt=$attempt" lanes=one,two "comparison_sha256=${digest%% *}" \
    guest_reports_verified=14 flashable=no installable=no
