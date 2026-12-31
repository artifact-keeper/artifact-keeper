#!/usr/bin/env bash
# add-swap.sh [size]: add a swapfile (12G by default) to a GitHub-hosted runner
# before a heavy rustc.
#
# The backend's largest rustc peaks near the VM's 15 GiB of RAM. A run that goes
# over it is not OOM-killed: the runner stops answering and the job ends with
# exit 143 and no useful log. The disk has room, so cold pages go there.
#
# Best effort: a failure is a ::warning::, never a red job.
set -uo pipefail

size="${1:-12G}"
swapfile=/ak-ci-swapfile
if sudo fallocate -l "$size" "$swapfile" \
  && sudo chmod 600 "$swapfile" \
  && sudo mkswap "$swapfile" >/dev/null \
  && sudo swapon "$swapfile"; then
  echo "added a ${size} swapfile"
else
  echo "::warning title=No extra swap::could not add ${swapfile}; this job runs with the image's default swap only."
fi
swapon --show || true
free -m || true
