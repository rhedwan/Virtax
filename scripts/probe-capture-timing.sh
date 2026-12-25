#!/usr/bin/env bash
# Measure what a guest observes when Virtax captures it while it runs.
# Starts one busybox machine that records CLOCK_MONOTONIC gaps, captures it
# several times, then prints the API latency, the guest's longest stall and
# any kernel messages logged around each capture. Removes what it makes.
set -euo pipefail
if [[ ${MV_DISPOSABLE_HOST:-} != 1 ]]; then
  echo "SKIPPED requires MV_DISPOSABLE_HOST=1 on a disposable Virtax worker" >&2
  exit 77
fi
rounds=${ROUNDS:-5}
tag="kiro-probe-$$"
cleanup() {
  set +e
  for m in $(vx machine list --json | jq -r --arg t "$tag" '.machines[] | select(.labels.probe==$t) | .id'); do
    vx machine stop "$m" >/dev/null 2>&1
    vx machine wait "$m" stopped >/dev/null 2>&1
    vx machine remove "$m" --disks all >/dev/null 2>&1
  done
  for p in $(vx point list --json | jq -r --arg t "$tag" '.points[] | select(.labels.probe==$t) | .id'); do
    vx point remove "$p" >/dev/null 2>&1
  done
  for d in $(vx disk list --json | jq -r --arg t "$tag" '.disks[] | select(.labels.probe==$t) | .id'); do
    vx disk remove "$d" >/dev/null 2>&1
  done
  for n in $(vx network list --json | jq -r --arg t "$tag" '.networks[] | select(.labels.probe==$t) | .id'); do
    vx network remove "$n" >/dev/null 2>&1
  done
}
trap cleanup EXIT

base=$(vx disk list --json | jq -r '.disks[] | select(.image=="docker.io/library/busybox:1.37" and .state=="ready") | .id' | head -1)
if [[ -z $base ]]; then
  base=$(vx disk from-image docker.io/library/busybox:1.37 --label probe=$tag --json | jq -r .id)
  vx disk wait "$base" >/dev/null
fi
boot=$(vx disk copy "$base" --label probe=$tag --json | jq -r .id)
vx disk wait "$boot" >/dev/null
net=$(vx network create --label probe=$tag --json | jq -r .id)
# The loop records the largest gap between two reads of /proc/uptime-free
# monotonic time, using busybox's `usleep` to tick every millisecond.
# shellcheck disable=SC2016
m=$(vx machine create "$boot" --memory 256M --net "eth0=$net" --label probe=$tag \
  --service multiverse --json --wait \
  --command /bin/sh --command -c --command '
    : > /tmp/ticks
    while true; do read -r up _ < /proc/uptime; echo "$up" >> /tmp/ticks; usleep 1000; done' | jq -r .id)
vx machine wait "$m" running >/dev/null
sleep 2
for i in $(seq 1 "$rounds"); do
  vx machine exec "$m" --no-terminal -- sh -c ': > /tmp/ticks; dmesg -c >/dev/null 2>&1 || true' >/dev/null
  sleep 0.5
  t0=$(date +%s%N)
  p=$(vx machine capture "$m" --label probe=$tag --json)
  t1=$(date +%s%N)
  pid=$(jq -r .id <<<"$p")
  made=$(jq -r '.made // "null"' <<<"$p")
  ready=$(jq -r '.ready // .state // "?"' <<<"$p")
  vx point wait "$pid" >/dev/null
  t2=$(date +%s%N)
  sleep 0.5
  # shellcheck disable=SC2016
  gap=$(vx machine exec "$m" --no-terminal -- awk 'NR>1{d=$1-p; if(d>m)m=d} {p=$1} END{printf "%.2f", m}' /tmp/ticks)
  kmsg=$(vx machine exec "$m" --no-terminal -- sh -c 'dmesg 2>/dev/null | tail -5' | tr '\n' '|')
  printf 'round=%s capture_api_ms=%s ready_ms=%s made=%s state_at_return=%s guest_max_gap_s=%s dmesg=%s\n' \
    "$i" $(( (t1 - t0) / 1000000 )) $(( (t2 - t0) / 1000000 )) "$made" "$ready" "$gap" "$kmsg"
done
vx machine exec "$m" --no-terminal -- uname -a
