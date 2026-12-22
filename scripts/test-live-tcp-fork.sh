#!/usr/bin/env bash
set -euo pipefail
source /etc/profile.d/virtax.sh

cleanup_ids_m=()
cleanup_ids_p=()
cleanup_ids_n=()
cleanup_ids_d=()

cleanup() {
  echo "=== CLEANUP ==="
  for m in "${cleanup_ids_m[@]:-}"; do
    [ -n "$m" ] && vx machine stop "$m" --force --wait >/dev/null 2>&1 || true
    [ -n "$m" ] && vx machine remove "$m" --disks all >/dev/null 2>&1 || true
  done
  for p in "${cleanup_ids_p[@]:-}"; do
    [ -n "$p" ] && vx point remove "$p" >/dev/null 2>&1 || true
  done
  for d in "${cleanup_ids_d[@]:-}"; do
    [ -n "$d" ] && vx disk remove "$d" >/dev/null 2>&1 || true
  done
  for n in "${cleanup_ids_n[@]:-}"; do
    [ -n "$n" ] && vx network remove "$n" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

echo "=== 1. PREPARE BASE PYTHON IMAGE DISK ==="
BASE_DISK=$(vx disk from-image docker.io/library/python:3.12-alpine --name mv-tcp-base --json | jq -r .id)
cleanup_ids_d+=("$BASE_DISK")
vx disk wait "$BASE_DISK"

D_SRV0=$(vx disk copy "$BASE_DISK" --name mv-srv0-boot --json | jq -r .id)
D_CLI0=$(vx disk copy "$BASE_DISK" --name mv-cli0-boot --json | jq -r .id)
vx disk wait "$D_SRV0"
vx disk wait "$D_CLI0"

echo "=== 2. CREATE GEN-0 NETWORK (10.64.1.0/24) ==="
NET0=$(vx network create --name mv-gen0 --range 10.64.1.0/24 --json | jq -r .id)
cleanup_ids_n+=("$NET0")

SRV_PY='
import socket, os, sys
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("10.64.1.10", 7000))
srv.listen(8)
open("/tmp/server.log", "w").write(f"LISTENING 10.64.1.10:7000 pid={os.getpid()}\n")
conn, addr = srv.accept()
count = 0
with open("/tmp/server.log", "a", buffering=1) as log:
    log.write(f"ACCEPTED {addr}\n")
    buf = b""
    while True:
        chunk = conn.recv(1024)
        if not chunk:
            log.write("CLIENT_EOF\n")
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            count += 1
            host = socket.gethostname()
            reply = f"PONG {line.decode().strip()} srv_count={count} host={host}\n"
            conn.sendall(reply.encode())
            log.write(f"SERVED count={count} host={host} line={line.decode().strip()}\n")
'

CLI_PY='
import socket, time, os, sys
time.sleep(1.5)
s = socket.create_connection(("10.64.1.10", 7000), timeout=10.0)
s.settimeout(8.0)
seq = 0
with open("/tmp/client.log", "w", buffering=1) as log:
    log.write(f"CONNECTED fd={s.fileno()} local={s.getsockname()} remote={s.getpeername()} pid={os.getpid()}\n")
    buf = b""
    while True:
        seq += 1
        t0 = time.monotonic()
        try:
            s.sendall(f"PING {seq}\n".encode())
            while b"\n" not in buf:
                chunk = s.recv(1024)
                if not chunk:
                    raise RuntimeError("EOF on persistent TCP socket")
                buf += chunk
            line, buf = buf.split(b"\n", 1)
            dt_ms = (time.monotonic() - t0) * 1000.0
            myhost = socket.gethostname()
            log.write(f"OK ts={time.time():.3f} seq={seq} myhost={myhost} rtt_ms={dt_ms:.1f} reply={line.decode().strip()}\n")
        except Exception as e:
            log.write(f"FATAL_DISCONNECT seq={seq} err={e!r}\n")
            sys.exit(2)
        time.sleep(0.25)
'

echo "=== 3. BOOT GEN-0 CLUSTER (srv-0=10.64.1.10, cli-0=10.64.1.11) WITH multiverse GUEST SERVICE ==="
SRV0=$(vx machine create "$D_SRV0" --name srv-0 --cpus 1 --memory 256M \
  --net "eth0=${NET0}:10.64.1.10" --known-as eth0=srv \
  --service multiverse --wait --json -- python3 -c "$SRV_PY" | jq -r .id)
cleanup_ids_m+=("$SRV0")

CLI0=$(vx machine create "$D_CLI0" --name cli-0 --cpus 1 --memory 256M \
  --net "eth0=${NET0}:10.64.1.11" --known-as eth0=cli \
  --service multiverse --wait --json -- python3 -c "$CLI_PY" | jq -r .id)
cleanup_ids_m+=("$CLI0")

sleep 4
echo "=== GEN-0 CLIENT LOG (PRE-FORK) ==="
vx machine fs read "$CLI0" /tmp/client.log | tail -n 10

echo "=== GEN-0 MULTIVERSE-GUESTD STATUS ==="
printf '\x08\x01' | vx machine call "$SRV0" multiverse /multiverse.agent.v1.Agent/GetStatus | strings || true
printf '\x08\x01' | vx machine call "$CLI0" multiverse /multiverse.agent.v1.Agent/GetStatus | strings || true

echo "=== 4. COORDINATED GLOBAL CUT: GEN-0 -> GEN-1 (10.64.2.0/24) ==="
T_CUT_START=$(date +%s%3N)
vx machine pause "$SRV0" --wait &
P1=$!
vx machine pause "$CLI0" --wait &
P2=$!
wait $P1 $P2

PSRV1=$(vx machine capture "$SRV0" --name p-srv-gen1 --json | jq -r .id)
PCLI1=$(vx machine capture "$CLI0" --name p-cli-gen1 --json | jq -r .id)
cleanup_ids_p+=("$PSRV1" "$PCLI1")

vx machine resume "$SRV0" --wait &
R1=$!
vx machine resume "$CLI0" --wait &
R2=$!
wait $R1 $R2
T_CUT_END=$(date +%s%3N)
echo "Global cut pause+capture+resume wall time: $((T_CUT_END - T_CUT_START)) ms"

vx point wait "$PSRV1" &
W1=$!
vx point wait "$PCLI1" &
W2=$!
wait $W1 $W2

NET1=$(vx network create --name mv-gen1 --range 10.64.2.0/24 --json | jq -r .id)
cleanup_ids_n+=("$NET1")

DSRV1=$(vx disk copy "$(vx point get "$PSRV1" --json | jq -r '.disks[] | select(.name=="boot") | .disk')" --name srv1-boot --json | jq -r .id)
DCLI1=$(vx disk copy "$(vx point get "$PCLI1" --json | jq -r '.disks[] | select(.name=="boot") | .disk')" --name cli1-boot --json | jq -r .id)
vx disk wait "$DSRV1" &
vx disk wait "$DCLI1" &
wait

T_FORK_START=$(date +%s%3N)
vx machine create "$DSRV1" --point "$PSRV1" --name srv-1 \
  --net "eth0=${NET1}:10.64.2.10" --known-as eth0=srv --wait --json | jq -r .id > /tmp/mv_srv1.id &
F1=$!
vx machine create "$DCLI1" --point "$PCLI1" --name cli-1 \
  --net "eth0=${NET1}:10.64.2.11" --known-as eth0=cli --wait --json | jq -r .id > /tmp/mv_cli1.id &
F2=$!
wait $F1 $F2
SRV1=$(cat /tmp/mv_srv1.id)
CLI1=$(cat /tmp/mv_cli1.id)
cleanup_ids_m+=("$SRV1" "$CLI1")
T_FORK_END=$(date +%s%3N)
echo "Gen-1 branch parallel wake time: $((T_FORK_END - T_FORK_START)) ms (now=$(date +%s.%3N))"

sleep 3

echo "=== CHECK GEN-0 PARENT LOG (POST-FORK) ==="
vx machine fs read "$CLI0" /tmp/client.log | tail -n 5
echo "=== CHECK GEN-1 BRANCH LOG (SAME PRE-FORK TCP SOCKET!) ==="
vx machine fs read "$CLI1" /tmp/client.log | tail -n 14
echo "=== CHECK GEN-1 SERVER LOG ==="
vx machine fs read "$SRV1" /tmp/server.log | tail -n 8
echo "=== CHECK GEN-1 MULTIVERSE-GUESTD STATS ==="
printf '\x08\x01' | vx machine call "$CLI1" multiverse /multiverse.agent.v1.Agent/GetFlowStats | xxd || true
printf '\x08\x01' | vx machine call "$SRV1" multiverse /multiverse.agent.v1.Agent/GetFlowStats | xxd || true

if vx machine fs read "$CLI1" /tmp/client.log | grep -q "host=srv-1"; then
  echo ">>> GEN-1 LIVE TCP SURVIVAL CONFIRMED (host=srv-1 on same pre-fork TCP socket)!! <<<"
else
  echo "!!! GEN-1 FAILED: did not see host=srv-1 !!!"
  echo "--- cli-1 stderr / journal / logs ---"
  vx machine logs "$CLI1" --tail 30 || true
  vx machine logs "$SRV1" --tail 30 || true
  exit 1
fi

echo "=== 5. RECURSIVE FORK TEST: GEN-1 -> GEN-2 (10.64.3.0/24) ==="
vx machine pause "$SRV1" --wait &
vx machine pause "$CLI1" --wait &
wait

PSRV2=$(vx machine capture "$SRV1" --name p-srv-gen2 --json | jq -r .id)
PCLI2=$(vx machine capture "$CLI1" --name p-cli-gen2 --json | jq -r .id)
cleanup_ids_p+=("$PSRV2" "$PCLI2")

vx machine resume "$SRV1" --wait &
vx machine resume "$CLI1" --wait &
wait

vx point wait "$PSRV2" &
vx point wait "$PCLI2" &
wait

NET2=$(vx network create --name mv-gen2 --range 10.64.3.0/24 --json | jq -r .id)
cleanup_ids_n+=("$NET2")

DSRV2=$(vx disk copy "$(vx point get "$PSRV2" --json | jq -r '.disks[] | select(.name=="boot") | .disk')" --name srv2-boot --json | jq -r .id)
DCLI2=$(vx disk copy "$(vx point get "$PCLI2" --json | jq -r '.disks[] | select(.name=="boot") | .disk')" --name cli2-boot --json | jq -r .id)
vx disk wait "$DSRV2" &
vx disk wait "$DCLI2" &
wait

vx machine create "$DSRV2" --point "$PSRV2" --name srv-2 \
  --net "eth0=${NET2}:10.64.3.10" --known-as eth0=srv --wait --json | jq -r .id > /tmp/mv_srv2.id &
vx machine create "$DCLI2" --point "$PCLI2" --name cli-2 \
  --net "eth0=${NET2}:10.64.3.11" --known-as eth0=cli --wait --json | jq -r .id > /tmp/mv_cli2.id &
wait

SRV2=$(cat /tmp/mv_srv2.id)
CLI2=$(cat /tmp/mv_cli2.id)
cleanup_ids_m+=("$SRV2" "$CLI2")

echo "Gen-2 branch wake done (now=$(date +%s.%3N))"
sleep 3
echo "=== CHECK GEN-2 RECURSIVE BRANCH LOG (ORIGINAL GEN-0 TCP SOCKET!) ==="
vx machine fs read "$CLI2" /tmp/client.log | tail -n 14
echo "=== CHECK GEN-2 NETWORK INTERFACES (eth0 + lo) ==="
vx machine exec "$CLI2" -- ip addr | grep -E "^[0-9]+:|inet "

if vx machine fs read "$CLI2" /tmp/client.log | grep -q "host=srv-2"; then
  echo ">>> GEN-2 RECURSIVE LIVE TCP SURVIVAL CONFIRMED (host=srv-2 on Gen-0 socket!)!! <<<"
else
  echo "!!! GEN-2 FAILED: did not see host=srv-2 !!!"
  exit 1
fi
