# Multiverse

Multiverse creates isolated copies of a running [Virtax](https://virtax.dev) cluster. Each copy, or branch, can keep its TCP connections open. You can mirror live HTTP traffic, inject kernel-level network faults, and bisect failures without changing your application.

[Quickstart](#quickstart) · [Shadow](#traffic-shadowing) · [Bisect](#automated-bisection) · [Demos](#demos) · [Results](#test-results) · [How it works](#how-it-works)

## Quickstart

On your Linux x86-64 Virtax host, export `VIRTAX_API` and `VIRTAX_API_KEY`.

### First-time setup and build requirements

Make sure that the Virtax cluster is running.

- Install stable Rust with rustfmt, Clippy, and the `x86_64-unknown-linux-musl` target.
- Install Clang with BPF support, Linux UAPI and libbpf headers, `protoc`, and `musl-gcc`.
- Install Python 3.11 or later and Bash. For shell linting, install ShellCheck.

Add the Multiverse guest service to your Virtax `cluster.toml` file.

```toml
[[cluster.guest_services]]
name = "multiverse"
image = "ghcr.io/rhedwan/multiverse-guestd:v0.3.0"
command = ["/bin/multiverse-guestd"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
```

Apply the configuration from your Virtax installation directory.

```bash
./virtax-install up cluster.toml
```

From the repository root, build and test Multiverse. Then install the command-line tool.

```bash
scripts/test-all.sh
cp target/release/multiverse /usr/local/bin/
```

### Start the cluster

From the repository root, start the [three-node key-value cluster](examples/kv-cluster.toml). Keep this shell open for cleanup.

```bash
state="$(mktemp -d)/state.json"
multiverse --state "$state" up examples/kv-cluster.toml --branch main
multiverse --state "$state" top --probe "/bin/mv-kv probe"
```

In the dashboard, press `f` to fork `main`. Use `Up` or `Down` to select the new branch. Press `i` to isolate a node, `h` to clear the fault, and `q` to exit.

### All dashboard keys

| Key | Action |
| --- | --- |
| `Up` / `Down` | Select a branch. |
| `[` / `]` or `Left` / `Right` | Select a node. |
| `f` | Fork the branch in the background. |
| `s` | Take a snapshot. |
| `i` | Isolate the node. |
| `l` | Add 25% packet loss, 80 ms of delay, and 20 ms of jitter. |
| `k` | Force-stop the node. |
| `h` | Clear all network faults on the branch. |
| `r` | Rewind to the parent snapshot or the latest snapshot. |
| `d` | Delete a non-root branch. |
| `p` | Toggle the application probe. |
| `q` | Restore the terminal and exit. |

### If an operation stops

Keep the original state file. Stop other operations on this cluster. Run these commands, then make sure that the application responds.

```bash
multiverse --state "$state" recover
multiverse --state "$state" status main
```

### Clean up

When you finish, delete all test branches, snapshots, and networks for this state file.

```bash
multiverse --state "$state" destroy --all
```

## Traffic shadowing

The `multiverse shadow` command mirrors HTTP traffic from a primary branch to one or more forked shadow branches. Multiverse sends each request directly into each private branch over Virtax tunnels.

The primary branch keeps serving callers without delay. Multiverse compares HTTP status codes, JSON response fields, latencies, and post-run database probes between `main` and each shadow branch. If a shadow branch diverges, `--auto-snapshot-on-diff` freezes that branch as a Virtax Point for later inspection.

Run a live mirroring proxy or replay a JSON request list against a newly forked shadow branch.

```bash
multiverse --state "$state" shadow \
  --primary main \
  --fork-shadow migration-shadow \
  --setup-cmd "db:psql -U app -d shop -c \"UPDATE public.orders SET amount = amount * 10 WHERE item = 'gpu-node';\"" \
  --node webapp \
  --port 8080 \
  --listen 127.0.0.1:18080 \
  --auto-snapshot-on-diff
```

Use `--ignore-json-fields` to skip fields such as timestamps or request IDs during comparison. If you want continuous integration to fail on divergence, pass `--fail-on-diff`.

## Automated bisection

The `multiverse bisect` command automates root-cause isolation across live Virtax forks. Each trial forks a clean cluster from a snapshot, runs an invariant command, and removes the temporary branch.

### Timeline bisection

Use `multiverse bisect timeline` to binary-search an ordered chain of snapshots. Multiverse finds the last passing snapshot and the first failing snapshot in logarithmic trials.

```bash
multiverse --state "$state" bisect timeline \
  --snapshots s0-clean,s1-healthy,s2-corrupted \
  --invariant "db:psql -U app -d shop -tAc 'SELECT sum(amount) < 500 FROM public.orders' | grep -qx t"
```

### Fault delta-debugging

Use `multiverse bisect faults` to minimize a list of candidate network faults with the `ddmin` algorithm. Multiverse tests subsets and complements across fresh cluster forks until it isolates the minimal failing fault set.

```bash
multiverse --state "$state" bisect faults \
  --from-snapshot snap-quorum \
  --faults faults.json \
  --invariant "etcd-1:/usr/local/bin/etcdctl --endpoints=http://127.0.0.1:2379 --dial-timeout=2s --command-timeout=2s put /bisect/probe ok"
```

### Surgical grey-failure faults

Multiverse supports fine-grained eBPF faults that target specific ports, packet counts, or time windows.

- Port-scoped and delayed partitions: `multiverse chaos partition <branch> <node-a> <node-b> --asymmetric --port 2380 --after-pkts 5`
- Periodic kernel link flapping: `multiverse chaos flap <branch> <node-a> --peer <node-b> --port 2380 --period-ms 2000 --down-ms 800`
- In-kernel TCP reset injection: `multiverse chaos reset <branch> <node> --peer <peer> --port 5432 --after-pkts 1`

## Demos

Run any demo from the repository root on an idle Virtax test worker. After each script finishes, it removes its test resources.

The [PostgreSQL 16 streaming replication demo](examples/postgres-replication.toml) runs unmodified `postgres:16-alpine` as a primary and hot standby. It forks the live physical WAL stream across three branches. One branch tests an asymmetric port-5432 split-brain, and another rewinds a `DROP TABLE` error.

```bash
./scripts/e2e-postgres-replication.sh
```

The [three-node etcd Raft demo](examples/etcd-cluster.toml) runs unmodified `quay.io/coreos/etcd:v3.5.17`. It forks a live cluster onto new subnets while keeping Gen-0 peer URLs. It then injects port-2380 partitions and TCP resets, rewinds the branch, and runs `multiverse bisect faults`.

```bash
./scripts/e2e-etcd-cluster.sh
```

The traffic shadowing and timeline bisection demo mirrors live HTTP requests across `postgres:16-alpine`, `valkey:8-alpine`, and `mv-webapp`. It detects a silent data migration change, captures an automatic snapshot, and bisects a three-snapshot timeline.

```bash
./scripts/e2e-shadow.sh
```

The key-value demo isolates the leader in [the three-node key-value cluster](examples/kv-cluster.toml). The isolated node rejects writes with HTTP `503` while the other two elect a new leader.

```bash
export MV_KV_IMAGE=ghcr.io/rhedwan/multiverse-kv:v0.3.0
./scripts/e2e-demo.sh
```

The [Postgres 16 and Valkey 8 demo](examples/postgres-valkey-app.toml) drops the `orders` table in one branch and blocks cache access in another. It then restores cache access and rewinds the first branch.

```bash
export MV_WEBAPP_IMAGE=ghcr.io/rhedwan/multiverse-webapp:v0.3.0
./scripts/e2e-postgres-valkey.sh
```

![Postgres and Valkey branches during a failed migration and a cache outage](docs/diagrams/postgres-valkey-fork.png)

### What the demos measure

The PostgreSQL replication demo records `walsender` PID `80` in `state=streaming` before the checkpoint. All three branches and the rewound branch keep PID `80` with zero WAL reconnects while streaming isolated transactions.

The three-node `etcd` demo keeps linearizable quorum reads and writes across forked subnets without changing `etcd` peer URLs. In the delta-debugging step, `multiverse bisect faults` removes two noise faults and isolates the exact two port-2380 partitions that break leader quorum.

The `mv-webapp` client keeps one connection each to `postgres:16-alpine` and `valkey:8-alpine`. Both `e2e-postgres-valkey.sh` and `e2e-shadow.sh` complete with zero TCP reconnects on `main` and every forked branch.

## Test results

The Linux KVM test worker had 2 vCPUs and 7,936 MiB of memory. The `v0.3.0` end-to-end suites ran on Virtax `0.1.19` with `multiverse-guestd:v0.3.0`.

| Suite | Target workload | Key measured result |
| --- | --- | --- |
| `e2e-postgres-replication.sh` | Unmodified `postgres:16-alpine` primary + hot standby | Cut 1,546 ms, fork 857 ms, rewind 1,048 ms, same `walsender` PID across 3 branches |
| `e2e-etcd-cluster.sh` | Unmodified 3-node `quay.io/coreos/etcd:v3.5.17` | Cut 1,541 to 2,704 ms, fork 1,309 to 2,501 ms, rewind 2,170 ms, `ddmin` isolated 2-fault quorum culprit |
| `e2e-shadow.sh` | `postgres:16-alpine` + `valkey:8-alpine` + `mv-webapp` | Tunnel HTTP 7.9 to 13.4 ms, 0 TCP reconnects, auto-snapshot on diff, timeline bisect 8,394 ms (3 trials) |
| `e2e-demo.sh` | 3-node `mv-kv` quorum cluster | 0 TCP reconnects across 3 branches, leader isolation, targeted loss, rewind 2,015 ms |
| `e2e-postgres-valkey.sh` | `postgres:16-alpine` + `valkey:8-alpine` + `mv-webapp` | 0 TCP reconnects, cache partition + heal, `DROP TABLE` SQLSTATE `42P01`, rewind 2,416 ms |

Across all three-branch runs (`2,304` to `2,688 MiB` allocated guest memory), worker `host_in_use` stayed flat at `2,654 MiB` because Virtax shares unmodified memory pages through copy-on-write.

### Baseline benchmark and hardening suites

The earlier baseline benchmark ran on the same worker under Virtax `0.1.17`. The key-value cluster gives its leader a time limit called a lease. On a two-vCPU worker, the default 2,200 ms lease was too short in three parallel tests, so the 25-run suite used a 6,000 ms lease.

| Test | Passed |
| --- | ---: |
| Three parallel restores, default 2,200 ms lease | 2/5 |
| Five key-value scenarios, 6,000 ms lease | 25/25 |
| Key-value demo | 5/5 |
| Postgres and Valkey demo | 5/5 |
| Recovery after injected failures | 32/32 |

The 6,000 ms tests covered single forks, three parallel forks, depths 3 and 5, and repeated snapshots. Times are in milliseconds.

| Operation | Samples | Min | Median | Mean | Max |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cold boot to readiness | 5 | 7,463 | 8,119 | 8,284.4 | 9,585 |
| Single fork to readiness | 5 | 1,800 | 2,073 | 2,016.6 | 2,146 |
| Three parallel forks to readiness | 5 | 3,624 | 4,592 | 4,388.4 | 4,700 |
| Fifth fork to readiness | 5 | 2,098 | 2,170 | 2,268.4 | 2,493 |
| Full checkpoint | 65 | 1,317 | 1,883 | 1,921.5 | 2,944 |
| Time from blocking traffic to release | 65 | 530 | 833 | 856.3 | 1,698 |

Median ICMP round trips took 0.704 ms without address translation (25 windows) and 0.720 ms with translation (55 windows, zero packet loss).

Recovery tests covered `SIGKILL` during a snapshot, `SIGTERM` during a fork, `SIGINT` during a rewind, and five repeated rewinds. The `v0.3.0` build passed 75 Rust tests, 11 Python tests, Clippy with warnings as errors, and ShellCheck. Linux TCX tests in network namespaces also passed port-scoped drops, trigger-after-N, periodic flapping, and in-kernel TCP RST on translated sockets.

## How it works

Virtax gives each branch new IP addresses and blocks packets that use the old ones. Multiverse runs small eBPF programs inside the Linux kernel to translate between the two. Open connections keep their old addresses while the network sees the new ones.

![Why Virtax blocks packets with old IP addresses](docs/diagrams/the-problem.png)

Multiverse pauses all virtual machines (VMs) before it saves their memory and disks. Because queued packets and timing affect the snapshot, a transaction can be complete on one VM and pending on another.

![Multiverse architecture and branch networks on Virtax](docs/diagrams/architecture.png)

### Network and checkpoint details

Each branch gets a `/24` network within `10.64.0.0/10`. Nodes keep their `--known-as` DNS names and the last number in their IP address. Multiverse skips reserved networks and stops before index 16,000.

For each new snapshot, the coordinator assigns a unique ID, blocks peer traffic on `eth0`, and pauses all VMs. Virtax saves each VM as a Point. The coordinator resumes the parents, restores traffic, and tests their health.

The `multiverse recover` command uses a journal with advisory locks to clean up interrupted runs. The `multiverse rewind` command tests the replacement branch before it removes the old machines.

### How the guest service preserves TCP connections

![How the guest service translates incoming and outgoing TCP packets](docs/diagrams/tcp-preservation.png)

The static `multiverse-guestd` binary loads `mv_tc_egress` and `mv_tc_ingress` through `aya` and Linux netlink. The service keeps old IPs on `lo` and stores up to 256 previous IPv4 prefixes per guest. The eBPF programs rewrite addresses and update checksums with `bpf_l3_csum_replace` and `bpf_l4_csum_replace`.

When a chaos rule matches a packet, the eBPF hook can drop it or apply periodic flapping through `bpf_ktime_get_ns`. The hook can also trigger after `N` packets or rewrite TCP flags to `RST|ACK` with `bpf_l4_csum_replace`.

Multiverse is a Rust project for the Virtax Holiday Hackathon.
