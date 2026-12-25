# Multiverse

Fork a running distributed system on [Virtax](https://virtax.dev) without breaking its TCP connections.

Multiverse copies a live multi-VM cluster onto a fresh private network. Open PostgreSQL, Valkey, `etcd`, and peer TCP connections stay alive without changes to the applications. You can mirror HTTP traffic, set live breakpoints, inject kernel faults, hibernate branches to zero RAM, bisect failures, and rewind broken states.

[Demo](https://youtu.be/IkucMJwON88) · [Live CI](https://github.com/rhedwan/multiverse/actions/runs/51658073713) · [Problem](#why-live-cluster-forking-breaks-tcp) · [How it works](#how-it-works) · [Demos](#demos) · [Workflows](#branch-workflows) · [Results](#test-results) · [Quickstart](#quickstart).

Watch the [2-minute live demo](https://youtu.be/IkucMJwON88) on YouTube. You can also read [public GitHub Actions run 51658073713](https://github.com/rhedwan/multiverse/actions/runs/51658073713) running all seven suites on stock Virtax `0.1.20`.

[![Multiverse live demo](https://img.youtube.com/vi/IkucMJwON88/maxresdefault.jpg)](https://youtu.be/IkucMJwON88)

## Why live cluster forking breaks TCP

An ordinary VM snapshot gives each new VM a fresh IP. Open TCP sockets in the guest kernel still hold the old IPs. Virtax anti-spoofing filters drop packets with stale source IPs, so database pools and peer clusters break.

![Why Virtax blocks packets with old IP addresses](docs/diagrams/the-problem.png)

## How it works

Multiverse runs a coordinator on the host and a small guest service inside each VM. Each copied cluster, called a branch, gets a private `/24` network inside `10.64.0.0/10`. Nodes keep their `--known-as` DNS names and host octets. Virtax shares unmodified memory pages through copy-on-write (shared read-only pages until written).

![Multiverse architecture on Virtax](docs/diagrams/architecture.png)

### Coordinated capture and TCP translation

Before Virtax captures a Point (a saved VM memory and disk state), the coordinator blocks traffic on `eth0`. Each guest runs `sync()` to flush dirty buffers in 6 to 24 ms. Multiverse tracks capture depth per branch and stops new captures at the Virtax limit of 63 layers.

Inside each guest, `multiverse-guestd` loads two Linux eBPF (in-kernel packet processing) programs on `eth0`. It pins old IP addresses on `lo` and tracks up to 256 previous IPv4 prefixes per guest. Outbound and inbound eBPF hooks rewrite branch IPs and update checksums in the kernel. Unmodified applications keep using their Gen-0 sockets.

![Guest eBPF TCP packet translation](docs/diagrams/tcp-preservation.png)

## Demos

Run any demo from the repository root on an idle Virtax test worker. Each script deletes its branches, snapshots, and networks after it finishes.

- [PostgreSQL 16 streaming replication](examples/postgres-replication.toml): Forks a live primary and standby across three branches with zero WAL reconnects (`./scripts/e2e-postgres-replication.sh`).
- [Three-node etcd Raft cluster](examples/etcd-cluster.toml): Forks `quay.io/coreos/etcd:v3.5.17`, injects port-2380 faults, rewinds, and bisects quorum culprits (`./scripts/e2e-etcd-cluster.sh`).
- [Postgres 16 and Valkey 8 app](examples/postgres-valkey-app.toml): Drops `orders` in one branch, partitions cache in another, then heals and rewinds (`MV_WEBAPP_IMAGE=ghcr.io/rhedwan/multiverse-webapp:v0.4.0 ./scripts/e2e-postgres-valkey.sh`).
- Traffic shadowing and timeline bisect: Mirrors HTTP requests across Postgres, Valkey, and `mv-webapp`, freezes divergence, and bisects three snapshots (`./scripts/e2e-shadow.sh`).
- Coordinated hibernate and wake: Suspends a live PostgreSQL 16 branch to zero RAM, wakes it cleanly, and runs `multiverse park` (`./scripts/e2e-hibernate.sh`).
- [Three-node key-value cluster](examples/kv-cluster.toml): Isolates the leader so it returns HTTP `503` while the other two nodes elect a new leader (`MV_KV_IMAGE=ghcr.io/rhedwan/multiverse-kv:v0.4.0 ./scripts/e2e-demo.sh`).
- Live cluster breakpoints: Captures Valkey pending streams, an HTTP `500` response, PostgreSQL WAL lag, and an `etcd` leader election (`MV_DISPOSABLE_HOST=1 MV_WEBAPP_IMAGE=ghcr.io/rhedwan/multiverse-webapp:v0.4.0 python3 scripts/e2e-breakpoints.py --out breakpoints.json`).

![Postgres and Valkey branches during faults and rewind](docs/diagrams/postgres-valkey-fork.png)

PostgreSQL `walsender` PIDs, backend PIDs, Valkey client IDs, and `etcd` quorum sessions stay open. Every fork, hibernate cycle, and rewind finishes with zero TCP reconnects.

## Branch workflows

### Traffic shadowing

The `multiverse shadow` command mirrors HTTP requests from a primary branch to shadow branches over Virtax tunnels. The primary branch serves callers without delay. Multiverse compares HTTP status codes, JSON fields, latencies, and post-run database probes between branches.

```bash
multiverse --state "$state" shadow \
  --primary main \
  --fork-shadow migration-shadow \
  --setup-cmd "db:psql -U app -d shop -c \"UPDATE public.orders SET amount = amount * 10 WHERE item = 'gpu-node';\"" \
  --node webapp --port 8080 --listen 127.0.0.1:18080 --auto-snapshot-on-diff
```

If a shadow branch diverges, `--auto-snapshot-on-diff` freezes it as a Point for inspection. Pass `--ignore-json-fields` to skip volatile fields. If you want CI to stop on divergence, pass `--fail-on-diff`.

### Automated bisection and grey failures

The `multiverse bisect` command forks clean temporary clusters from snapshots and deletes each trial branch after testing. Each trial runs an invariant (a command that exits zero on healthy state). Use `bisect timeline` to binary-search ordered snapshots in logarithmic trials. Use `bisect faults` to isolate the minimal failing fault set with the `ddmin` algorithm.

```bash
multiverse --state "$state" bisect timeline \
  --snapshots s0-clean,s1-healthy,s2-corrupted \
  --invariant "db:psql -U app -d shop -tAc 'SELECT sum(amount) < 500 FROM public.orders' | grep -qx t"
```

Surgical eBPF faults target specific ports, packet counts, or time windows:

- Port-scoped and delayed partitions: `multiverse chaos partition <branch> <node-a> <node-b> --asymmetric --port 2380 --after-pkts 5`
- Periodic kernel link flapping: `multiverse chaos flap <branch> <node-a> --peer <node-b> --port 2380 --period-ms 2000 --down-ms 800`
- In-kernel TCP reset injection: `multiverse chaos reset <branch> <node> --peer <peer> --port 5432 --after-pkts 1`

### Coordinated hibernate, wake, and auto-park

The `multiverse hibernate` command blocks `eth0`, runs guest `sync()`, and suspends every VM to the Virtax pool. This step frees all worker RAM and vCPU used by the branch. The `multiverse wake` command restores all VMs in parallel while holding the gate closed until all peers wake. It then opens traffic across all nodes with zero TCP reconnects.

```bash
multiverse --state "$state" hibernate staging-branch
multiverse --state "$state" wake staging-branch
multiverse --state "$state" park --idle-secs 300 --exclude main
```

Use `multiverse park` to hibernate idle or aged non-root branches automatically.

### Live cluster breakpoints

When a condition matches on a live branch, the `multiverse breakpoint` command captures a full cluster snapshot. You can watch a JSON field, a shell exit code, or an HTTP status code over a Virtax tunnel. Pass `--held` to freeze the cluster and make sure that the condition holds before Multiverse publishes the snapshot. Each run writes a JSON receipt with the matched value, snapshot name, and captured Virtax Point IDs.

```bash
multiverse --state "$state" breakpoint main \
  --name replication-lag --node standby --held \
  --field bytes --gt 1024 -- \
  psql -U postgres -d app -qtAc \
  "SELECT json_build_object('bytes', coalesce(pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()), 0))"
```

If the condition does not match before `--timeout-ms`, Multiverse exits with a failure status and writes no snapshot.

## Test results

Public [GitHub Actions run 51658073713](https://github.com/rhedwan/multiverse/actions/runs/51658073713) passed all seven end-to-end suites and the Linux kernel TCX test. The runner used `ubuntu-26.04` (4 vCPUs, 15 GiB RAM, `/dev/kvm`) and stock Virtax `0.1.20`. Raw logs and JSON reports live in [results/](results/README.md).

| Suite | Target workload | Public GitHub Actions `ubuntu-26.04` result |
| --- | --- | --- |
| `e2e-postgres-replication.sh` | Unmodified `postgres:16-alpine` primary and standby | Fork 403 to 448 ms, rewind 420 ms, same `walsender` PID 76 across 3 branches |
| `e2e-hibernate.sh` | Unmodified `postgres:16-alpine` primary and standby | Hibernate 189 ms (0 worker RAM), wake 384 ms, same `walsender` PID 76, auto-park 210 ms |
| `e2e-shadow.sh` | `postgres:16-alpine`, `valkey:8-alpine`, `mv-webapp` | Replay and live proxy caught diff, 0 reconnects, `fs_sync` 5 to 10 ms, bisect 6,870 ms |
| `e2e-etcd-cluster.sh` | Unmodified 3-node `quay.io/coreos/etcd:v3.5.17` | 3-VM Raft fork 1,401 to 1,436 ms, rewind 671 ms, `ddmin` isolated 2 faults in 11 trials |
| `e2e-postgres-valkey.sh` | `postgres:16-alpine`, `valkey:8-alpine`, `mv-webapp` | 0 reconnects, cache partition and heal, `DROP TABLE` SQLSTATE `42P01`, rewind 2,055 ms |
| `e2e-demo.sh` | 3-node `mv-kv` quorum cluster | 0 reconnects across 3 branches, fork 1,889 ms, leader isolation, rewind 1,365 ms |
| `e2e-breakpoints.py` | Valkey 8, HTTP `500`, Postgres 16 WAL, `etcd v3.5.17` | Captured all 4 live events on sample 1 and isolated forks with 0 reconnects |

Across three-branch runs (`2,304` to `2,688 MiB` allocated guest memory), worker `host_in_use` stayed flat at `2,533 MiB`. Hibernating a two-VM branch dropped worker `allocated` memory from `1,536 MiB` to `768 MiB`. On Linux kernel TCX namespace tests, native median round trips took 36.4 us and translated round trips took 34.5 us with zero TCP retransmissions.

### Baseline latency and reliability

An earlier benchmark ran on a 2-vCPU, 7,936 MiB Linux KVM worker under Virtax `0.1.17`. The key-value leader uses a lease (a time limit on leadership). On two vCPUs, three parallel restores passed 2/5 runs at the default 2,200 ms lease. With a 6,000 ms lease, all 25 matrix runs passed. All 5/5 key-value demos, 5/5 Postgres and Valkey demos, and 32/32 crash-recovery runs passed too. Times are in milliseconds.

| Operation | Samples | Min | Median | Mean | Max |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cold boot to readiness | 5 | 7,463 | 8,119 | 8,284.4 | 9,585 |
| Single fork to readiness | 5 | 1,800 | 2,073 | 2,016.6 | 2,146 |
| Three parallel forks to readiness | 5 | 3,624 | 4,592 | 4,388.4 | 4,700 |
| Fifth recursive fork (Gen-5) | 5 | 2,098 | 2,170 | 2,268.4 | 2,493 |
| Full checkpoint | 65 | 1,317 | 1,883 | 1,921.5 | 2,944 |
| Gate closed to release | 65 | 530 | 833 | 856.3 | 1,698 |

Median ICMP round trips took 0.704 ms without translation (25 windows). With translation, they took 0.720 ms with zero packet loss (55 windows). The workspace passes 86 Rust unit tests, 11 Python tests, and Clippy with warnings as errors. Linux kernel TCX namespace tests also pass with zero TCP retransmissions.

### Upstream Virtax bug report

Live testing on Virtax `0.1.20` uncovered a memory resize bug, tracked in [boxd-sh/virtax#2027](https://github.com/boxd-sh/virtax/issues/2027) upstream. If a running VM shrinks below its live heap size, `vx machine resize` returns zero before `virtio_mem` unplugs guest pages. This mismatch leaves up to seven times the reported host memory in use and causes forked machines from captured points to stop after restore. Virtax maintainers reproduced all three parts and merged the shrink and restore fix in [boxd-sh/virtax#2040](https://github.com/boxd-sh/virtax/pull/2040) for Virtax `0.1.21`. The issue stays open for the cluster-rules update to `worker.memoryGiven` and point sizing.

## Quickstart

Export `VIRTAX_API` and `VIRTAX_API_KEY` on a Linux or macOS machine that can reach your Virtax API. Make sure that Virtax is running.

### Guest service and CLI build

Add the public guest service to your Virtax `cluster.toml` file. Then run `./virtax-install up cluster.toml` from your Virtax installation directory.

```toml
[[cluster.guest_services]]
name = "multiverse"
image = "ghcr.io/rhedwan/multiverse-guestd:v0.4.0"
command = ["/bin/multiverse-guestd"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
```

On Linux x86-64, install the prebuilt static CLI from the [v0.4.0 release](https://github.com/rhedwan/multiverse/releases/tag/v0.4.0), or build from source with stable Rust and `protoc`.

```bash
curl -fsSL https://github.com/rhedwan/multiverse/releases/download/v0.4.0/multiverse-v0.4.0-linux-x86_64.tar.gz \
  | sudo tar -xz -C /usr/local/bin multiverse
```

To build only the CLI from source on Linux or macOS, run these commands from the repository root.

```bash
cargo build --locked -p multiverse-cli --release
cp target/release/multiverse /usr/local/bin/
```

To rebuild `multiverse-guestd` and run `scripts/test-all.sh` on Linux x86-64, install these extra tools:

- Rustfmt, Clippy, and the `x86_64-unknown-linux-musl` target.
- Clang with BPF support, Linux UAPI and libbpf headers, and `musl-gcc`.
- Python 3.11 or later, Bash, and ShellCheck.

### Start a cluster and open the dashboard

From the repository root, start the [three-node key-value cluster](examples/kv-cluster.toml) and launch `multiverse top`. Keep this shell open for cleanup.

```bash
state="$(mktemp -d)/state.json"
multiverse --state "$state" up examples/kv-cluster.toml --branch main
multiverse --state "$state" top --probe "/bin/mv-kv probe"
```

| Key | Action |
| --- | --- |
| `Up` / `Down` | Select a branch. |
| `[` / `]` or `Left` / `Right` | Select a node. |
| `f` / `s` | Fork the branch or take a snapshot. |
| `z` | Hibernate or wake the selected branch. |
| `i` / `l` / `k` | Isolate a node, add loss and delay, or force-stop it. |
| `h` / `r` | Clear all faults or rewind to a snapshot. |
| `d` / `p` / `q` | Delete a branch, toggle probes, or exit. |

### Recovery and cleanup

If an operation stops midway, keep the state file and stop other operations on this cluster. Run `recover` and `status` to finish cleanup. When you finish testing, delete all branches, snapshots, and networks for that state file.

```bash
multiverse --state "$state" recover
multiverse --state "$state" status main
multiverse --state "$state" destroy --all
```

Multiverse is a Rust project for the Virtax Holiday Hackathon.
