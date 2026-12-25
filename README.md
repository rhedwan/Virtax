# Multiverse

Fork a running distributed system on [Virtax](https://virtax.dev) without breaking its TCP connections.

Multiverse copies a live multi-VM cluster onto a fresh private network. Open PostgreSQL, Valkey, `etcd`, and peer TCP connections stay alive without changes to the applications. You can mirror HTTP traffic, set live breakpoints, inject kernel faults, hibernate branches to zero RAM, bisect failures, and rewind broken states.

Every snapshot is checked, connection by connection, to be one instant of the cluster, and every fork proves it restored that instant before its network opens.

[Demo](https://youtu.be/IkucMJwON88) · [Live CI](https://github.com/rhedwan/multiverse/actions/runs/51658073713) · [Problem](#why-live-cluster-forking-breaks-tcp) · [How it works](#how-it-works) · [Consistent cuts](#every-snapshot-is-checked-to-be-one-instant) · [Demos](#demos) · [Workflows](#branch-workflows) · [Results](#test-results) · [Quickstart](#quickstart) · [Built during the hackathon](#built-during-the-hackathon).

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

### Every snapshot is checked to be one instant

A cluster snapshot is one Virtax Point per machine. If machine B's Point holds bytes that machine A's Point has not sent yet, the fork starts in a state that never existed. The eBPF gate prevents that, and Multiverse also proves it for every snapshot, without an overlay and without changing the applications:

- Both eBPF hooks keep a ledger of every TCP connection between members, in TCP sequence space: the highest byte and ACK each guest sent and received through `eth0`. A receiver can never hold more than its sender emitted. The coordinator checks that for every connection, both directions, data and ACKs, and refuses to publish a cut that breaks it ([`cut.rs`](crates/multiverse-core/src/cut.rs)).
- Each guest reads its ledger again just before its gate opens. It must equal the reading the cut was checked with, so nothing crossed the gate while Virtax took the Point.
- A fork reads the ledger its Point holds before its own gate first opens, and is refused unless the digest matches the checked cut.

`--capture paused` (the default) pauses every member and resumes it once the pool holds its Point. `--capture running` never pauses a member: gates stay closed while Virtax freezes each machine, and each guest's own kernel log (`virtax_guest: resumed N`) tells the coordinator when its Point was taken. `--capture apart` captures members one after another with traffic in between, as a negative control. See [docs/consistent-cuts.md](docs/consistent-cuts.md).

[`bench-cut.py`](scripts/bench-cut.py) ran 48 captures of a live six-machine mesh in which every pair streams hash-chained records both ways over one TCP connection (15 connections, 30 streams). Each round forks the snapshot and checks that every stream in the fork kept its connection and its chain and kept delivering records:

| Capture | Published | Cut check | Forks where all 30 streams carried on | Gate closed, median (max) |
| --- | ---: | --- | ---: | ---: |
| `paused` (default) | 24 of 24 | 24 consistent | 24 of 24 | 1,253 ms (2,893 ms) |
| `running` | 14 of 16 | 14 consistent; 2 aborted when Virtax held machines past the 2 s gate budget | 14 of 14 | 1,140 ms (1,481 ms) |
| `apart` (control) | 8 of 8, marked inconsistent | 8 inconsistent, 30 violations each | 0 of 8 (forked with `--allow-inconsistent-cut`): no stream delivered another record | 551 ms (1,641 ms) |

All 46 forks restored exactly the ledger their cut was checked with. The kernel namespace test checks the same ledger on real Linux TCP across translated forks. Hardware, per-step timings and the raw rows are in [docs/consistent-cuts.md](docs/consistent-cuts.md#results).

## Demos

Run any demo from the repository root on an idle Virtax test worker. Each script deletes its branches, snapshots, and networks after it finishes.

- [PostgreSQL 16 streaming replication](examples/postgres-replication.toml): Forks a live primary and standby across three branches with zero WAL reconnects (`./scripts/e2e-postgres-replication.sh`).
- [Three-node etcd Raft cluster](examples/etcd-cluster.toml): Forks `quay.io/coreos/etcd:v3.5.17`, injects port-2380 faults, rewinds, and bisects quorum culprits (`./scripts/e2e-etcd-cluster.sh`).
- [Postgres 16 and Valkey 8 app](examples/postgres-valkey-app.toml): Drops `orders` in one branch, partitions cache in another, then heals and rewinds (`MV_WEBAPP_IMAGE=ghcr.io/rhedwan/multiverse-webapp:v0.4.0 ./scripts/e2e-postgres-valkey.sh`).
- Traffic shadowing and timeline bisect: Mirrors HTTP requests across Postgres, Valkey, and `mv-webapp`, freezes divergence, and bisects three snapshots (`./scripts/e2e-shadow.sh`).
- Coordinated hibernate and wake: Suspends a live PostgreSQL 16 branch to zero RAM, wakes it cleanly, and runs `multiverse park` (`./scripts/e2e-hibernate.sh`).
- [Three-node key-value cluster](examples/kv-cluster.toml): Isolates the leader so it returns HTTP `503` while the other two nodes elect a new leader (`MV_KV_IMAGE=ghcr.io/rhedwan/multiverse-kv:v0.4.0 ./scripts/e2e-demo.sh`).
- Live cluster breakpoints: Captures Valkey pending streams, an HTTP `500` response, PostgreSQL WAL lag, and an `etcd` leader election (`MV_DISPOSABLE_HOST=1 MV_WEBAPP_IMAGE=ghcr.io/rhedwan/multiverse-webapp:v0.4.0 python3 scripts/e2e-breakpoints.py --out breakpoints.json`).
- [Six-node streaming mesh](examples/mesh-cluster.toml): Checks the cut of every snapshot and that all 30 hash-chained streams carry on in every fork, for each capture mode (`MV_DISPOSABLE_HOST=1 ./scripts/with-test-guest.sh python3 scripts/bench-cut.py --out cut.json`).
- Migration rehearsal under live traffic: Runs `CREATE INDEX` and `CREATE INDEX CONCURRENTLY` on a 3-million-row table in two forks while the same requests go to production (`MV_DISPOSABLE_HOST=1 ./scripts/with-test-guest.sh ./scripts/e2e-migration.sh out/`).
- eBPF overhead: Measures latency and throughput natively, over a user-space overlay, at Gen-0 and in a translated fork (`MV_DISPOSABLE_HOST=1 ./scripts/with-test-guest.sh ./scripts/bench-net.sh out/`).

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

### Rehearse a migration under live traffic

`--during-cmd` runs a command on the shadow branch while the requests are mirrored, so a schema change meets the traffic it will meet in production. [`e2e-migration.sh`](scripts/e2e-migration.sh) adds an index to a 3,000,000-row `payments` table in two forks while 160 recorded payment writes and account lookups go to production and the fork:

```bash
multiverse --state "$state" shadow --primary main --fork-shadow index-plain \
  --node webapp --port 8080 --requests requests.json --during-after 10 \
  --during-cmd "db:psql -U app -d shop -c \"CREATE INDEX payments_account_idx ON public.payments (account)\""
```

| Migration in the fork | Ran for | Slowest fork write while it ran | Same write in production | Lookups afterwards (fork / production) |
| --- | ---: | ---: | ---: | ---: |
| `CREATE INDEX` | 5.0 s | 4,597 ms: the write waited for the SHARE lock | 13 ms | 9.9 ms / 218 ms |
| `CREATE INDEX CONCURRENTLY` | 16.9 s | 228 ms over 47 writes, none over 1 s | 50 ms | 6.2 ms / 175 ms |

Production answered every request with `200` in both runs and gained no index. The raw requests and timings are in [results/migration](results/migration/summary.json).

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

### eBPF translation overhead

[`bench-net.sh`](scripts/bench-net.sh) measures 64-byte TCP request/response latency and one-way bulk throughput between two 1-vCPU machines on the 2-vCPU test worker, one configuration at a time. The translated row reuses the connections opened at Gen-0, so eBPF rewrites both addresses of every packet in both directions (532,269 and 274,220 packets rewritten on the client during the run).

| Path | p50 latency | p99 latency | Bulk throughput |
| --- | ---: | ---: | ---: |
| Virtax machines without the guest service | 88 µs | 299 µs | 9,713 Mbit/s |
| Same machines over a minimal user-space TUN/UDP overlay | 116 µs (1.32×) | 338 µs | 452 Mbit/s (0.05×) |
| Multiverse Gen-0, eBPF attached, nothing rewritten | 102 µs (1.16×) | 340 µs | 8,469 Mbit/s (0.87×) |
| Multiverse fork, every packet rewritten | 97 µs (1.10×) | 310 µs | 8,114 Mbit/s (0.84×) |

The overlay is the cheapest kind that overlay-based forking needs: whole IP packets in UDP, with no per-packet bookkeeping. It loses TCP segmentation offload, which the in-kernel rewrite keeps. Raw cycles are in [results/net](results/net/summary.json).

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

Median ICMP round trips took 0.704 ms without translation (25 windows). With translation, they took 0.720 ms with zero packet loss (55 windows). The workspace passes 101 Rust unit tests, 11 Python tests, and Clippy with warnings as errors. Linux kernel TCX namespace tests also pass with zero TCP retransmissions.

### Upstream Virtax bug reports

Live testing on Virtax `0.1.20` and `0.1.21` and a source audit of `main` (`70e506c`) uncovered nineteen upstream bugs. Virtax maintainers reproduced all six reports from the first round (`#2027` and `#2088` through `#2092`). They shipped the `#2027` shrink and restore fix in [boxd-sh/virtax#2040](https://github.com/boxd-sh/virtax/pull/2040) inside Virtax `0.1.21`, and scheduled `#2088` through `#2092` for the next release.

| # | Issue | Area | Status | Finding |
| ---: | --- | --- | --- | --- |
| 1 | [boxd-sh/virtax#2027](https://github.com/boxd-sh/virtax/issues/2027) | Memory resize | Fixed in `0.1.21` ([#2040](https://github.com/boxd-sh/virtax/pull/2040)) | `vx machine resize` returns zero before `virtio_mem` unplugs pages. Host memory stays up to 7x over reported size and forked machines stop. |
| 2 | [boxd-sh/virtax#2088](https://github.com/boxd-sh/virtax/issues/2088) | Point disks | Reproduced | `vx machine create --point` accepts smaller or unrelated disks. Guests hit silent data corruption, root ext4 errors, and a 200 ms `virtio_blk` shrink loop. |
| 3 | [boxd-sh/virtax#2089](https://github.com/boxd-sh/virtax/issues/2089) | Secret points | Reproduced | `vx secret remove` and `vx secret store remove` ignore points. Forked machines drop environment secrets or read stale pre-rotation secret files. |
| 4 | [boxd-sh/virtax#2090](https://github.com/boxd-sh/virtax/issues/2090) | Secret revocation | Reproduced | `vx machine env` reports zero secret files. Removed secret files stay readable inside the running machine until stop and start. |
| 5 | [boxd-sh/virtax#2091](https://github.com/boxd-sh/virtax/issues/2091) | SSH gateway | Reproduced | `vx gateway allow --from` blocks new SSH connections. Active sessions from blocked addresses keep running. |
| 6 | [boxd-sh/virtax#2092](https://github.com/boxd-sh/virtax/issues/2092) | Egress DNS | Reproduced | `vx machine egress --rule "deny 0.0.0.0/0"` blocks outbound IPv4 traffic. The gateway resolver at `10.64.0.1:53` still forwards external UDP and TCP DNS queries. |
| 7 | [boxd-sh/virtax#2099](https://github.com/boxd-sh/virtax/issues/2099) | Pause and hibernate | Reported (`0.1.21`) | `pause`, `plug`, and `hibernate` deadlock a machine in `paused -> hibernated`. Virtax says `resume it first`, but refuses `vx machine resume`. |
| 8 | [boxd-sh/virtax#2100](https://github.com/boxd-sh/virtax/issues/2100) | Ingress hosts | Reported (`0.1.21`) | `vx host allow --from`, `vx host route`, and `vx host remove` do not cut open `http`, `tls`, or `pass` connections. Clients keep reaching the old machine. |
| 9 | [boxd-sh/virtax#2101](https://github.com/boxd-sh/virtax/issues/2101) | Worker DNS | Reported (`0.1.21`) | One machine holding 256 idle TCP sockets or 256 slow upstream UDP queries to `10.64.0.1:53` breaks DNS for machines on other networks. |
| 10 | [boxd-sh/virtax#2102](https://github.com/boxd-sh/virtax/issues/2102) | Host SNI and `h2` | Reported (`0.1.21`) | `vx host --mode http` accepts mismatched SNI and `Host` or HTTP/2 `:authority` values. Ingress skips `421` and copies untrusted `Host` into `X-Forwarded-Host`. |
| 11 | [boxd-sh/virtax#2109](https://github.com/boxd-sh/virtax/issues/2109) | Kernel memory release | Reported (`0.1.21`) | `releasePage` drops top-layer pages without a zero tombstone. `virtio-balloon` and `virtio-mem` restore wiped pre-capture memory (`194 MiB` with no resize) from frozen parent layers. |
| 12 | [boxd-sh/virtax#2110](https://github.com/boxd-sh/virtax/issues/2110) | Busy disk unplug | Reported (`0.1.21`) | Busy `vx machine unplug` clears `volume.open` while `volume.held` stays set. Same-worker `plug` hangs a second machine via VMM takeover, and `vx disk remove` deletes the mounted disk. |
| 13 | [boxd-sh/virtax#2111](https://github.com/boxd-sh/virtax/issues/2111) | Zone DNS | Reported (`0.1.21`) | `vx zone` accepts `*.zone CNAME` and silently strips it in ingress into empty `NOERROR` answers. Caller `CNAME` records also hide cluster-managed `vx host` `A` records. |
| 14 | [boxd-sh/virtax#2112](https://github.com/boxd-sh/virtax/issues/2112) | Certificate rotation | Reported (`0.1.21`) | Rotating secrets behind an imported certificate swaps live TLS without parsing PEM data. Bad PEM breaks TLS while `vx certificate get` keeps stale `hostnames`, `expires`, and `issued`. |
| 15 | [boxd-sh/virtax#2113](https://github.com/boxd-sh/virtax/issues/2113) | Kernel `writePages` | Reported (`main`) | `writePages` races with `mapRegion` and re-reads `region.memory` unlocked in `defer`. That underflows `Memory.laying` to `u32` max and hangs `virtax_memory_laid` forever. |
| 16 | [boxd-sh/virtax#2114](https://github.com/boxd-sh/virtax/issues/2114) | Kernel CoW freeze | Reported (`main`) | Concurrent `writtenPages` calls can clear `writable` bits while PTEs stay writable. `freezeRegion` skips those pages so guest writes corrupt a frozen layer. |
| 17 | [boxd-sh/virtax#2115](https://github.com/boxd-sh/virtax/issues/2115) | Kernel `put_away` | Reported (`main`) | `Away.readAway` has an `O_DIRECT` slot-reuse ABA race that can return another machine's data. `Away.order` also calls `Away.close` without draining lockless readers or `launch`. |
| 18 | [boxd-sh/virtax#2116](https://github.com/boxd-sh/virtax/issues/2116) | Kernel layer merge | Reported (`main`) | `merge.gather` calls `Away.bring` under the global module lock without room checks. It also copies pages past `merging.pages` so fault and migration reads disagree. |
| 19 | [boxd-sh/virtax#2117](https://github.com/boxd-sh/virtax/issues/2117) | Kernel fault accounting | Reported (`main`) | `fault.needed` returns `0` for write faults on zero tombstones and bypasses `keep`. If `put_away` is full, returning `1` on unwritten read faults hangs readers. |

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

On Linux x86-64, install the prebuilt static CLI from the [v0.4.0 release](https://github.com/rhedwan/multiverse/releases/tag/v0.4.0), or build from source with stable Rust and `protoc`. The release binary predates the [cut check](#every-snapshot-is-checked-to-be-one-instant) and its `--capture` modes. Build the CLI from source to use them.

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

## Built during the hackathon

Multiverse is an entry in the [Virtax Holiday Hackathon](https://virtax.dev/hackathon), which runs from 21 December 2026 to 2 January 2027. Everything in this repository was written during the hackathon, starting with the first commit on 22 December 2026. It runs on stock Virtax releases and changes nothing in Virtax. Third-party code is used only as dependencies under their own licenses: the Rust crates in `Cargo.lock`, the Linux and libbpf headers, and asciinema-player on the [terminal replay page](docs/site/index.html).

| Date | What was added |
| --- | --- |
| 22 December | The guest eBPF programs that rewrite member addresses in forks, the RST shield and the fault injector. The `multiverse-guestd` guest service. The coordinator with gated checkpoints, epoch leases and journaled recovery. The CLI, the `multiverse top` dashboard and the benchmark suite. The key-value and Postgres/Valkey demos, Linux CI and the kernel namespace tests. |
| 24 December | Grey failures (per port, after N packets, flapping links and TCP resets), `shadow` traffic mirroring and `bisect`. The PostgreSQL replication, `etcd` and shadow suites. Coordinated hibernate, wake and `park`. Live cluster breakpoints. The public CI workflow on stock Virtax, and the upstream report [boxd-sh/virtax#2027](https://github.com/boxd-sh/virtax/issues/2027). |
| 25 December | The per-connection TCP ledger that [checks every snapshot](#every-snapshot-is-checked-to-be-one-instant), with the `paused`, `running` and `apart` capture modes, and the six-machine mesh benchmark. [Migration rehearsal](#rehearse-a-migration-under-live-traffic) with `shadow --during-cmd`. The [eBPF overhead benchmark](#ebpf-translation-overhead). |

The [commit history](https://github.com/rhedwan/multiverse/commits/main) has the details.
