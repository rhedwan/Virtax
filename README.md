# Multiverse

Multiverse creates live branches of running clusters on [Virtax](https://virtax.dev). It keeps compatible open TCP sockets, database connection pools, and peer links active across branches. It also injects network faults inside the kernel so you can test failures in parallel. You do not change your application code.

The project uses Rust and Linux eBPF programs for the Virtax Holiday Hackathon. An eBPF program is a small program that runs inside the Linux kernel. Read the full [verification report](docs/verification-report.md) for measured runs, failed attempts, recovery tests, and known limits.

## The problem on Virtax

![Why live cluster forks break TCP on Virtax](docs/diagrams/the-problem.png)

Virtax can fork a VM from a Point, which saves VM memory and disk state. A fork is a live copy of a VM, and a tap connects each VM to the host network. When you fork a cluster into a new Virtax network inside `10.64.0.0/10`, every forked machine receives a new IP address. Existing kernel TCP sockets still hold the old addresses. The Virtax anti-spoofing filter on each tap blocks packets from unexpected source IP or MAC addresses, so open connections and database pools break.

## How Multiverse works

![Multiverse architecture on Virtax](docs/diagrams/architecture.png)

Multiverse keeps existing connections alive inside the guest kernel without changing your application or installing tools inside your container images. It combines four parts:

1. Separate branch subnets. Multiverse creates a separate `/24` subnet inside `10.64.0.0/10` for each branch (`10.64.1.0/24`, `10.64.2.0/24`, up to 16,000 branches). A subnet is a private address range for one network. Each node keeps the same final IP number (`10.64.<branch>.<host_octet>`) and internal `--known-as` DNS names on every branch.
2. Coordinated epoch checkpoints. The `multiverse snapshot` and `multiverse fork` commands reserve a unique epoch and gate `eth0` on every guest agent. An epoch is a unique ID for one checkpoint attempt. The coordinator pauses all VMs, captures all Points, resumes the parents, releases the gates, and probes parent health. Because this is a cooperative VM checkpoint rather than a distributed transaction barrier, queued packets and scheduling still affect application state.
3. In-guest eBPF socket virtualization. The `multiverse-guestd` service is a single static binary compiled for `x86_64-unknown-linux-musl`. It embeds a compiled eBPF object for traffic control (`mv_tc_egress` and `mv_tc_ingress`). It loads that object through the `aya` crate and raw Linux netlink calls. Netlink is the Linux interface for kernel network control.
4. Kernel fault injection, recovery, and rewind. The eBPF program drops packets by peer, direction, or port to create partitions and packet loss. The agent also adds packet delay and jitter through `netem`, the Linux module for network emulation. Jitter is random variation in packet delay. Multiverse stores an advisory-locked operation journal so `multiverse recover` cleans up interrupted runs, and `multiverse rewind` builds and probes a replacement branch before retiring old machines.

### How `multiverse-guestd` preserves TCP sockets

![How multiverse-guestd preserves open TCP sockets](docs/diagrams/tcp-preservation.png)

Before Virtax captures a Point, `multiverse-guestd` pins the current IP address of `eth0` onto the loopback interface `lo`. The loopback interface is a local virtual device that Virtax `init` never modifies. The agent scans `/proc/net/tcp` and `/proc/net/udp` to find open sockets and IP-bound listeners. It writes those entries into `FLOW_MAP` and `LISTEN_MAP`, then starts a bounded quiesce lease for the epoch. Quiesce blocks peer packets during capture so stray packets do not trigger resets.

When a forked machine starts on a new branch network, Virtax `init` assigns the new IP to `eth0` and calls `HOOK_AFTER_START_FROM_POINT`. While the gate stays closed, the ingress eBPF program drops early peer packets so the Linux TCP stack does not send spurious TCP resets. Inside the hook, `multiverse-guestd` reads the new IP of `eth0` and records the previous `/24` prefix in `ANCESTRAL_PREFIXES`. It sets `arp_announce=2` and warms the ARP cache for gateway `10.64.0.1`. It then updates `CONFIG_MAP.current_prefix`, opens the gate, and rotates `/etc/machine-id`.

After the hook completes, the eBPF programs translate packet headers in both directions with `bpf_l3_csum_replace` and `bpf_l4_csum_replace`. The egress program rewrites outbound packets from ancestral IP addresses to the current branch addresses before they reach the Virtax tap. The ingress program rewrites inbound peer packets back to the addresses that each local socket expects. Each fork keeps its ancestral prefixes in the map (up to 256 IPv4 prefixes per guest) and its previous self addresses on `lo`. Supported IPv4 forks of forks therefore work across multiple generations with zero added TCP reconnects.

## Verification and benchmark results

All measurements below ran on a dedicated 2-vCPU, 7,936 MiB Linux KVM worker running Virtax control and worker `0.1.17` with SDK and `vx` `0.1.16`. Every passing run required typed application probes, unchanged session identity, fresh post-fork traffic, and complete resource teardown. See the full [verification report](docs/verification-report.md) for all individual run logs and failure cases.

The main verification outcomes are:

- Strict KV benchmark suite (`6,000 ms` KV leadership lease): `25/25` passing runs across single fork, 3-way parallel fork, depth 3, depth 5, and repeated checkpoints (`0` added reconnects).
- Default `2,200 ms` KV leadership lease on 3-way parallel restore: `2/5` passing runs (3 failed a leader proposal during restore scheduling skew on 2 vCPUs while TCP sockets stayed open).
- Automated demos on the release build: `5/5` passing KV cluster demos and `5/5` passing Postgres 16 and Valkey 8 demos (`0` added reconnects).
- Live fault-injection recovery suite: `32/32` passing cases, including `SIGKILL` during snapshot, `SIGTERM` during fork, `SIGINT` during rewind, and 5 repeated rewind cycles.
- Automated build and test suites: `68` passing Rust tests, `11` passing Python tests, Linux network-namespace TCX tests, Clippy with warnings denied, and ShellCheck.

### Measured timings on the 2-vCPU test worker

The table summarizes the `25/25` passing `6,000 ms` KV benchmark matrix (`5` runs per scenario, `65` pooled checkpoint calls, `80` ICMP latency windows). Across `25` native ICMP windows, median RTT was `0.704 ms`. Across `55` eBPF-translated ICMP windows, median RTT was `0.720 ms` with `0` packet loss.

| Operation | Samples | Min | Median | Mean | Max |
| - | -: | -: | -: | -: | -: |
| Cold boot through demo readiness | 5 | 7,463 ms | 8,119 ms | 8,284.4 ms | 9,585 ms |
| Single child fork through demo readiness | 5 | 1,800 ms | 2,073 ms | 2,016.6 ms | 2,146 ms |
| 3-way parallel fork through readiness | 5 | 3,624 ms | 4,592 ms | 4,388.4 ms | 4,700 ms |
| Depth-5 recursive fork through readiness | 5 | 2,098 ms | 2,170 ms | 2,268.4 ms | 2,493 ms |
| Pooled checkpoint call (all phases) | 65 | 1,317 ms | 1,883 ms | 1,921.5 ms | 2,944 ms |
| Pooled quiesce-to-release window | 65 | 530 ms | 833 ms | 856.3 ms | 1,698 ms |

## Included live demos

Multiverse includes two automated demo scripts that run on a Virtax host with `VIRTAX_API` and `VIRTAX_API_KEY` set in the environment. When each script exits, it removes all test VMs, snapshots, and networks. Run either script from the repository root on an idle Virtax test worker.

### Demo 1: 3-node replicated KV consensus cluster

This script boots 3 `mv-kv` nodes (`10.64.1.10` through `10.64.1.12`) with 6 directed TCP links and captures a coordinated checkpoint. It forks parallel branches, tests fresh link exchanges with unchanged socket inodes, and writes distinct keys to each branch. It isolates `node-1` so the minority rejects writes with HTTP `503` while the majority elects a new leader. It then heals the partition, injects targeted packet loss, rewinds the branch, and writes a final key.

Run Demo 1 on the Virtax host:

```bash
./scripts/e2e-demo.sh
```

### Demo 2: Unmodified Postgres 16, Valkey 8, and `mv-webapp`

![Postgres and Valkey live fork and rewind](docs/diagrams/postgres-valkey-fork.png)

This script boots official unmodified `postgres:16-alpine` (`10.64.1.10`), `valkey/valkey:8-alpine` (`10.64.1.11`), and `mv-webapp` (`10.64.1.12`). The `mv-webapp` binary holds one persistent TCP connection to Postgres and one to Valkey. The script captures a checkpoint and forks the full stack into two child branches. Across all 5 release runs, every branch kept Postgres backend PID `55`, Valkey client ID `2`, session-local markers, and `0` added reconnects. The script drops `orders` on one child (SQLSTATE `42P01`) and partitions `webapp` from `cache` on the other child. It then heals the partition and rewinds the dropped branch back to a healthy state.

Run Demo 2 on the Virtax host:

```bash
./scripts/e2e-postgres-valkey.sh
```

## Published container images

GitHub Container Registry (`ghcr.io`) hosts all three Multiverse `v0.2.0` OCI images (standard container packages) as public packages. Any Virtax cluster can pull them without registry credentials. The example manifests in `examples/` reference these images:

- `ghcr.io/rhedwan/multiverse-guestd:v0.2.0`: The `multiverse` guest service for Virtax.
- `ghcr.io/rhedwan/multiverse-kv:v0.2.0`: The `mv-kv` 3-node cluster workload.
- `ghcr.io/rhedwan/multiverse-webapp:v0.2.0`: The `mv-webapp` client for Postgres and Valkey.

## Quickstart

Run all steps below on the Linux x86-64 host that runs Virtax. Before you start, prepare these requirements on that host:

- Install Virtax and make sure that the local cluster is running.
- Install Rust with the `x86_64-unknown-linux-musl` target and the dependencies in [testing](docs/testing.md).
- Export `VIRTAX_API` and `VIRTAX_API_KEY` in your shell.

1. Add the `multiverse` guest service entry to your Virtax `cluster.toml` file:

```toml
[[cluster.guest_services]]
name = "multiverse"
image = "ghcr.io/rhedwan/multiverse-guestd:v0.2.0"
command = ["/bin/multiverse-guestd"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
```

2. Apply the updated `cluster.toml` configuration to your Virtax cluster:

```bash
./virtax-install up cluster.toml
```

3. Run the unprivileged build and test script from the repository root:

```bash
scripts/test-all.sh
```

4. Install the release `multiverse` CLI binary to `/usr/local/bin/`:

```bash
cp target/release/multiverse /usr/local/bin/
```

5. Boot the 3-node cluster on the `main` branch with a dedicated state file:

```bash
state="$(mktemp -d)/state.json"
multiverse --state "$state" up examples/kv-cluster.toml --branch main
```

6. Open the live terminal dashboard to inspect and control branches:

```bash
multiverse --state "$state" top --probe "/bin/mv-kv probe"
```

7. When you finish, remove all test branches, snapshots, and networks:

```bash
multiverse --state "$state" destroy --all
```

If an operation stops mid-flight, run `multiverse --state "$state" recover`. If you modify the guest daemon or demos, run `scripts/publish-ghcr.sh` with `GHCR_OWNER` and `GHCR_TOKEN`.

### Keyboard controls in `multiverse top`

While `multiverse top` runs, press these keys to inspect and control live branches:

- `Up` or `Down`: Select a branch in the branch tree.
- `[` or `]` (or `Left` or `Right`): Select the target node for fault commands.
- `f`: Fork the selected branch in the background.
- `s`: Take a checkpoint snapshot of the selected branch.
- `i`: Isolate the selected node from all peers in its branch.
- `l`: Inject 25% eBPF packet loss and `80ms` delay with `20ms` jitter on the selected node.
- `k`: Force-stop the selected node.
- `h`: Clear all eBPF and `netem` faults on the selected branch.
- `r`: Rewind the selected branch to its parent snapshot or latest snapshot.
- `d`: Destroy the selected non-root branch.
- `p`: Turn the live application probe on or off.
- `q`: Restore the terminal and exit.

## Engineering documentation

The `docs/` directory holds the design notes, test procedures, and audit evidence:

- [Verification report](docs/verification-report.md): Full audit log, fault-injection results, acceptance matrix, and readiness review.
- [Snapshot protocol](docs/snapshot-protocol.md): Epoch handshake, Virtax hook behavior, and consistency bounds.
- [Networking design](docs/networking.md): TCX classification, loopback pinning, map limits, and kernel namespace tests.
- [Failure recovery](docs/failure-recovery.md): Operation journal, advisory locks, and recovery commands.
- [Workload assertions](docs/correctness.md): Typed probes, negative controls, and isolation rules.
- [Benchmark methodology](docs/benchmark-methodology.md): Matrix scenarios, observation windows, and timing rules.
- [Testing guide](docs/testing.md): Host prerequisites, CI layers, and disposable-worker test commands.
- [Limitations](docs/limitations.md): Supported sockets, prefix limits, and out-of-scope failure modes.
