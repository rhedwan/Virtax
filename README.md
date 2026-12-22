# Multiverse

Multiverse creates live branches of running clusters on [Virtax](https://virtax.dev). It keeps open TCP sockets, database connection pools, and peer links active across every branch. It also injects network faults inside the kernel so you can test failures in parallel. You do not change your application code.

The project uses Rust and Linux eBPF programs for the Virtax Holiday Hackathon. An eBPF program is a small program that runs inside the Linux kernel.

## The problem on Virtax

Virtax assigns a unique IPv4 address to every network device in a cluster from the `10.64.0.0/10` block. Each Virtax worker also runs an anti-spoofing filter on every network tap. A tap connects a VM to the host network. Anti-spoofing blocks packets from unexpected source IP or MAC addresses.

Virtax can create a single fork from a Point. A fork is a live copy of a VM. A Point saves VM memory and disk state.

When you fork a cluster into a new isolated Virtax network, Virtax assigns new IP addresses to every forked machine. Existing TCP sockets inside each machine still hold the old IP addresses in kernel memory. Because those old addresses no longer match the new network devices, open connections break and database pools fail.

## How Multiverse works

![Multiverse architecture on Virtax](docs/diagrams/architecture.png)

Multiverse keeps existing connections alive inside the guest kernel without changing your application or installing tools inside your container images. It combines four parts:

1. Separate branch subnets. Multiverse creates a separate `/24` subnet inside `10.64.0.0/10` for each branch (`10.64.1.0/24`, `10.64.2.0/24`, up to 16,000 branches). A subnet is a private address range for one network. Each node keeps the same final IP number (`10.64.<branch>.<host_octet>`) and internal `--known-as` DNS names on every branch.
2. Coordinated global cut. The `multiverse snapshot` and `multiverse fork` commands capture a global cut across all nodes at one instant. Multiverse sends a quiesce call to every guest agent and pauses all VMs in parallel. It then captures all Points in parallel, resumes the parent VMs, and clears the quiesce barrier. Quiesce blocks peer packets during the cut so no stray packet crosses the snapshot boundary.
3. In-guest eBPF socket virtualization. The `multiverse-guestd` service is a single static binary compiled for `x86_64-unknown-linux-musl`. It embeds a compiled eBPF object for traffic control (`mv_tc_egress` and `mv_tc_ingress`). It loads that object through the `aya` crate and raw Linux netlink calls. Netlink is the Linux interface for kernel network control.
4. Kernel fault injection and time travel. The same eBPF program drops packets by peer, direction, or port to create partitions and packet loss. The agent also adds packet delay and jitter through `netem`, the Linux module for network emulation. Jitter is random variation in packet delay. You can keep a rolling buffer of snapshots with `multiverse watch --fork-on-fail`. You can also roll a branch back with `multiverse rewind`.

### How `multiverse-guestd` preserves TCP sockets

![How multiverse-guestd preserves open TCP sockets](docs/diagrams/tcp-preservation.png)

Before Virtax captures a Point, `multiverse-guestd` pins the current IP address of `eth0` onto the loopback interface `lo`. The loopback interface is a local virtual device that Virtax `init` never modifies. The agent then reads `/proc/net/tcp` and `/proc/net/udp` to find all open sockets and IP-bound listeners. It writes those entries into the `FLOW_MAP` and `LISTEN_MAP` eBPF maps and sets `cfg->quiesce = 1`.

When a forked machine starts on a new branch network, Virtax `init` assigns the new IP to `eth0` and calls `HOOK_AFTER_START_FROM_POINT`. While `cfg->quiesce` is `1`, the ingress eBPF program drops early peer packets. That drop prevents spurious TCP resets before the hook finishes. Inside the hook, `multiverse-guestd` reads the new IP of `eth0` and adds the previous `/24` prefix to `ANCESTRAL_PREFIXES`. It sets `arp_announce=2` and warms the ARP cache for gateway `10.64.0.1`. It then updates `CONFIG_MAP.current_prefix`, clears `quiesce = 0`, and rotates `/etc/machine-id`.

After the hook completes, the eBPF programs translate packet headers in both directions with `bpf_l3_csum_replace` and `bpf_l4_csum_replace`. The egress program rewrites outbound packets from ancestral IP addresses to the current branch addresses before they reach the Virtax tap. The ingress program rewrites inbound peer packets back to the addresses that each local socket expects. Each fork keeps its ancestral prefixes in the map and its previous self addresses on `lo`. Forks of forks therefore work to any depth with zero TCP reconnects.

## Benchmark results

All measurements below ran through `multiverse bench --cuts 3 --fanout 3 --depth 3` on a single DigitalOcean server. That host has 2 Intel vCPUs, 8 GiB RAM, nested KVM, and Virtax `0.1.16`. The test workload is the 3-node `mv-kv` cluster, which holds 6 persistent TCP connections between peers on every branch.

The summary measurements are:

- Cold boot for 3 VMs: `3736 ms`.
- Median coordinated global cut across 3 runs: `378 ms` (samples: `452 ms`, `378 ms`, `337 ms`).
- Total TCP reconnects across all fan-out runs and all recursive generations: `0`.

### Parallel fan-out and copy-on-write memory scaling

Virtax shares unchanged guest memory pages across forks through the `virtax_host.ko` kernel module. Copy-on-write lets multiple VMs read the same physical pages until one VM writes to a page. The table compares total allocated VM memory against host physical memory as branch count grows.

| Step | Branches | Live VMs | Wall time | Allocated RAM | Host RAM in use | CoW ratio | TCP reconnects |
| - | -: | -: | -: | -: | -: | -: | -: |
| Baseline (1 cluster) | 1 | 3 | 3736 ms | 768 MiB | 1636 MiB | 0.47x | 0 |
| 1x live cluster fork | 2 | 6 | 771 ms | 1536 MiB | 1636 MiB | 0.94x | 0 |
| 3x parallel cluster fork | 5 | 15 | 2223 ms | 3840 MiB | 1636 MiB | 2.35x | 0 |
| 6-branch E2E chaos suite | 6 | 18 | n/a | 4608 MiB | 1636 MiB | 2.82x | 0 |

### Recursive multi-generation fork survival

This test forks `main` into `fan-1` (Gen-1), forks `fan-1` into `depth-g2` (Gen-2), and forks `depth-g2` into `depth-g3` (Gen-3). Every generation keeps the original Gen-0 TCP sockets open. Each new generation adds one loopback IP pin on `lo` and continues to rewrite packets with zero reconnects.

| Generation | Branch | Subnet | Fork wall time | Loopback pins | eBPF rewritten packets | TCP reconnects |
| -: | - | - | -: | -: | -: | -: |
| Gen-1 | `fan-1` | `10.64.2.0/24` | 771 ms | 2 | 1008 | 0 |
| Gen-2 | `depth-g2` | `10.64.6.0/24` | 1272 ms | 3 | 1280 | 0 |
| Gen-3 | `depth-g3` | `10.64.7.0/24` | 1385 ms | 4 | 1568 | 0 |

### In-guest eBPF translation latency

This test sends 10 ICMP ping packets from `node-2` to the Gen-0 IP address `10.64.1.10` in each branch. On Gen-1 and Gen-3, the eBPF programs translate each request and reply between `10.64.1.10` and the branch address of `node-1`. Every path averages under `1 ms`, and the eBPF rewrite stays within normal host timing variance.

| Path | Generation | Target IP | eBPF translated | Average RTT |
| - | -: | - | - | -: |
| Gen-0 native | Gen-0 | `10.64.1.10` | no | 0.778 ms |
| Gen-1 ancestral rewrite | Gen-1 | `10.64.1.10` | yes | 0.555 ms |
| Gen-3 ancestral rewrite | Gen-3 | `10.64.1.10` | yes | 0.575 ms |

## Included live demos

Multiverse includes two end-to-end demo scripts that run on a Virtax host with `VIRTAX_API` and `VIRTAX_API_KEY` set in the environment. When each script exits, it removes all test VMs, snapshots, and networks. Run either script from the repository root on the Virtax host.

### Demo 1: 3-node replicated KV consensus cluster

This script boots 3 `mv-kv` nodes (`10.64.1.10` through `10.64.1.12`) with persistent peer TCP links and captures `t0-clean`. It forks 3 parallel branches (`exp-1`, `exp-2`, `exp-3`) and runs a different fault on each branch. On `exp-1`, it isolates `node-1` so the remaining majority elects a new leader at Term 2. On `exp-2`, it injects 25% eBPF packet loss and `80ms` delay with `20ms` jitter on `node-2`. On `exp-3`, it creates a Gen-2 fork and corrupts the ledger balance. It catches that fault with `multiverse watch --fork-on-fail` and rewinds `exp-3` back to `t0-clean`.

Run Demo 1 on the Virtax host:

```bash
./scripts/e2e-demo.sh
```

### Demo 2: Unmodified Postgres 16, Valkey 8, and `mv-webapp`

![Postgres and Valkey live fork and rewind](docs/diagrams/postgres-valkey-fork.png)

This script boots official unmodified `postgres:16-alpine` (`10.64.1.10`), `valkey/valkey:8-alpine` (`10.64.1.11`), and `mv-webapp` (`10.64.1.12`). The `mv-webapp` binary holds one persistent TCP connection to Postgres and one to Valkey. The script captures `t0-warm` and forks the full stack into `migration-test` (`753 ms`) and `cache-chaos` (`769 ms`). All three branches keep the same Postgres backend PID (`pid=55`), the same Valkey client ID (`cid=2`), and `0` reconnects. The script runs `DROP TABLE orders;` on `migration-test`, partitions `webapp` from `cache` on `cache-chaos`, and inserts a new order on `main`. It then rewinds `migration-test` back to `t0-warm` in `741 ms`.

Run Demo 2 on the Virtax host:

```bash
./scripts/e2e-postgres-valkey.sh
```

## Workspace layout

The repository contains six Rust crates:

- `crates/multiverse-ebpf`: Contains `multiverse_tc.c` compiled with `clang -O2 -target bpf` and the shared `#[repr(C)]` map structs.
- `crates/multiverse-proto`: Defines the protobuf and `tonic` gRPC contracts for `virtax.init.Guest` and `multiverse.agent.v1.Agent`.
- `crates/multiverse-guestd`: Builds the static musl guest service for Virtax with the `aya` loader, raw netlink networking, and a gRPC server.
- `crates/multiverse-core`: Implements the branch graph store, the `/24` subnet allocator, the global-cut engine, and the Rust SDK client for Virtax `0.1.16`.
- `crates/multiverse-cli`: Builds the `multiverse` CLI, the `multiverse top` live dashboard, and the `multiverse bench` suite.
- `crates/multiverse-demo`: Builds the `mv-kv` cluster workload and the `mv-webapp` Postgres and Valkey client as static musl binaries.

The `docs/diagrams/` directory stores the editable `.excalidraw` source files and rendered PNG images for all diagrams in this document.

## Published container images

GitHub Container Registry (`ghcr.io`) hosts all three Multiverse OCI images (standard container packages) as public packages. Any Virtax cluster can pull them without registry credentials. The example manifests in `examples/` already reference these images:

- `ghcr.io/rhedwan/multiverse-guestd:v0.1.0`: The `multiverse` guest service for Virtax.
- `ghcr.io/rhedwan/multiverse-kv:v0.1.0`: The `mv-kv` 3-node cluster workload.
- `ghcr.io/rhedwan/multiverse-webapp:v0.1.0`: The `mv-webapp` client for Postgres and Valkey.

## Quickstart

Run all steps below on the Linux host that runs Virtax `0.1.16`. Before you start, prepare these requirements on that host:

- Install Virtax `0.1.16` and make sure that the local cluster is running.
- Install Rust so you can compile the `multiverse` CLI binary.
- Export `VIRTAX_API` and `VIRTAX_API_KEY` in your shell.

1. Add the `multiverse` guest service entry to your Virtax `cluster.toml` file:

```toml
[[cluster.guest_services]]
name = "multiverse"
image = "ghcr.io/rhedwan/multiverse-guestd:v0.1.0"
command = ["/bin/multiverse-guestd"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
```

2. Apply the updated `cluster.toml` configuration to your Virtax cluster:

```bash
./virtax-install up cluster.toml
```

3. Build and install the `multiverse` CLI binary from the repository root:

```bash
cargo build -p multiverse-cli --release && cp target/release/multiverse /usr/local/bin/
```

4. Boot the 3-node cluster on the `main` branch:

```bash
multiverse up examples/kv-cluster.toml --branch main
```

5. Open the live terminal dashboard to inspect the running cluster:

```bash
multiverse top --probe "/bin/mv-kv probe"
```

6. Run the benchmark suite and save the JSON results to `benchmarks.json`:

```bash
multiverse bench --cuts 3 --fanout 3 --depth 3 --out benchmarks.json
```

7. When you finish, remove all test branches, snapshots, and networks:

```bash
multiverse destroy --all --keep-base-disks
```

If you modify the guest daemon or demos, run `scripts/publish-ghcr.sh` with `GHCR_OWNER` and `GHCR_TOKEN`.

### Keyboard controls in `multiverse top`

While `multiverse top` runs, press these keys to inspect and control live branches:

- `Up` or `Down`: Select a branch in the branch tree.
- `[` or `]` (or `Left` or `Right`): Select the target node for fault commands.
- `f`: Fork the selected branch in the background.
- `s`: Take a global cut snapshot of the selected branch.
- `i`: Isolate the selected node from all peers in its branch.
- `l`: Inject 25% eBPF packet loss and `80ms` delay with `20ms` jitter on the selected node.
- `k`: Force-stop the selected node.
- `h`: Clear all eBPF and `netem` faults on the selected branch.
- `r`: Rewind the selected branch to its parent snapshot or latest snapshot.
- `d`: Destroy the selected non-root branch.
- `p`: Turn the live application probe on or off.
- `q`: Restore the terminal and exit.
