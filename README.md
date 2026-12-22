# Multiverse

Multiverse creates isolated copies of a running [Virtax](https://virtax.dev) cluster. Each copy, or branch, can keep its TCP connections open. You can test network failures in a branch without changing your application.

[Quickstart](#quickstart) · [Demos](#demos) · [Test results](#test-results) · [How it works](#how-it-works)

## Quickstart

On your Linux x86-64 Virtax host, export `VIRTAX_API` and `VIRTAX_API_KEY`.

<details>
<summary>First-time setup and build requirements</summary>

Make sure that the Virtax cluster is running.

- Install stable Rust with rustfmt, Clippy, and the `x86_64-unknown-linux-musl` target.
- Install Clang with BPF support, Linux UAPI and libbpf headers, `protoc`, and `musl-gcc`.
- Install Python 3.11 or later and Bash. For shell linting, install ShellCheck.

Add the Multiverse guest service to your Virtax `cluster.toml` file.

```toml
[[cluster.guest_services]]
name = "multiverse"
image = "ghcr.io/rhedwan/multiverse-guestd:v0.2.0"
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

</details>

From the repository root, start the [three-node key-value cluster](examples/kv-cluster.toml). Keep this shell open for cleanup.

```bash
state="$(mktemp -d)/state.json"
multiverse --state "$state" up examples/kv-cluster.toml --branch main
multiverse --state "$state" top --probe "/bin/mv-kv probe"
```

In the dashboard, press `f` to fork `main`. Use `Up` or `Down` to select the new branch. Press `i` to isolate a node, `h` to clear the fault, and `q` to exit.

<details>
<summary>All dashboard keys</summary>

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

</details>

<details>
<summary>If an operation stops</summary>

Keep the original state file. Stop other operations on this cluster. Run these commands, then make sure that the application responds.

```bash
multiverse --state "$state" recover
multiverse --state "$state" status main
```

</details>

When you finish, delete all test branches, snapshots, and networks for this state file.

```bash
multiverse --state "$state" destroy --all
```

## Demos

Run either demo from the repository root on an idle Virtax test worker. Each script removes its test resources and saves results in `benchmarks/results/`.

The key-value demo isolates the leader. The isolated node rejects writes with HTTP `503` while the other two elect a new leader.

```bash
export MV_KV_IMAGE=ghcr.io/rhedwan/multiverse-kv:v0.2.0
./scripts/e2e-demo.sh
```

The [Postgres 16 and Valkey 8 demo](examples/postgres-valkey-app.toml) drops the `orders` table in one branch and blocks cache access in another. It then restores cache access and rewinds the first branch.

```bash
export MV_WEBAPP_IMAGE=ghcr.io/rhedwan/multiverse-webapp:v0.2.0
./scripts/e2e-postgres-valkey.sh
```

<details>
<summary>What the demos measure</summary>

The three `mv-kv` nodes exchange messages over six TCP links. The script compares socket inodes and writes different keys to each branch. After it restores network access, it tests packet loss, rewinds the branch, and writes another key.

The `mv-webapp` client keeps one connection each to `postgres:16-alpine` and `valkey:8-alpine`. Across five runs, every branch kept Postgres backend PID `55`, Valkey client ID `2`, and its session markers. Only the branch without `orders` returned SQLSTATE `42P01`.

![Postgres and Valkey branches during a failed migration and a cache outage](docs/diagrams/postgres-valkey-fork.png)

</details>

## Test results

The key-value cluster gives its leader a time limit called a lease. On a worker with two virtual CPUs, the default lease was too short in three parallel tests. A write failed in each run even though the TCP connections stayed open.

| Test | Passed |
| --- | ---: |
| Three parallel restores, default 2,200 ms lease | 2/5 |
| Five key-value scenarios, 6,000 ms lease | 25/25 |
| Key-value demo | 5/5 |
| Postgres and Valkey demo | 5/5 |
| Recovery after injected failures | 32/32 |

All 25 runs with the longer lease and both demos kept their original TCP connections.

<details>
<summary>Timings, test conditions, and recovery cases</summary>

The Linux KVM worker had 2 vCPUs and 7,936 MiB of memory. It ran Virtax control and worker `0.1.17` with SDK and `vx` `0.1.16`. Each pass required fresh application responses on the same sessions and complete cleanup.

The 6,000 ms tests covered single forks, three parallel forks, depths 3 and 5, and repeated snapshots. Each ran five times. Times are in milliseconds.

| Operation | Samples | Min | Median | Mean | Max |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cold boot to readiness | 5 | 7,463 | 8,119 | 8,284.4 | 9,585 |
| Single fork to readiness | 5 | 1,800 | 2,073 | 2,016.6 | 2,146 |
| Three parallel forks to readiness | 5 | 3,624 | 4,592 | 4,388.4 | 4,700 |
| Fifth fork to readiness | 5 | 2,098 | 2,170 | 2,268.4 | 2,493 |
| Full checkpoint | 65 | 1,317 | 1,883 | 1,921.5 | 2,944 |
| Time from blocking traffic to release | 65 | 530 | 833 | 856.3 | 1,698 |

Median ICMP round trips took 0.704 ms without address translation (25 windows) and 0.720 ms with translation (55 windows, zero packet loss).

Recovery tests covered `SIGKILL` during a snapshot, `SIGTERM` during a fork, `SIGINT` during a rewind, and five repeated rewinds. The build passed 68 Rust tests, 11 Python tests, Linux TCX tests in network namespaces, Clippy with warnings as errors, and ShellCheck.

</details>

## How it works

Virtax gives each branch new IP addresses and blocks packets that use the old ones. Multiverse runs small eBPF programs inside the Linux kernel to translate between the two. Open connections keep their old addresses while the network sees the new ones.

Multiverse pauses all virtual machines (VMs) before it saves their memory and disks. Because queued packets and timing affect the snapshot, a transaction can be complete on one VM and pending on another.

<details>
<summary>Network and checkpoint diagrams</summary>

![Why Virtax blocks packets from a fork that uses its old IP address](docs/diagrams/the-problem.png)

Each branch gets a `/24` network within `10.64.0.0/10`. Nodes keep their `--known-as` DNS names and the last number in their IP address. Multiverse skips reserved networks and stops before index 16,000.

For each new snapshot, the coordinator assigns a unique ID, blocks peer traffic on `eth0`, and pauses all VMs. Virtax saves each VM as a Point. The coordinator resumes the parents, restores traffic, and tests their health.

The `multiverse recover` command uses a journal with advisory locks to clean up interrupted runs. The `multiverse rewind` command tests the replacement branch before it removes the old machines.

![Multiverse architecture and branch networks on Virtax](docs/diagrams/architecture.png)

</details>

<details>
<summary>How the guest service preserves TCP connections</summary>

The static `multiverse-guestd` binary loads `mv_tc_egress` and `mv_tc_ingress` through `aya` and Linux netlink. The service keeps old IPs on `lo` and stores up to 256 previous IPv4 prefixes per guest. The eBPF programs rewrite addresses and update checksums with `bpf_l3_csum_replace` and `bpf_l4_csum_replace`.

![How the guest service translates incoming and outgoing TCP packets](docs/diagrams/tcp-preservation.png)

</details>

<details>
<summary>Container images and publishing</summary>

The three public `v0.2.0` images above need no registry credentials. To publish changes, set `GHCR_OWNER` and `GHCR_TOKEN` before running `scripts/publish-ghcr.sh`. The script updates the example files and can redeploy Virtax.

</details>

Multiverse is a Rust project for the Virtax Holiday Hackathon.
