# Forking a running K3s cluster

The [topology](../../examples/k3s-cluster.toml) has one K3s server, two agents and a PostgreSQL VM. Each agent runs a checkout pod. Its PostgreSQL connection uses source NAT, and its Valkey connection crosses the flannel VXLAN tunnel.

## Virtax 0.1.21

On the 8-vCPU, 16 GiB worker, the [four-VM fork](virtax-0.1.21/k3s.json) took 9.42 seconds, including 6.79 seconds for the checkpoint. All 14 checks passed. The two pods kept PostgreSQL backends 73 and 74 and Valkey clients 6 and 11 through 132 seconds of traffic. Without NAT restoration, both PostgreSQL sessions reconnected. The [regression report](virtax-0.1.21/regression.json) records the guest digest, startup checks, live suites and mesh controls.

## What changed

| Experiment | Observation |
| --- | --- |
| [Before carrying NAT bindings](before-nat-carry/) | The fork passed the snapshot check, but both PostgreSQL connections and the K3s agent tunnels reset. |
| [Before the UDP checksum fix](before-udp-csum-fix/summary.json) | The agent tunnels survived. Checkout traffic over VXLAN timed out. |
| [First successful fork](e2e/summary.json) | All 14 checks passed. Both pods kept their PostgreSQL and Valkey sessions for 130 seconds. Disabling NAT restoration forced both PostgreSQL sessions to reconnect. |

The [original regression logs](regress/) include a [refused etcd checkpoint](regress/e2e-etcd-cluster-refused-cut.log). On Virtax 0.1.21, the [cold-start comparison](virtax-0.1.21/etcd-startup.json) reproduced two refusals in three attempts. Starting etcd after all six network hooks were ready gave six clean checkpoints with matching SYNs on 87 of 87 connections. The [release run](virtax-0.1.21/etcd.log) also checked both restores, rewind and Raft fault isolation.

## Reproduce

Use an idle, disposable Virtax worker. The recorded runs used a temporary K3s node image. Build it in a registry you control and set `MV_K3S_IMAGE` to its digest. The build script pushes only the node image to the reference you supply.

```bash
cargo build --locked --release -p multiverse-cli
cargo build --locked --release -p multiverse-guestd --target x86_64-unknown-linux-musl
export MV_K3S_IMAGE="$(scripts/build-k3s-image.sh "${NODE_IMAGE:?set a writable registry image and tag}")"
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh python3 scripts/e2e-k3s.py --out out/
```

The test generates a join token in a private directory. If cleanup fails, use the reported state path for recovery and keep the state private.
