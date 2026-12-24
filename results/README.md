# Public Live Virtax Verification Evidence

This directory stores raw logs and structured workload reports from a public GitHub Actions run against stock upstream Virtax `0.1.20`.

- Workflow: [virtax-live-e2e.yml](../.github/workflows/virtax-live-e2e.yml)
- Public GitHub Actions run: [51658073713](https://github.com/rhedwan/multiverse/actions/runs/51658073713) (`9m 34s`, passed)
- Runner host: `ubuntu-26.04` (`Linux 7.0.0-1024-azure`, 4 vCPUs, 15 GiB RAM, `/dev/kvm`)
- Images used: `ghcr.io/rhedwan/multiverse-guestd:v0.4.0`, `ghcr.io/rhedwan/multiverse-kv:v0.4.0`, `ghcr.io/rhedwan/multiverse-webapp:v0.4.0`

## Measured results on GitHub `ubuntu-26.04` KVM runner

| Suite | Raw log | Measured result |
| --- | --- | --- |
| `scripts/test-networking.sh` | [netns-tcx.log](gha-virtax-0.1.20-run-51658073713/netns-tcx.log) | Native median 36.4 us, translated median 34.5 us, 0 TCP retransmissions across 4 MiB |
| `scripts/e2e-postgres-replication.sh` | [e2e-postgres-replication.log](gha-virtax-0.1.20-run-51658073713/e2e-postgres-replication.log) | Fork 403 to 448 ms, rewind 420 ms, same `walsender` PID 76 across 3 branches, 0 WAL reconnects |
| `scripts/e2e-hibernate.sh` | [e2e-hibernate.log](gha-virtax-0.1.20-run-51658073713/e2e-hibernate.log) | Hibernate 189 ms (`fs_sync=8 ms`, 1,536 to 768 MiB), wake 384 ms, same `walsender` PID 76, auto-park 210 ms |
| `scripts/e2e-shadow.sh` | [e2e-shadow.log](gha-virtax-0.1.20-run-51658073713/e2e-shadow.log) | Replay and live HTTP proxy caught divergence, 0 TCP reconnects, 3-trial timeline bisect 6,870 ms |
| `scripts/e2e-etcd-cluster.sh` | [e2e-etcd-cluster.log](gha-virtax-0.1.20-run-51658073713/e2e-etcd-cluster.log) | 3-VM Raft fork 1,401 to 1,436 ms, rewind 671 ms, `ddmin` isolated 2/4 faults in 11 trials (61,595 ms) |
| `scripts/e2e-postgres-valkey.sh` | [e2e-postgres-valkey.log](gha-virtax-0.1.20-run-51658073713/e2e-postgres-valkey.log) | 3-branch continuity (0 reconnects), cache partition and heal, `DROP TABLE` `42P01`, rewind 2,055 ms |
| `scripts/e2e-demo.sh` | [e2e-demo.log](gha-virtax-0.1.20-run-51658073713/e2e-demo.log) | 3-node `mv-kv` fork 1,889 ms, leader isolation, targeted loss, rewind 1,365 ms, 0 reconnects |
| `scripts/e2e-breakpoints.py` | [e2e-breakpoints.log](gha-virtax-0.1.20-run-51658073713/e2e-breakpoints.log) | Captured Valkey pending `1-0`, HTTP `500`, Postgres WAL backlog 164,360 bytes, and `etcd` term 3 transfer |
| Post-run cleanup | [post-cleanup.log](gha-virtax-0.1.20-run-51658073713/post-cleanup.log) | `No machines.` and `No networks.` |

Structured JSON and Markdown workload reports from `verify_workloads.py` and `e2e-breakpoints.py` live under [workloads/](gha-virtax-0.1.20-run-51658073713/workloads/).
