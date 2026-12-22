# What the workload checks establish

A successful run gives evidence that the measured applications continued exchanging data over their inherited connections, isolated their writes and restored the expected checkpoint data. The evidence applies to those branches, operations and observation windows. See the [verification report](verification-report.md) for actual outcomes.

Multiverse coordinates VM checkpoints behind guest network gates. The applications continue to execute until their individual VMs pause. Queued data, timers and transactions can advance between nodes. Neither workload supplies an application freeze or distributed transaction protocol for the checkpoint. The tests use known application state and check what each branch actually observes. See [guest networking](networking.md) for the address translation, socket coverage and limits.

## How to read a probe

Inside the corresponding guest, run `/bin/mv-kv probe --json` or `/bin/mv-webapp probe --json`. Omit `--json` for terminal output. A valid status response uses schema version 1. A ready application exits 0. An unready application emits its status and exits 1. An execution error also fails the command, so status 1 alone cannot demonstrate an expected fault.

| Evidence | Interpretation |
| --- | --- |
| `node`, `boot_branch`, `instance` | Each process generates a random instance ID at startup. A fork inherits that ID and the original boot branch. The CLI selects the current branch and VM. |
| `tcp_attempts`, `tcp_connects`, `tcp_reconnects` | The client counts attempts, successful TCP establishments and subsequent establishments to an already connected peer. A failed attempt can change the first counter alone. |
| `links` | Each persistent client connection has an ID, health, progress and a socket tuple. The demo records endpoints and the Linux inode where available at connection establishment. These are cached metadata. The [namespace tests](networking.md#verification) separately read live socket cookies. |
| `successful_ops`, `failed_ops` | KV counts verified round trips and tracks connection or proposal failures. The web app counts successful SQL and cache samples and backend failures. These counters do not enumerate every SQL statement or cache command. |

[The workload verifier](../scripts/verify_workloads.py) takes a healthy baseline immediately before requesting a snapshot. It compares each restore, including rewind, with that baseline. A historical reconnect count can be positive. The delta must be zero on every measured node. A changed process, attempt count, establishment count, link identity or socket tuple also fails continuity. A broken connection cannot pass just because its reconnect counter is still zero.

For each healthy observation the verifier takes a new starting sample, then requires at least two more successful exchanges on **every** link. A single reply may already have been queued at capture. The web app must also advance SQL queries, cache samples and the server-side hit counter. These polls use monotonic deadlines. Malformed JSON, duplicate fields, missing required observations, unexpected exit status or failure to make progress prevents a pass.

Both scenarios create a fresh three-VM parent, one named checkpoint and two parallel children. The verifier checks the Point and node sets, distinct VM and network IDs, disjoint IPv4 subnets and expected addresses. Process IDs and session identifiers can legitimately match across branches. Branch-specific writes and complete reads provide separate evidence of isolation.

## Replicated KV

[`mv-kv`](../crates/multiverse-demo/src/main.rs) opens one outbound stream to each other node, six directed streams in total. Every stream carries a sequenced challenge even between idle followers. Its reply must arrive on the same socket with the matching sequence, link ID, peer name and stable peer instance. The verifier compares that instance with the peer's own probe.

The alphabetically first node starts as leader. Recent acknowledgements provide its quorum signal. A follower uses recent leader contact as its local signal. A proposal needs a majority including the leader, a stable term and an unchanged previous commit index. The leader sends committed state in heartbeats. A follower can acknowledge a proposal before it has stored the resulting state. This in-memory demonstration lacks a durable replicated log, persistent votes and a proof of election safety. It cannot establish Raft correctness, linearizability or survival of an arbitrary leader crash.

The leader allows one pending proposal. About every 200 ms while waiting, it resends the same request ID, term, proposed index and state. Each responding node counts once. Late replies after the request closes cannot commit it. A change of role, term or previous index, or expiry of the proposal deadline, fails the proposal and increments `proposal_failures` and `failed_ops`. The outbound stream continues sending replication frames while a challenge reply is pending. Each reply must still pass the sequence and identity checks.

The default leadership lease is 2,200 ms. Set `MV_LEASE_MS` in each KV node's environment to an integer from 1,000 through 30,000 ms. A longer lease tolerates more scheduling delay on a CPU-constrained test host and also delays loss-of-quorum detection and elections. The setting controls the acknowledgement window, follower contact window, base election timeout and proposal deadline. The node-specific election offsets are 0, 250 and 550 ms. Link health still requires a successful echo within 2,200 ms, and the benchmark still requires two fresh exchanges per link. The guest snapshot barrier uses a separate lease. The built-in HTTP client times out after six seconds, so a manual write with a longer proposal deadline can time out at the client before the final outcome is known.

The deterministic scenario disables automatic transfers while heartbeats and challenges continue. It requires the following observations.

1. Replicas agree on a leader, term, commit index, state hash and exact KV contents. Each account holds 1,000 and their sum is 3,000. A unique checkpoint write must replicate before capture.
2. All three branches recover the checkpoint, then converge on their own unique write with no other branch's key. Two new simultaneous connections from distinct source ports must reach the IP-bound peer listener. A new HTTP connection to the wildcard listener must return this branch's data.
3. On the first child the isolated leader loses quorum and its write must fail with exit 1 and an HTTP 503 quorum error. The majority elects a leader in a higher term and replicates a write. The minority must retain its prior state until healing. The other branches must remain healthy.
4. Targeted loss on the second child must disrupt the selected peer link while the control link stays healthy. Healing must restore progress and convergence. Rewinding the first child must remove later writes, allow a new write and leave the other branches intact.

The [recursive benchmark](benchmark-methodology.md) separately uses automatic transfers and requires new replicated commits. Matching a state hash alone cannot prove application correctness.

## PostgreSQL and Valkey

[`mv-webapp`](../crates/multiverse-demo/src/bin/mv_webapp.rs) uses one persistent connection each to unmodified PostgreSQL 16 and Valkey 8. Only the web app emits the application probe. It checks both services through real commands on those connections.

- Each SQL sample reads the backend PID, a connection-specific `multiverse.session` setting and the ordered item and amount values, count and sum in `public.orders`.
- Each cache sample checks `CLIENT GETNAME` against the name set on connect, reads `CLIENT ID`, increments a hit counter and reads the branch marker. The hit counter keeps advancing, so the checkpoint assertion uses the marker.
- The parent and both children add distinct synthetic orders and overwrite their own cache markers. Every branch must return the expected complete data. Matching numeric server IDs alone is insufficient.
- A cache partition on the second child must produce a timeout and an increased failure count while SQL queries progress. The client marks a pending cache sample unhealthy after 1.5 seconds and waits up to 30 more seconds for the same response. While disconnected, the last marker is historical. Healing must produce fresh cache data on the original session. A longer outage, reset or server timeout can break the stream.
- Only the first disposable child receives the destructive migration. The verifier checks the generated database addresses and topology. The web app requires a loopback request, a matching test run ID and the exact synthetic order sequence for that child under an exclusive table lock. It drops `public.orders` in a transaction and checks its absence. The verifier requires SQLSTATE `42P01`, continuing cache progress and unchanged parent and sibling data.
- Rewind must recover the original sessions, the three seed orders totaling 300 and the checkpoint cache marker. A new order and cache write must succeed. The parent and sibling must retain their own values.

## Reproduction

Run from the repository root on a trusted, idle, single-user Linux/KVM test worker with Rust, the musl target, Python 3.11 or later, authenticated Virtax CLI access and an installed Multiverse guest service. Use a root shell for the wrapper. It temporarily bind-mounts the test daemon over the installed guest executable and stages the local application binaries in disposable guests. Keep unrelated work off this worker throughout the test. A hard kill can bypass unmount and cleanup.

```bash
cargo build --locked --release -p multiverse-cli
cargo build --locked --release --target x86_64-unknown-linux-musl -p multiverse-guestd -p multiverse-demo
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/e2e-demo.sh
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/e2e-postgres-valkey.sh
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/test-live-tcp-fork.sh
```

For a separate benchmark with a longer leadership lease, run the following on the same disposable worker.

```bash
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/benchmark-matrix.py --scenarios A --repeats 5 --lease-ms 5000
```

The matrix creates a temporary manifest and applies the lease to all three nodes. It records `lease_ms` in `matrix.json`, shows it in `matrix.md` and verifies the topology and every baseline, first and final probe against that setting. Keep results with different leases separate. Omitting `--lease-ms` selects 2,200 ms.

Each workload script prints its private recovery path and writes `report.json` and `summary.md` beneath `benchmarks/results/<run-id>/` by default. Inspect the command exit code, verdict, observations and cleanup status together. A skipped prerequisite check exits 77. If interrupted, verify the printed state belongs to that run before recovery. Never point the migration or cleanup at an existing user cluster. The recursive test runs benchmark scenario C and writes a separate matrix bundle.

For unprivileged checks use `cargo test --locked -p multiverse-demo --all-targets` and `python3 -B -m unittest discover -s crates/multiverse-demo/tests`. An optional local client check uses `cargo build --locked -p multiverse-demo --bin mv-webapp` followed by `python3 -B scripts/e2e-local-webapp.py`. It starts isolated local PostgreSQL and Valkey or Redis processes, prints their versions and pauses the cache service briefly. This checks client behavior only. It exercises no VM restoration, network partition, destructive migration or rewind.
