# Coordinated snapshot protocol

A published Multiverse checkpoint contains one verified Virtax Point per topology member. Every participating VM must reach the paused state before Multiverse requests the first capture. Every guest must first acknowledge the same operation ID with a closed, bidirectional `eth0` gate. The coordinator resumes the parents and checks their health before publishing the checkpoint.

This provides a coordinated VM checkpoint with a period of network isolation. **It does not establish a single logical instant across arbitrary applications.** The gates close at different times. Processes, timers and already-queued work can advance until each guest stops.

## Sequence

Each arrow to a group represents a parallel phase. The [coordinator](../crates/multiverse-core/src/checkpoint.rs) waits for every local success, error or deadline in that phase before advancing. The [phase tracker](../crates/multiverse-core/src/protocol.rs) rejects missing participants and out-of-order completion.

```mermaid
sequenceDiagram
    participant J as State and journal
    participant C as Coordinator
    participant G as All parent agents
    participant V as Virtax
    C->>J: Lock branch and reserve epoch, name and members
    C->>V: Verify ownership and stable Running state
    C->>G: Check address, generation, capacity and gate
    C->>G: Quiesce with epoch and lease
    G-->>C: Gate closed, mappings seeded and verified
    C->>G: Read back epoch, lease, mappings and live hooks
    C->>V: Pause all VMs and wait for arrivals
    V-->>C: All confirmed Paused
    C->>V: Capture labelled Points
    V-->>C: All Points Ready, all parents still Paused
    C->>V: Resume and verify Running
    C->>G: Release this epoch
    G-->>C: Gates open, leases valid
    C->>G: Check guest health and configured readiness
    C->>J: Replace pending record with complete checkpoint
    Note over J,V: On failure, stop advancing and reconcile from the last journalled phase
```

## What the coordinator verifies

| Phase | Required evidence |
| --- | --- |
| Reserve and preflight | A unique checkpoint name and random 128-bit epoch, full topology, distinct machine IDs, matching VM names and owner labels, stable running state, expected IP and generation, attached classifiers, zero dataplane errors, open gates and space for another ancestral prefix. |
| Quiesce and verify | The [guest daemon](../crates/multiverse-guestd/src/main.rs) closes both traffic directions before scanning. It pins addresses, reconciles flow and listener maps, reads back inserts and requires a second scan to agree. A separate status call must confirm the epoch, lease, gate, current IP, loopback pin, classifier attachment and seeded counts within capacity. |
| Pause and capture | The requested and observed phases must both be paused, with no move or arrival in progress. Each Point must belong to the expected VM and carry the epoch label. The coordinator waits for a successful Ready state, checks the Point ID, source, boot disk and absence of a doubt marker, then checks that the VM remains paused. |
| Resume and release | Every VM must return to stable Running before normal gate release. Every release must echo the epoch, report an open gate and confirm that the lease did not expire. |
| Health and commit | [Readiness checks](../crates/multiverse-core/src/resources.rs) verify guest network status and run each configured readiness command. JSON readiness probes must report the expected node and readiness. For both bundled probes, the coordinator saves session evidence before closing the gates. The parent, child or rewind replacement must show the same process, connection IDs, endpoints, socket inodes and connection counters, with at least two new exchanges on each link after the first local sample. KV also requires both traffic directions in each peer row. Without a command, this checks guest networking only. A single [atomic state update](../crates/multiverse-core/src/storage.rs) replaces the reservation with the verified Point set. |

### Lease and restoration

The [lease](../crates/multiverse-guestd/src/lease.rs) lasts 60 seconds on the guest monotonic clock. Both preparation and verification must report at least 50 seconds remaining. From the start of quiesce through release, the host enforces a separate budget of less than 48 seconds. Quiesce, verification and pause share a two-second RPC budget, and resume and release share another two seconds. These budgets reduce the interval during which a running guest repeatedly encounters local egress drops. The RPC budgets for other phases are eight seconds per participant, or 30 seconds for Point readiness and parent health, subject to the remaining overall budget through release. Compensation, blocking local I/O and scheduler delays can extend the interruption. [Agent RPCs](../crates/multiverse-core/src/agent.rs) also have a six-second timeout.

Retries of an acknowledged epoch return its original counts without extending the deadline. The guest rejects competing owners, remembers closed epochs and records release-before-acquire cancellations. Its watchdog requires actual guest execution during the final lease window before automatically reopening a running parent. This protects against a clock jump immediately after restore. The [watchdog timing details](networking.md#clock-and-hook-behavior) explain why a late parent release still invalidates the operation.

A child inherits the captured, prepared gate. Point storage age is independent of the parent's lease. The restore hook requires the captured gate, a fresh prefix and the same host octet. It installs and verifies the updated mappings and addresses before opening traffic. The host separately checks network and application readiness. A failed child restore goes through provisioning cleanup.

## What Virtax provides

The server reported Virtax 0.1.17 with build identifier `9765f1adf02b3a3f`. The server source reference is [upstream v0.1.17][release]. The build identifier alone does not establish a source commit. [Cargo.lock](../Cargo.lock) pins the Rust SDK to 0.1.16. The inspected [0.1.16 client source][client] corresponds to the reported `vx` revision `c33aa7d80d3396dd01c03166e9db10d2c3703aa8`.

- **Lifecycle.** The [SDK machine operations][machines] request a phase and can wait for arrival. The [cluster state machine][apply] requires settled machines for pause and resume and accepts capture of a [settled paused VM][capture]. These are per-machine operations. They supply no cluster-wide transaction or exclusion against independent controllers. Use the same state file for cooperating CLI processes and avoid concurrent out-of-band lifecycle changes.
- **Capture.** The [worker capture path][worker] calls `BeforeCapture` on the running path for a Point with guest init. An already-paused VM skips that hook and stays paused through capture. For an ordinary caller Point taken from Running, the worker pauses and normally resumes the VM. Capture saves VM state, freezes memory layers and coordinates disk freezing. [Point readiness][ready] can also return a failed Point, so callers must inspect its state.
- **Guest calls.** The [VMM call handler][orders] requires Running. It uses a [virtio-vsock connector][vsock] and [guest init][init] forwards the request to the service's Unix socket. Blocking `eth0` leaves this route available while vCPUs run. Multiverse makes no guest RPC between verified pause and resume.
- **Restore hooks.** After init begins, the worker [dispatches a start notification][begin]. [Hook selection][hooks] distinguishes a fork from a wake. Guest init waits up to five seconds per hook and counts a successful RPC as answered regardless of its boolean payload. The worker waits up to ten seconds and can proceed after errors or timeout. A Running indication alone cannot establish a successful restore.
- **Clocks and devices.** [VM pause][pause] stops processor execution. On x86, [restore][clock] applies saved processor state and KVM clock data. The [comeback mechanism][comeback] supplies host wall time. Guest timer deadlines can be overdue on resume. [Network quiescence][net] detaches vhost backends and reads ring positions. [Virtio device state][queues] records queue configuration and positions. Guest RAM can contain packet buffers. These mechanisms do not copy every host tap, qdisc or external network queue into the child.

## Failures and consistency limits

The [journal and recovery path](../crates/multiverse-core/src/recovery.rs) records intent before dispatch and successful participants afterward. An incomplete phase stops publication. Recovery considers all attempted members, checks ownership, resumes affected parents, releases the matching epoch, checks health and reconciles owned, unreferenced Points. A failed preflight leaves untouched VMs alone. If interrupted, run `multiverse recover` against the same state file. A paused VM cannot execute its watchdog. A local timeout also cannot cancel a remote mutation already in progress. A finite rescan can miss a very late completion. Inspect outstanding resources after an ambiguous failure.

| Property | Boundary |
| --- | --- |
| Coordinated VM checkpoint | Each Point captures a VM's memory, device state and disks. All parents pass the paused phase before capture begins. |
| Network isolation | The gate drops frames arriving at the guest hooks, including external traffic and ACKs. It cannot recall packets already past those hooks. Loopback, management traffic and other interfaces are outside the gate. |
| Crash consistency | Frozen disk layers provide a per-VM recovery boundary. Multiverse does not flush every application buffer or coordinate durable commits across disks on different VMs. |
| Application consistency | A health check can demonstrate resumed operation. Application-specific invariants, uncommitted transactions and external effects need separate validation. |
| Global distributed consistency | No channel log, distributed transaction barrier or causal-cut proof exists. Messages can be delivered during staggered gate closure. Queued data can advance socket state after discovery. TCP may retransmit missing bytes from retained sequence state, subject to peer state and timeouts. UDP can lose datagrams. |

See [networking](networking.md) for supported sockets and [verification results](verification-report.md) for observed behavior.

[release]: https://github.com/boxd-sh/virtax/tree/8257df1452b1a319fff4d8ae78135dc0499abeaa
[client]: https://github.com/boxd-sh/virtax/tree/c33aa7d80d3396dd01c03166e9db10d2c3703aa8/sdk/rust
[machines]: https://github.com/boxd-sh/virtax/blob/c33aa7d80d3396dd01c03166e9db10d2c3703aa8/sdk/rust/src/machines.rs#L371-L408
[ready]: https://github.com/boxd-sh/virtax/blob/c33aa7d80d3396dd01c03166e9db10d2c3703aa8/sdk/rust/src/point.rs#L188-L203
[apply]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/cluster/src/apply.rs#L902-L909
[capture]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/cluster/src/apply.rs#L4103-L4120
[worker]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/worker/bin/src/work.rs#L9308-L9462
[orders]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/worker/vmm/src/orders.rs#L1518-L1550
[vsock]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/worker/vmm/src/call.rs#L12
[init]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/guest/init/src/services.rs#L249-L330
[begin]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/worker/bin/src/work.rs#L8076-L8092
[hooks]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/worker/bin/src/services/hooks.rs
[pause]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/worker/vmm/src/vm/mod.rs#L1366-L1422
[clock]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/worker/vmm/src/vm/arch/x86_64/state.rs#L248-L350
[comeback]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/worker/vmm/src/vm/comeback.rs#L106-L155
[net]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/worker/vmm/src/vm/virtio/net.rs#L241-L266
[queues]: https://github.com/boxd-sh/virtax/blob/8257df1452b1a319fff4d8ae78135dc0499abeaa/worker/vmm/src/vm/virtio/mod.rs#L856-L900
