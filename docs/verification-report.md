# Multiverse engineering verification

Test date 22 December 2026 UTC. This report records the engineering audit, fault-injection verification, kernel namespace tests, and repeated benchmark runs for the hardened `v0.2.0` release on a dedicated 2-vCPU Virtax test host.

Run IDs and artifact paths below refer to local files under `benchmarks/results/`. Git ignores that directory. To generate new results, follow the [reproduction instructions](#14-reproduction).

## 1. Executive summary

The revised Multiverse release passed **25/25** live KV benchmark attempts on a two-vCPU, 7,936 MiB Linux/KVM worker with a 6,000 ms KV leadership lease. The five cases were single restore, three-way parallel restore, recursive depth three and five, and repeated checkpoints under traffic. Every passing run measured zero additional reconnects and fresh application progress. **Three of five parallel attempts at the default 2,200 ms lease failed** on a new failed proposal. This distinction matters even when the TCP sockets stay open.

The final KV and PostgreSQL/Valkey demonstrations passed five runs each. The final fault-injection build passed 32 live checks, including process interruption and five repeated rewind cycles. Teardown returned to the seven pre-existing disks and no machines, Points or test networks. The recommended scope is a supervised demonstration on a reserved test worker. The results do not establish production reliability.

## 2. Independent audit

The old benchmark silently counted inspection failures as zero reconnects and treated inherited totals, missing fields and unobserved boot as success. A successful control-plane request could stand in for a functioning application. Memory ratios used entire-worker counters. The earlier README asserted a simultaneous cut and unbounded recursion. The four original tests covered two UI cases and two socket table cases. No CI workflow enforced the critical paths.

The previous orchestration tolerated guest errors, had no durable cross-phase operation identity and could return on the first failed fan-out while other mutations were outstanding. Rewind could delete the old branch before replacement readiness. The initial workspace contained unfinished probe, barrier and provisioning work. These changes were integrated and tested together. The upstream audit found that the paused Virtax path skips the running pre-capture hook and that a Running VM alone does not establish a successful restore. [Source-level findings and upstream links](snapshot-protocol.md#what-virtax-provides) cover pause, hook dispatch, clock, queues and Point readiness.

The final independent review caught several additional failure paths. Session readiness could accept a cached result or one queued reply, unowned resources could disappear from filtered listings, symlink aliases could split lock domains, and a permanent application fault could block healing after mechanical recovery. The review also found ambiguous destructive flags, ordinary dashboard quit during a mutation, and a fault test that counted progress before recovery. The final changes add explicit guards and regression checks. No automated review proves the absence of remaining race conditions.

## 3–4. Issues, root causes, fixes and traceability

File paths in this table are relative to `crates/` unless prefixed by `scripts/`. Results refer to the evidence sections below. A live result applies to the observed scenario, not every possible failure schedule.

| Issue and cause | Change and main files | Automated checks and live evidence | Result and remaining limits |
| --- | --- | --- | --- |
| Invalid successes from lossy parsing and empty fan-out results | Strict typed probes, exact branch and node sets, identity, fresh progress and counter deltas in `multiverse-cli/src/bench.rs`, `bench/{evidence,report,diagnostics}.rs`, `multiverse-core/src/agent.rs` | Evidence and report tests, unsuccessful and successful runs in §9 | IMPLEMENTED AND LIVE VERIFIED. Sampling cannot exclude all brief stalls. |
| Missing status presented as measured zero, branch graph could hide cycles | Shared ordering and optional totals in `multiverse-cli/src/{main,top}.rs`. Remove worker ratio and bound watch probe. | Headless dashboard, reset, cycle and unavailable tests. Live noninteractive status in §6. | IMPLEMENTED AND LOCALLY TESTED. Interactive key sequences were not exhaustively exercised. |
| Missing global coordination and stale guest acknowledgements | Epoch protocol in `multiverse-proto/proto/multiverse/agent/v1/agent.proto`, `multiverse-guestd/src/{main,lease}.rs`, `multiverse-core/src/{checkpoint,protocol}.rs` | Lease retry, clock jump and phase matrix tests. Live captures and aborts in §§6–9. | IMPLEMENTED AND LIVE VERIFIED. No causal-cut guarantee. Stale epoch and clock boundaries also have controlled tests. |
| Orphaned VMs and Points, cancellation and conflicting writers | Durable intent, exact IDs, labels and advisory locks in `multiverse-core/src/{state,storage,recovery,resources,faults}.rs` | Alias, inventory, lock, pending-state and delayed completion tests, `scripts/test-recovery.py` in §6 | IMPLEMENTED AND LIVE VERIFIED. Very late RPCs or an unavailable controller can need intervention. |
| Replacement after destructive teardown and stale readiness | Check a new incarnation, fresh exchanges and saved identities before atomic swap in `multiverse-core/src/{resources,session}.rs` | Session regression, interrupted rewind, migration and partition in §§6–8 | IMPLEMENTED AND LIVE VERIFIED. Requires temporary capacity for two incarnations. |
| Wrong or stale tuple projection, unchecked map writes and prefix pressure | TCX classification, non-evicting maps, readback, address pins and diagnostics in `multiverse-ebpf/c/multiverse_tc.c`, `multiverse-ebpf/src/{abi,lib}.rs`, `multiverse-guestd/src/{bpf,netlink,proc_net}.rs` | ABI, malformed socket tables, reduced boundaries and live kernel tests in §7 | IMPLEMENTED AND LIVE VERIFIED. IPv4 only. Maximum depth was not exercised in VMs. |
| KV socket liveness inferred from open connections, blocking echoes delayed proposals | Session challenges, bounded same-ID retry, explicit leases and branch checks in `multiverse-demo/src/{lib,main,tests}.rs`, `multiverse-core/src/engine.rs`, `scripts/verify_workloads.py` | Proposal and link tests, negative controls, §§7–9 | IMPLEMENTED AND LIVE VERIFIED. Lease choice affects election latency. No formal consensus proof. |
| Database demo relied on printed output | Typed PostgreSQL and Valkey state in `multiverse-demo/src/bin/mv_webapp.rs`, both examples, `scripts/e2e-*.sh` and `scripts/verify_workloads.py` | Client smoke, malformed output, destructive and partition controls in §8 | IMPLEMENTED AND LIVE VERIFIED. Single warm connection to each backend. |
| No reproducible privileged test boundary | `scripts/{test-*,build-*,with-test-guest.sh,benchmark-matrix.py}`, guest tests and `.github/workflows/check.yml` | §10 and result bundles | IMPLEMENTED AND LOCALLY TESTED. The workflow commands ran on the worker. Hosted CI was not triggered. |

## 5. Checkpoint guarantee

Every accepted member must acknowledge the same epoch and a verified closed gate. All VMs must be stably paused before the first Point is requested. Each Point must be ready and owned. Resume, gate release and health checks precede publication. The controller budgets less than 48 seconds from starting quiescence through release within a 60-second guest lease. A late release invalidates the cut. The guest must be running to execute its watchdog.

This is a coordinated VM checkpoint. The gates close at different times. Applications continue until paused, and the controller does not record channels, flush distributed transactions or capture every host packet queue. A successful health check gives evidence of resumed activity within the measured window. See the [sequence diagram and limitations](snapshot-protocol.md).

## 6. Recovery under injection

The unit phase model enumerates 10 phases × seven nonempty subsets of three members × two possible sides of a remote mutation. It checks controller ordering and compensation decisions. Those 140 schedules are modeled cases. The live suite uses a separate debug executable whose feature-gated hooks fail or stall before or after actual RPCs. The ordinary release CLI omits these hooks.

| Live run under `benchmarks/results/` | What happened |
| --- | --- |
| `fault-5e020be6a7d6` | FAILED after 11 checks. The assertion combined session progress, term and state. The next run added separate before and after values. |
| `fault-ea078bffe052`, `fault-1e16dac58dd2` | FAILED during an eight-second delay before one VM paused. Node 1 went from two to four TCP establishments and zero to two reconnects even as its commit index advanced from 6 to 9. Socket errors were ETIMEDOUT. |
| `fault-7e15d375832e/tcp-diagnostic.json` | Separate diagnostic, intentionally left unsuccessful. Guest TCP aborts on timeout rose from 0 to 2. The two local send queues reported timer 04 before abort. [Kernel interpretation](networking.md#running-guest-timeout-found-in-fault-testing). |
| `fault-715a9f138564` | The shorter running-gate budget fixed stalled pause. FAILED after a partial capture. Recovery detected a real session change. The controller now waits up to six seconds for accepted Points to settle before resume and performs deletion after parent recovery. It still attempts recovery if settling fails. |
| `fault-adc6b518a86f` | FAILED after 21 recorded checks when the SSH output pipe broke. Cleanup succeeded. The repeat uses worker-local output. |
| `fault-355d9fe189a3` | FAILED when the detached shell passed an ignored SIGINT to the rewind process. The test harness now restores foreground signal behavior before spawning CLI children. The actual signal exit remains mandatory. |
| `fault-073ecad9fdc4` | IMPLEMENTED AND LIVE VERIFIED. All 32 recorded checks and cleanup passed on the final debug build. |

The production change bounds running-guest RPC windows to two seconds each before and after stable pause. The injected post-capture timeout remains eight seconds. The suite repeats recovery twice, compares exact inventory including VM phases, and requires fresh commits and two fresh per-link exchanges against both the initial and post-recovery observations. An interrupted operation still requires explicit `recover`. See [failure boundaries and operator procedure](failure-recovery.md).

The final run interrupted a snapshot with three paused VMs using SIGKILL, interrupted a fork with SIGTERM and interrupted rewind with SIGINT before publication. It rejected conflicting commands, preserved a successful sibling and completed concurrent snapshots, forks and destruction on independent branches. Five cycles restored an older Point aged 105.8 to 138.5 seconds. Each cycle ended with the three parent VMs and one network. Deliberately retained checkpoints increased the Point count from 12 to 24 and the disk count from 23 to 35. Host MemAvailable declined from 5,925,820 to 5,691,580 KiB during that interval. Additional retained snapshots and cache activity prevent attributing this to a leak or excluding one. Final teardown restored exactly 0 VMs, 0 networks, 0 Points and the original 7 disks.

There were six unsuccessful suite attempts and one passing suite across changing builds and launch conditions, plus one separate failing diagnostic. The earlier results remain in the record. One passing 32-check sequence is insufficient to estimate a recovery reliability rate.

## 7. TCP, eBPF and KV evidence

The Linux namespace report (`kernel-20261222T134655Z/summary.md`) records two successful test processes loading the real classifiers. The test verifies stable SO_COOKIE values and tuples after two address changes, active, idle and outstanding data, multiple connections to the same port, new child connections that undergo another change, wildcard and bound listeners, port reuse, listener restart, connected UDP, blocked directions and map pressure. The guest test also exercises a simulated forward clock jump. These are Linux packet and socket observations. Virtax tests separately prove application-level continuity and retain sampled socket identities.

| Mode | Exchanges | Min / median / mean / p95 / max RTT in µs | Bulk MiB/s | Client CPU ms | Client retransmits |
| --- | ---: | --- | ---: | ---: | ---: |
| Bare veth | 200 | 13.443 / 14.499 / 18.556 / 21.487 / 197.133 | 1270.9 | 3.068 | 0 |
| TCX, native IP | 200 | 14.354 / 14.787 / 17.280 / 21.900 / 132.508 | 590.7 | 3.135 | 0 |
| TCX, translated IP | 200 | 22.482 / 28.813 / 28.960 / 38.242 / 55.467 | 2282.3 | 4.942 | 0 |

One fixed-order pass and a 4 MiB burst per mode are too sensitive to scheduling to rank throughput. The measured CPU is for the client process. It does not isolate BPF execution. Optional guest ICMP and broad network counters appear separately in each benchmark report. No inference about unmeasured traffic loss follows from a zero retransmission sample.

The initial KV demo (`mvc10f3a66dce1/report.json`) passed. Each three-node branch has six directed links. The verifier checks fresh echo sequences on those links, unchanged process and peer identities, source ports and socket inodes, new simultaneous connections to port 7000 and new wildcard HTTP requests. It writes distinct keys to all three branches, forces a minority rejection with a 503 quorum diagnostic, checks a new majority leader and commit, and requires healing, convergence, targeted loss, rewind and a final write. See [workload assertions](correctness.md).

**Final KV demo** passed 5/5 on the release build. Elapsed time including cleanup was 29,981 ms minimum, 31,301 ms median, 31,684.2 ms mean and 33,923 ms maximum. Across builds the demo passed 6/6. Each final run reported scoped destruction and no additional TCP establishments on the saved sessions.

Run IDs for the individual `report.json` files are `mv67dc33eb4db4`, `mve780b8945a97`, `mve215c4aec187`, `mv199b50dc0604`, `mvca556ef2dfb6`.

## 8. PostgreSQL and Valkey evidence

The first webapp attempt (`mv355d0f8d296c/report.json`) failed startup. An inherited BusyBox argument selected the wrong mode. The manifest now starts the explicit server subcommand. In the first successful run (`mv9a5ffb658293/report.json`), PostgreSQL backend PID 55 and Valkey CLIENT ID 2 stayed unchanged, as did the session-local markers. The baseline was 5 SQL operations and 15 cache operations. The children reached 10/22 and 11/23 respectively. The rewind returned to the checkpoint lineage and progressed to 8/20. These counters are relative to the saved state. None of these observations added a TCP reconnect.

The cache partition yielded a cache timeout while PostgreSQL remained usable. The cache recovered after healing. Dropping the synthetic orders table in the other child produced SQLSTATE 42P01 while the parent and sibling retained their distinct orders. The rewound child accepted a new write, reaching four rows and sum 423. No production database was targeted.

**Final PostgreSQL and Valkey demo** passed 5/5 on the release build. Elapsed time including cleanup was 40,242 ms minimum, 40,943 ms median, 41,481.4 ms mean and 43,982 ms maximum. Across builds the demo passed 6/7. Each final run reported scoped destruction and no additional TCP establishments on the saved sessions.

Run IDs for the individual `report.json` files are `mvbd59926b72ff`, `mv27d3e7d5ecb6`, `mvd287d594b819`, `mvd1870f2f8018`, `mv47a3965d62a9`.

The final runs measured the following successful operations. The pairs show SQL query count and Valkey operation count. The children share an earlier history and their counters must not be summed.

| Trial | PID / client ID | Baseline | Child 1 | Child 2 | Rewound |
| ---: | --- | --- | --- | --- | --- |
| 1 | 55 / 2 | 7 / 15 | 15 / 25 | 17 / 27 | 13 / 23 |
| 2 | 55 / 2 | 7 / 14 | 15 / 24 | 17 / 26 | 13 / 22 |
| 3 | 55 / 2 | 7 / 14 | 15 / 24 | 18 / 26 | 14 / 22 |
| 4 | 55 / 2 | 7 / 14 | 16 / 25 | 17 / 25 | 13 / 21 |
| 5 | 55 / 2 | 7 / 14 | 16 / 25 | 17 / 26 | 14 / 22 |


## 9. Repeated benchmark comparison

An earlier pre-hardening benchmark snapshot (now removed) reported 3,736 ms boot, 378 ms median cut and 771 ms single fork on a similarly described two-vCPU host with Virtax 0.1.16. Its verification windows and true reconnect outcomes were unverified. Reproduction uses active checks, updated images, a newer control build, more lifecycle stages and fresh state. These differences preclude a valid speedup or slowdown comparison.

All attempts below used synthetic data. Only completed runs with confirmed teardown contribute timing samples. An incomplete attempt counts against success. Individual matrices report sample counts, minimum, median, mean and maximum, with p95 only for at least 20 successful samples per group. Timings are monotonic. See [measurement boundaries](benchmark-methodology.md).

| Series | A single | B parallel | C depth 3 | D depth 5 | E continuous | Overall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial strict run (`kv-20261222T133137Z-ccdd1019`) | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 0/5 |
| Full-duplex KV, 2,200 ms (`kv-20261222T133459Z-0872bb0b`) | 5/5 | 0/5 | 5/5 | 3/5 | 5/5 | 18/25 |
| Final 2,200 ms, first trial (`kv-20261222T142835Z-35961d12`) and four repeats (`kv-20261222T144343Z-8ed1544c`) | — | 2/5 | — | — | — | 2/5 |
| Final 6,000 ms profile (`kv-20261222T143256Z-17599384`) | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 25/25 |

**Default parallel fan-out remains unreliable on this worker.** The three final default failures all showed one new failed proposal on a previously leading node, term 1 to 2, and unchanged TCP establishment and reconnect counters on the affected link owner. The CLI correctly failed them. Each run cleaned up. Both successful default attempts measured zero added reconnects. Median time through application progress for those two successes was 4,240.5 ms. No reliable comparison of speed follows from this selected subset.

The final executable produced 27 passes in 30 attempts across both configurations. Across all five strict matrix bundles, 45 of 60 started attempts passed, including the earlier builds and failures. Twenty additional scheduled attempts from the first series were skipped. Treat these mixed populations as an audit trail. Estimate any success rate within its own build and workload profile. The final distribution file (`verification-20261222/final-metrics.json`) separates the two profiles.

A single earlier smoke run (`b66338efb805d5-10661/report.json`) used an older progress rule. It passed that version and is excluded from the stricter series. The first strict round failed on new operation failures. The remaining 20 scheduled attempts in that series were skipped to correct the workload. In that first series the last child's exit status was unavailable after stopping the runner. Its report still records failure and successful cleanup.

The first fix let replication writes continue while an echo reply was pending, and retried the same request ID within the lease. In the next 25 runs a leader failed an operation in B-01. Four more B attempts and D-03 had a nonzero probe, and D-02 lacked a mandatory eBPF peer row on boot. Those absent measurements remain unknown. A healthy reply can predate attachment of the traffic hooks, so readiness now requires actual traffic on every peer. Restored sessions must advance twice after a first sample before the CLI publishes the branch. Each new benchmark probe reports the configured leadership lease.

### Timing distribution on the final build

The six-second KV series used the same guest barrier and observation checks as the default. Only the KV leadership, election and proposal windows change. Link freshness remains 2,200 ms. A longer lease trades slower leader-failure detection for tolerance of restore scheduling skew on this two-vCPU worker.

| Operation, ms | Valid samples | Min | Median | Mean | p95 | Max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A cold boot through demo readiness | 5 | 7,463 | 8,119 | 8,284.4 | — | 9,585 |
| A single child through demo readiness | 5 | 1,800 | 2,073 | 2,016.6 | — | 2,146 |
| B three parallel children through readiness | 5 | 3,624 | 4,592 | 4,388.4 | — | 4,700 |
| B three children through benchmark progress | 5 | 4,396 | 5,406 | 5,200.4 | — | 5,594 |
| D fifth child through demo readiness | 5 | 2,098 | 2,170 | 2,268.4 | — | 2,493 |
| All checkpoint calls pooled | 65 | 1,317 | 1,883 | 1,921.5 | 2,310 | 2,944 |
| Quiesce to release window, pooled | 65 | 530 | 833 | 856.3 | 1,107 | 1,698 |

Pooled medians in ms were 551 for preflight, 12 for quiescence, 50 for pause, 14 for Point requests, 520 for Point readiness, 86 for resume, 122 for release and 538 for parent health. Durations overlap or have different start points. Do not add medians together. The phase and guest window data (`verification-20261222/windows.json`) also cover all 80 ICMP samples. Across 25 native windows the median of the invocation means was 0.704 ms, with p95 1.126 ms. Across 55 translated windows the median was 0.720 ms, with p95 1.197 ms. Those windows recorded zero ICMP loss and zero added TCP retransmissions. They exclude the deliberate fault windows and cannot establish what happened to every packet during a cut.

In the first depth-five run the final inspection covered six branches and 18 VMs. Configured guest memory totaled 4,608 MiB. Virtax reported 4,831,838,208 bytes given and 2,813,775,872 bytes in use across the worker. These fields have different scopes and update times. No page-sharing ratio follows. See the individual report (`kv-20261222T143256Z-17599384/D-01/report.json`).

## 10. Build and test results

The original `cargo test --locked --workspace --all-targets` passed four tests before integration. The final records are in the quality bundle (`verification-20261222/summary.md`). Commands were run in the existing server checkout. For ShellCheck, a locally extracted Ubuntu package was added to PATH without installing a system package.

| Command | Observed result |
| --- | --- |
| `cargo fmt --all -- --check` and `git diff --check` | PASS |
| `cargo check --locked --workspace --all-targets` | PASS |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | PASS |
| `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` | PASS |
| `cargo test --locked --workspace --all-targets` | PASS 68, failed 0, ignored 1. CLI 27, core 18, demo 8, eBPF 1 and guest 14. The one privileged case ran separately. |
| `python3 -B -m unittest discover -s crates/multiverse-demo/tests` | PASS 11, failed 0 |
| `cargo build --locked --release --workspace` and `cargo build --locked -p multiverse-cli --features multiverse-core/fault-injection` | PASS including the CLI subcommand help checks and a separate test-only executable. |
| `scripts/build-demo-image.sh multiverse-guestd`, `scripts/build-demo-image.sh mv-kv`, `scripts/build-demo-image.sh mv-webapp` | PASS static musl binaries and local OCI layout creation. No external registry write. |
| `for f in scripts/*.sh crates/multiverse-guestd/tests/*.sh; do bash -n "$f"; done` and `shellcheck -f gcc scripts/*.sh crates/multiverse-guestd/tests/*.sh` | PASS |
| `scripts/test-networking.sh` | PASS on the Linux worker, both real TCX hooks loaded. An earlier attempt with an old BPF object failed to find ERROR_COUNTS. Rebuilding and rerunning passed. |
| `crates/multiverse-guestd/tests/portable.sh` | PASS 14 on macOS, overlapping the Rust tests above. |
| `python3 -B scripts/e2e-local-webapp.py --binary target/demo-tests/debug/mv-webapp` | PASS local PostgreSQL 19 and Redis 8.12 smoke, zero added attempts. VM and destructive cases SKIPPED in this check, separately exercised with PostgreSQL 16 and Valkey 8 on Virtax. |
| `python3 -B scripts/check-evidence.py benchmarks/results/kv-*` | PASS for saved matrix consistency. Current passing reports additionally revalidated for counters, fresh progress and matching lease. Historical series use the documented compatibility checks. |
| Live commands in §14 | §§6–9 list unsuccessful attempts and their reasons. |
| Hosted CI run, registry publication and production deployment | SKIPPED. Workflow added, no push or deployment. No VM verification layer was blocked for lack of KVM or privileges. |

A negative CLI regression test initially exposed an interaction between conflicting flags and a required companion flag. Both `--all` and `--keep-base-disks` now explicitly conflict with a branch-scoped destroy. The focused test and full workspace rerun passed. Passing unit checks alone do not establish operational readiness.

## 11. Cleanup

The initial inventory was 0 machines, 0 networks, 0 Points and 7 unrelated disks. The final inventory matched the original disk ID set exactly, with no VM, network or Point remaining. The pre-existing vx-ingress namespace was retained. No test overlay remained and the installed guest executable's SHA-256 matched its original value. The build tree and evidence directories remain intentionally. No OCI images were published, no paid infrastructure was provisioned and no production configuration was deployed.

Only the authorized test worker was used. The harness temporarily overlaid the cached guest executable for new test VMs. It staged synthetic workloads by writing static binaries into disposable BusyBox boot disks. The default cluster state was never selected. The verifier intentionally exercised a destructive SQL migration only on the uniquely identified synthetic child.

## 12. Remaining risks

- The protocol is bounded and cooperative. A second controller with a different state path, a long unobserved RPC, host failure, an unrecoverable disk write or a damaged journal can require manual reconciliation. A running guest can time out behind a prolonged gate.
- The kernel tests cover the documented IPv4 paths. Unsupported IPv6, projected tuple collisions and arbitrary external effects are outside scope. Map limits and the tested depth are different. The map capacity boundary was exercised with reduced limits and the flow map was also filled on Linux.
- Application identity is inherited. Matching process IDs or endpoints alone cannot prove live session continuity. The tests combine these fields with new requests, counters and branch-local writes. They cannot certify every application, partition or interleaving.
- The system does not attribute shared or private pages to branches. The report records configured guest memory and worker-wide counters. Physical copy-on-write savings, long-term memory growth and isolated BPF overhead remain unmeasured.
- Release binaries are in the checkout. The installed guest service remains the previous version. Use the documented wrapper on an exclusively reserved test worker. Retest after changes to Virtax, kernel, workload images or host load. See [operating limits](limitations.md).

## 13. Acceptance matrix

| # | Acceptance criterion | Result | Evidence and scope |
| ---: | --- | --- | --- |
| 1 | Failed inspection cannot produce a passing zero-reconnect result | IMPLEMENTED AND LOCALLY TESTED | Evidence test failed_inspection_does_not_produce_a_sample. The negative case uses controlled input. |
| 2 | Missing metrics cannot produce a passing result | IMPLEMENTED AND LIVE VERIFIED | D-02 in the 2,200 ms matrix rejected a missing eBPF peer row. Parser tests reject absent fields. |
| 3 | Every expected branch and node is accounted for | IMPLEMENTED AND LIVE VERIFIED | Exact expected sets in baseline, first, observed and deltas. Every passing A–E report and coverage tests. |
| 4 | Reconnect deltas are validated against baselines | IMPLEMENTED AND LIVE VERIFIED | Per-node inherited counters in §9, plus reset, late reconnect and inherited-nonzero tests. |
| 5 | Application progress is verified | IMPLEMENTED AND LIVE VERIFIED | Two fresh exchanges on every directed stream, commit advancement and convergence in passing runs. |
| 6 | JSON and Markdown reports agree | IMPLEMENTED AND LIVE VERIFIED | Offline comparisons of every KV row, delta, verdict, cleanup and environment in §10. |
| 7 | Failed verification produces a non-zero exit status | IMPLEMENTED AND LIVE VERIFIED | Nonzero exits in unsuccessful matrix rows and failed recovery attempts. The interrupted early E process has no recorded exit. |
| 8 | Quiescence failure aborts snapshot creation | IMPLEMENTED AND LIVE VERIFIED | Injected quiesce error both before and after a guest RPC. Asserted unchanged snapshot inventory. |
| 9 | Every required participant acknowledges preparation | IMPLEMENTED AND LIVE VERIFIED | Coordinator requires all distinct participants. Injected failure at a middle member. |
| 10 | Snapshot epochs prevent stale acknowledgements | IMPLEMENTED AND LOCALLY TESTED | Lease retry, competing epoch, expiry and release-before-acquire tests. No live stale RPC replay. |
| 11 | Barrier expiry is handled correctly | IMPLEMENTED AND LOCALLY TESTED | Simulated clock jump, continuous expiry and invalid lease tests. A stored Point older than the lease is a different case. |
| 12 | Incomplete snapshots are never marked valid | IMPLEMENTED AND LIVE VERIFIED | Original snapshot map compared after each failed phase, including failure before commit. |
| 13 | Snapshot consistency guarantees are documented accurately | IMPLEMENTED AND LOCALLY TESTED | Upstream source review and documented queue, clock and application limits in §5. |
| 14 | Partial pause failures are recovered | IMPLEMENTED AND LIVE VERIFIED | First and last pause refused together, plus an unresponsive member before pause. |
| 15 | Partial capture failures are recovered | IMPLEMENTED AND LIVE VERIFIED | After-capture fault, stalled reply and interrupted capture with all parents paused. |
| 16 | Parent VMs are resumed following recoverable errors | IMPLEMENTED AND LIVE VERIFIED | Pre/post VM phase comparison plus new application exchanges after each recovery. |
| 17 | Guest barriers are released | IMPLEMENTED AND LIVE VERIFIED | All three statuses checked for open gates and data-plane errors after every recovered fault. |
| 18 | Partial branch resources are reconciled | IMPLEMENTED AND LIVE VERIFIED | Network, disk, machine, restore, eBPF, readiness and publication faults with exact inventory comparison. |
| 19 | Interrupted operations can be recovered | IMPLEMENTED AND LIVE VERIFIED | SIGKILL during capture, SIGTERM during fork and SIGINT during rewind. |
| 20 | Recovery is idempotent | IMPLEMENTED AND LIVE VERIFIED | Two consecutive recovery invocations under the original state path per injected failure. |
| 21 | Rewind failures do not silently destroy recoverable state | IMPLEMENTED AND LIVE VERIFIED | Failed readiness and interrupted replacement before publication. Original branch metadata and sessions verified. |
| 22 | Unrelated resources remain untouched | IMPLEMENTED AND LIVE VERIFIED | Seven pre-existing disk IDs matched before and after. Mismatched identity checks are separately unit tested. |
| 23 | Existing TCP connections exchange data after fork | IMPLEMENTED AND LIVE VERIFIED | Active per-link challenges, endpoint and inode equality, bidirectional traffic and commit progress in §9. |
| 24 | Unexpected reconnects are detected | IMPLEMENTED AND LIVE VERIFIED | Two genuine additional connects visible in the failed pause experiment, with separate benchmark counter tests. |
| 25 | Unexpected application restarts are detected | IMPLEMENTED AND LOCALLY TESTED | Changed instance and peer restart on loopback rejected. No forced full Virtax application restart in a benchmark. |
| 26 | New post-fork connections work | IMPLEMENTED AND LIVE VERIFIED | Simultaneous post-fork connections to port 7000 and fresh requests on the wildcard HTTP listener. |
| 27 | Recursive forks preserve supported connections | IMPLEMENTED AND LIVE VERIFIED | Depth three and five in successful runs. The default profile had incomplete depth-five attempts. |
| 28 | Branch network isolation is experimentally verified | IMPLEMENTED AND LIVE VERIFIED | Distinct writes, minority partition, unaffected branches and new remote reads in §7. |
| 29 | eBPF map exhaustion is handled explicitly | IMPLEMENTED AND LIVE VERIFIED | Actual full flow map, explicit failure and retained progress in the privileged kernel test. |
| 30 | Capacity limits are enforced and documented | IMPLEMENTED AND LOCALLY TESTED | Reduced boundary tests, capacity admission and documented real map sizes. No 256-generation VM trial. |
| 31 | KV peer connections remain operational | IMPLEMENTED AND LIVE VERIFIED | KV demo and passing continuous-traffic windows. Long interruptions can cause reconnects as in §6. |
| 32 | KV application invariants hold | IMPLEMENTED AND LIVE VERIFIED | Observed sums, balances, agreed index and hash and denial of minority writes. No general safety proof. |
| 33 | Branch-specific KV writes remain isolated | IMPLEMENTED AND LIVE VERIFIED | Fresh parent and sibling reads after unique writes and rewind. |
| 34 | PostgreSQL sessions survive supported fork scenarios | IMPLEMENTED AND LIVE VERIFIED | Same backend PID, session marker, socket identity and new successful SQL operations. |
| 35 | Valkey connections survive supported fork scenarios | IMPLEMENTED AND LIVE VERIFIED | Same CLIENT ID, client name, socket identity and fresh cache operations. |
| 36 | Connection-local state is verified | IMPLEMENTED AND LIVE VERIFIED | Session-local PostgreSQL and Valkey markers plus continued counters across restore. |
| 37 | Destructive migrations remain isolated | IMPLEMENTED AND LIVE VERIFIED | Expected SQLSTATE 42P01 confined to one branch, successful parent and sibling queries. |
| 38 | Cache partitions are observed and healed | IMPLEMENTED AND LIVE VERIFIED | Observed cache timeout with advancing SQL and renewed cache operations after heal. |
| 39 | Rewind restores the expected application data | IMPLEMENTED AND LIVE VERIFIED | Restored orders and cache marker, successful new write and sibling isolation. KV test independently checks rollback. |
| 40 | Demonstrations fail automatically on incorrect results | IMPLEMENTED AND LIVE VERIFIED | Malformed and partial evidence tests plus nonzero real webapp startup failure. |
| 41 | Applicable formatting checks pass | IMPLEMENTED AND LOCALLY TESTED | Workspace rustfmt and diff checks in §10. |
| 42 | Applicable compilation checks pass | IMPLEMENTED AND LOCALLY TESTED | Locked workspace check, release, static guest and local OCI builds. |
| 43 | Applicable lint checks pass | IMPLEMENTED AND LOCALLY TESTED | Default and all-features Clippy with warnings denied, Bash syntax and ShellCheck. |
| 44 | Unit tests pass | IMPLEMENTED AND LOCALLY TESTED | Rust and Python counts in §10. Privileged ignored case explicitly run separately. |
| 45 | Integration tests pass | IMPLEMENTED AND LIVE VERIFIED | Loopback sockets, local database smoke, live Linux namespaces and Virtax workload checks. |
| 46 | Failure-injection tests pass | IMPLEMENTED AND LIVE VERIFIED | Deterministic coordinator decisions and real VM faults in §6. Earlier failed attempts remain recorded. |
| 47 | Supported live tests pass | PARTIALLY IMPLEMENTED | The worker demonstrated successful cases and recorded failures. See all attempts and settings in §§6–9. |
| 48 | New benchmark results are reproducible | IMPLEMENTED AND LIVE VERIFIED | Five scheduled attempts per core case, per-run bundles, independent aggregation and rerun commands. Values depend on cache and host load. |
| 49 | Documentation matches measured behaviour | IMPLEMENTED AND LOCALLY TESTED | README and design documents checked against actual result bundles and upstream semantics. |
| 50 | Limitations are explicitly stated | IMPLEMENTED AND LOCALLY TESTED | Explicit limits in §12 and linked protocol, networking, workload and measurement notes. |

## 14. Reproduction

On the authorized, dedicated test worker, follow the [prerequisites and safety instructions](testing.md). These commands use the local build without publishing or installing a guest service. Run sequentially. An unsuccessful benchmark returns nonzero. Read the relevant report and verify cleanup before the next command.

```bash
# Run from the repository root on the authorized Virtax test host
[ -f /etc/profile.d/virtax.sh ] && source /etc/profile.d/virtax.sh
export PATH="$HOME/.cargo/bin:$PATH"
scripts/test-all.sh
scripts/test-networking.sh
MV_DISPOSABLE_HOST=1 scripts/test-recovery.sh
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/benchmark-matrix.py --scenarios B --repeats 1
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/e2e-demo.sh
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/e2e-postgres-valkey.sh
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/benchmark-matrix.py --scenarios ABCDE --repeats 5 --lease-ms 6000
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/benchmark-matrix.py --scenarios B --repeats 4
for n in 1 2 3 4; do
  MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/e2e-demo.sh
  MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/e2e-postgres-valkey.sh
done
python3 -B scripts/check-evidence.py benchmarks/results/kv-*
for kind in machine point network disk; do
  vx --json "$kind" list | jq --arg key "${kind}s" '.[$key] | map(.id) | sort'
done
```

The older diagnostic series used earlier uncommitted sources. Its SHA-256 files identify tested contents when available. No historical commit or full workspace copy was created. The current commands reproduce the workload and measurement procedure with the current code. They do not recreate every older failure or guarantee a specific numeric result.

## 15. Artifacts

The local `benchmarks/results/` directory contains per-attempt JSON and Markdown. Each KV matrix also includes `matrix.json` and `matrix.md`, individual environment files and step samples. A passing report requires a matching successful exit and verified cleanup. Historical bundles without a recorded leadership lease support only the older offline consistency check. Build and cleanup evidence (`verification-20261222/`) includes hashes of the source and executable inputs, selected test results and inventory comparison. Large JSON reports were compacted without changing the parsed records. Recovery summaries include their run ID and cleanup result extracted from JSON. State files, secrets, raw guest output and service logs are excluded.

## 16. Readiness

| Area | Assessment |
| --- | --- |
| Hackathon demonstration | **Ready with the tested configuration.** Use the 6,000 ms lease for the repeated KV benchmark on this worker and the staged binaries for both demos. Verify the worker is idle first. |
| Functional correctness | **Verified within the documented scope.** Both demo paths and depth five passed. The default lease remains vulnerable to restore skew. The controller does not supply global transaction consistency. |
| Benchmark credibility | **Suitable for reporting bounded observations.** Publish denominators, hardware, settings, failed runs and evidence. No isolated kernel execution cost or exact memory savings claim is supported. |
| Failure recovery | **Demonstrated with limits.** The final sequence recovered the tested partial operations and signal interruptions. Preserve journals and use explicit recovery. Extremely late RPCs, prolonged gated execution and external interference remain risks. |
| Production readiness | **No.** Requires wider workload and kernel coverage, isolation from external effects, durable multi-controller coordination, longer endurance tests and a production service rollout process. |

## Verification checklist

- [x] Baseline and upstream inspection
- [x] Structured measurements and regression tests
- [x] Coordinated checkpoints
- [x] Journal and recovery
- [x] Linux TCX and socket lifecycle
- [x] Capacity boundary tests
- [x] Both automated demonstrations
- [x] Fault injection
- [x] Live Virtax runs
- [x] Repeated measurements
- [x] Documentation and evidence
- [x] Independent final review and follow-up fixes
