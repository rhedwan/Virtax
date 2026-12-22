# What the KV benchmark verifies

A **PASS** means that every planned step completed, every required measurement was present, and the run cleaned up its resources. It applies to the measured traffic and time windows. One run cannot establish a guarantee for other applications, protocols or interruption lengths.

An earlier pre-hardening benchmark snapshot (now removed) had no complete pre-capture probe evidence. The previous collector returned zero on failed inspection, skipped unparseable counters, summed inherited counters and reported an unmeasured successful boot. Its timings used different readiness boundaries. Exclude earlier snapshots from success rates and timing comparisons.

## Reproduce

Use the repository root on an authorized, idle Linux test worker. Build the release CLI and static guest binaries first. The wrapper requires a configured Multiverse guest service. It temporarily bind-mounts the built guest daemon on a dedicated worker, checks that the original service checksum is restored, and stages the current KV binary in disposable VMs. It does not push images.

```bash
cargo build --locked --release -p multiverse-cli
cargo build --locked --release --target x86_64-unknown-linux-musl -p multiverse-demo -p multiverse-guestd
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh target/release/multiverse bench --cuts 1 --fanout 0 --depth 1
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/benchmark-matrix.py --scenarios ABCDE --repeats 5
```

For a provisioned compatible service, set `MV_KV_IMAGE` to the matching versioned workload image and run `target/release/multiverse bench --cuts 1 --fanout 0 --depth 1`. The explicit image overrides every KV node. The development value `local:mv-kv` requires `MULTIVERSE_LOCAL_BIN_DIR` and a BusyBox base image. With the wrapper, both settings are automatic. The engine uses the authenticated Virtax environment. Keep those credentials outside the reports.

The benchmark creates an exclusive temporary directory, a run-specific topology and a fresh state file. It prints the state path on stderr and does not use your default cluster. If interrupted, inspect that path and the run ID before invoking `multiverse --state PATH recover` and then `multiverse --state PATH destroy --all` on that specific disposable state. If cleanup cannot be verified, the matrix stops and leaves remaining runs unattempted.

## Matrix

Each attempt starts a fresh three-node KV cluster. Every node maintains two outbound TCP streams, including follower-to-follower streams. Independent challenges run on each stream every 200 ms. The current example requests a leader transfer every 500 ms. The benchmark requires positive `MV_AUTO_TX_MS` values. The KV isolation demonstration uses a separate deterministic workload with automatic transfers disabled.

The matrix runner requires Python 3.11 or newer. Its `--lease-ms` option accepts 1,000 through 30,000 ms and defaults to 2,200 ms. It writes `MV_LEASE_MS` on every node in a temporary manifest and records that setting in both matrix summaries. The CLI records the configured value per node and checks it against each application probe. For a direct `multiverse bench` run, configure this value in each node's environment in the manifest.

The lease controls how long the application accepts recent leader contact and quorum acknowledgements, how long a proposal can wait, and the base interval for elections. Longer leases can tolerate longer pauses and delay detection of a failed leader. The guest traffic barrier and benchmark observation deadlines are unchanged. Compare results from different leases separately.

| Scenario | Cuts on main | Parallel children | Deepest generation | Additional work |
| --- | ---: | ---: | ---: | --- |
| A | 1 | 0 | 1 | One restored cluster |
| B | 1 | 3 | 1 | One initial child, then three concurrent restores of the same checkpoint |
| C | 1 | 0 | 3 | Capture each parent before its child |
| D | 1 | 0 | 5 | Six live generations, including main |
| E | 3 | 0 | 1 | Repeat cuts with continuous peer traffic and writes |

`--fanout 0` omits the additional parallel step. It still creates the first child. Parallel children are measured before retirement. The final step checks all remaining branches, including the original parent. See the separate workload and recovery tests for PostgreSQL, Valkey, isolation, rewind and interruption scenarios.

## Evidence and verdicts

Each run writes `benchmarks/results/<run-id>/report.json`, `summary.md` and `environment.json`. With `--out DIRECTORY/report.json`, the bundle goes into that directory. With `--out PATH.json`, the summary is `PATH.md` and the environment is embedded in JSON. Use a fresh output path. The CLI emits the same report to stdout in Markdown or with `--json`. A report write failure exits nonzero.

- **PASS** requires all planned steps, full sample coverage, fresh progress and confirmed teardown.
- **FAIL** identifies an observed continuity, health, invariant or progress violation.
- **INCOMPLETE** identifies unavailable evidence, an unsuccessful operation or incomplete cleanup. Gaps do not count as zero.
- **SKIPPED** marks unattempted steps and unavailable optional diagnostics. No skipped required step can produce a passing run.

The environment records the source checkout HEAD at execution, tracked-change flag, locked SDK version, control build and differing members, kernel, logical CPU availability, processor description and memory on the CLI host. Missing host fields are null. Use a CLI built on the measured worker and retain the corresponding uncommitted diff when the checkout is dirty. The commit alone cannot identify uncommitted code. The topology records configured CPUs, memory, images, names, addresses by host octet and transfer periods. It excludes environment contents and raw guest logs.

For each cut the CLI takes a fresh preflight observation. It compares against the previous verified sample to reject drift between steps. Restores compare against the **pre-capture** source sample, keyed by target branch. Recursion repeats this protocol for each new source. A delta is the current cumulative counter minus that baseline, per node. Historical reconnects can be positive. Any increase, decrease, new connection attempt or replacement fails. Never sum historical counters across related branches.

A successful observation requires exact branch, node and peer sets, unique live VM identities, correct branch addresses, guest generation and loopback pins, open traffic gates, attached eBPF, required statistics, and one agreed KV leader. The application reports its original boot branch, which remains `main` across restores. The orchestrator supplies the current branch. A missing exit frame, nonzero status, missing field, malformed response, duplicate link or timeout invalidates evidence. Each required inspection is bounded to 10 seconds.

After the first probe, the collector polls at 200 ms intervals for up to 20 seconds. It requires all of the following in the observation window.

- Each directed TCP stream retains its application ID, local and peer endpoints, peer instance and socket inode where available. Its challenge sequence must advance at least twice. One reply may have been queued before the checkpoint.
- Every node preserves application identity, accounts sum 3,000, quorum, successful round trips, no extra failed operations and stable TCP counters. Every replica advances its commit index. At the final observation of each window, all replicas of a branch agree on term, index and state hash. These comparisons check observed state agreement. They cannot establish consensus safety.
- Every peer shows bidirectional growth in TC packet and byte counters. In restored generations, rewrite counts in **both** directions also increase. Missing peer statistics, counter regressions and translation or parse errors invalidate the observation.

The matrix records the planned count, started attempts, unsuccessful attempts, passes and skipped attempts per scenario. It validates the child report, plan and delta coverage and requires exit status zero. A missing report counts as an unsuccessful attempt. It writes `matrix.json` and `matrix.md` beside each attempt directory after every attempt. Each timing distribution includes only fully verified runs and reports sample count, minimum, median, arithmetic mean and maximum. With at least 20 valid samples it also reports nearest-rank p95. Success rate divides verified runs by all started attempts. There is no rate with zero attempts.

On the two-vCPU worker the [six-second series](verification-report.md#9-repeated-benchmark-comparison) passed all 25 attempts. With the default lease, only two of five parallel attempts passed. Each of the three default failures recorded a new failed proposal. The longer lease is an application tradeoff. It cannot guarantee progress with arbitrary restore skew.

## Interpreting measurements

All elapsed durations use monotonic clocks. Ready and progress times are cumulative from the operation start. Do not add those times together.

| Field in `steps[].timings_ms` | Boundary |
| --- | --- |
| `engine` | Lifecycle call plus local validation. On the final inspection step no VM lifecycle call occurs. |
| `<branch>_network_ready` | Provisioning start through verified guest IP, generation, eBPF and open gate. Includes image preparation and local staging on cold boot. |
| `<branch>_readiness_command` | Provisioning start through the topology readiness command on every node. |
| `baseline_inspection` | Source measurement before starting the capture timer. |
| `cut` | Coordinator start through verified parent health, excluding publication. |
| `snapshot_<phase>` | Individual phase durations, including quiesce, pause, Point capture, Point readiness, resume, release and health checks. |
| `snapshot_barrier_window` | Interval from starting quiescence until all releases. This bounds the orchestrated traffic interruption. VM pauses and application stalls can differ. |
| `application_ready` | First complete successful inspection. For a snapshot this measures readiness of the resumed parent. |
| `application_progress` | First confirmed fresh progress and convergence window. |
| `optional_icmp` | Final diagnostic interval, measured separately before the final application continuity checks. |

The configured guest MiB total comes from the topology and live branch count. Per-worker raw bytes come from the Virtax `nodes()` response. `memory_given` sums memory given to placed VMs. `memory_in_use` is the worker-wide value last reported to control. Optional reclaimable and put-away values are null when unavailable. Worker reports may lag creation or reflect unrelated activity. These counters do not establish process RSS, shared/private page counts, incremental physical RAM or copy-on-write savings.

The optional ICMP sample sends ten requests from the second node to the first node's original IPv4 address. Generation zero has TC attached without ancestral translation. Restored generations use the ancestral address path. Whole-guest `/proc/stat`, `/proc/net/snmp` and `/proc/net/dev` samples around ping estimate busy CPU time excluding idle and I/O wait, TCP retransmissions, and aggregate eth0 bytes per second. The window includes concurrent KV traffic and measurement overhead. No detached-TC baseline or isolated eBPF execution-time claim follows from these samples.

## Review limits and publication checks

- A probe is evidence about the instrumented KV application. The orchestrator cross-checks the endpoints, peer identity, guest addresses and TC activity. A link's socket tuple and optional inode were captured on connection establishment. They are inherited application data. Fresh replies travel over the same stream, but the benchmark does not independently query live kernel socket cookies. The parent and child intentionally inherit the same application identities. Use the branch-specific write tests for isolation.
- The benchmark compares counters across capture and requires a converged later window. A pre-capture probe can straddle an active write. It cannot locate the exact instant of that write relative to the VM pause or establish transaction atomicity. Sampling can miss brief outages that recover without a reconnect or failed operation.
- The current guest protocol uses proto3 scalar defaults. A zero-valued field can be absent on the wire. The benchmark checks the presence of guest replies, map capacities and peer rows, then requires packet and byte growth in each direction and rewrite growth in descendants. It cannot distinguish omitted optional scalar zeros from actual zero counters independently of the compatible guest implementation.
- A failed step can contain partial observations or a prefix of the calculated deltas. A late reconnect takes precedence over earlier zero observations. Only complete passing steps support a zero-delta statement. The matrix rejects a passing report if its CLI failed, required coverage is incomplete, two replies per link are missing or the summary does not confirm the same run.
- The CLI stages reports on the output filesystem. It requires hard-link support and publishes JSON last. Ignore any partial bundle after an interruption. Trust only a complete bundle and a successful command exit. Errors retain phase and node context where available. The CLI excludes raw probe stderr and TOML source excerpts, redacts configured Virtax credentials and limits service diagnostics. Keep credentials out of topology names and image references, and review artifacts before sharing.
- The optional ICMP verdict covers collection of a valid latency and loss sample. The measured loss percentage may be nonzero. A missing utility, timeout or unavailable response is reported separately. Traffic dropped while the guest gate is closed is excluded from per-peer TC counters because the gate runs before packet classification.
