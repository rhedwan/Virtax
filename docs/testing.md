# Reproducing verification

Use a trusted checkout on x86-64 Linux. Required tools include a current stable Rust toolchain (tested with 1.100.1), rustfmt, Clippy, Clang with the BPF backend, Linux UAPI and libbpf headers, protoc, musl-gcc, Python 3.11+, Bash and ShellCheck. Use the locked dependency versions. The [hosted CI job](../.github/workflows/check.yml) has read-only repository permissions and does not run privileged VM tests.

## Build and unprivileged layers

```bash
rustup target add x86_64-unknown-linux-musl
scripts/test-all.sh
```

By default this runs the commands below, checks syntax and ShellCheck when available, checks CLI subcommand help and builds three local OCI layouts. The ignored Linux packet test has a separate entry point. The controlled cases include injected coordinator outcomes, competing locks, ambiguous ownership, missing observation fields, failed probes, counter regressions, stale sessions, deterministic retries and JSON and Markdown verdicts.

```bash
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-targets
python3 -B -m unittest discover -s crates/multiverse-demo/tests
cargo build --locked --workspace --release
for binary in multiverse-guestd mv-kv mv-webapp; do scripts/build-demo-image.sh "$binary"; done
```

On an unprivileged account with PostgreSQL tools and Valkey or Redis on PATH, also run the isolated client integration check.

```bash
python3 -B scripts/e2e-local-webapp.py --binary target/release/mv-webapp
```

## Kernel, Virtax and reliability layers

Reserve an otherwise idle, dedicated test worker. Use a root shell for the host harness. Verify KVM, TCX, BPF and namespace support, iproute2, flock, mount utilities, a working authorized vx CLI and an already configured Multiverse guest service. See [overlay safety and recovery](failure-recovery.md#test-only-guest-service-overlay) before use. The wrapper checks for a busy worker, stages a static guest daemon temporarily, and restores the prior service at exit. No registry push is required. BusyBox 1.37, PostgreSQL 16 Alpine and Valkey 8 Alpine must be available for import.

```bash
source /etc/profile.d/virtax.sh
export PATH="$HOME/.cargo/bin:$PATH"
scripts/test-networking.sh
MV_DISPOSABLE_HOST=1 scripts/test-recovery.sh
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/e2e-demo.sh
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/e2e-postgres-valkey.sh
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/benchmark-matrix.py --scenarios ABCDE --repeats 5
```

Use `MV_DISPOSABLE_HOST=1 scripts/test-all.sh` to run all of these layers in order with the default benchmark. On the tested two-vCPU worker, use `MV_DISPOSABLE_HOST=1 MV_MATRIX_LEASE_MS=6000 scripts/test-all.sh` for the measured longer-lease profile. The default 2,200 ms lease failed three of five parallel restores on the final build. Exit 77 or a SKIPPED message indicates an unexecuted layer. Do not give pull request jobs access to an authenticated worker. Do not run a concurrent build or another suite during live tests.

The fault driver builds a separate debug CLI with the `multiverse-core/fault-injection` feature. The normal CLI has no injection hooks. It tests first, middle, last and simultaneous participant errors, missing responses on either side of real RPCs, failed publication, failed cleanup, SIGINT, SIGTERM, SIGKILL, competing commands and operations on independent branches. It checks the actual Virtax inventory including VM phases, the saved branches and snapshots, fresh workload progress and two recovery passes. Five cycles restore an older Point, inspect resource counts and sample Linux MemAvailable. A short sequence cannot exclude slow memory growth.

The repeated benchmark uses a fresh private state directory and a fresh run ID for each invocation. A failing run returns nonzero. The matrix continues after failures only if cleanup was verified. Check the run reports before using the aggregate. Reproduction measures the current worker, caches and upstream image tags. To compare binary identity use the SHA-256 manifests retained with the measured runs.

## Inspecting bundles

```bash
python3 -B scripts/check-evidence.py benchmarks/results/kv-*
```

This offline command checks the report and summary values, environment files, aggregate arithmetic, expected membership and zero deltas. For current passing matrices it also reruns the matrix workload checks, including lease identity and fresh progress. Historical matrices predate the recorded lease field, so the script labels them as consistency checks only. A zero exit here means the records agree, even if an experiment correctly reported FAIL. Read the **measured verdict** in each result. The live benchmark commands themselves exit nonzero on failed or incomplete measurements.

On this small worker the additional workload profile can be selected explicitly.

```bash
MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/benchmark-matrix.py --scenarios ABCDE --repeats 5 --lease-ms 6000
```

A longer KV election lease delays detection of a primary failure. Application identity, fresh traffic, operation errors and reconnect requirements remain unchanged. Keep the results separate from the default profile.
