# Guest networking and TCP continuity

## Scope

The tested layout uses x86-64 Linux, one guest interface named `eth0`, one IPv4 address per node and one fresh `/24` per branch. A node keeps its host octet. The guest needs TCX, eBPF loading and program queries, network administration, writable ARP sysctls, IPv4 socket tables under `/proc/net` and a working loopback interface. Aya 0.16 requires Linux 6.6 or later for TCX. The inspected Virtax guest image contains Linux 6.18.66. Build the updated guest daemon alongside the CLI. The original demonstration images predate the epoch protocol.

Virtax supplies the separate branch networks. The guest classifiers project addresses within a branch. They do not supply a firewall for arbitrary routes or external services. Restrict outbound access independently if a workload can send mail, charge accounts, or write to a remote database.

## How a connection survives

1. At initialization, the daemon loads both TCX programs, verifies their program IDs at the head of the respective hook lists, and pins the current address as a host-scoped `/32` on `lo`. It sets `arp_announce=2` on `all` and `eth0`, and `arp_ignore=1` on `eth0` to keep old loopback addresses out of normal peer ARP resolution.
2. The quiesce request sets the gate on both directions before socket discovery. The programs drop every frame passing those hooks, including ARP and unrelated IP traffic. The guest service uses Virtax management transport and a Unix socket. It can answer while the guest runs behind the gate.
3. The daemon parses `/proc/net/tcp` and `/proc/net/udp`, rejects malformed or ambiguous projections, reconciles stale keys and reads back inserted values. A second scan must yield the same socket mappings. The daemon acknowledges the epoch only after the config and prefix maps and both live hooks have been checked. An acknowledgement covers this scan interval. Applications and the kernel can still advance before the vCPUs stop.
4. A child inherits the closed gate. The restore hook requires the prepared epoch, a new prefix and the original host octet. It pins both IPs, adds the old prefix, rescans the restored sockets and verifies the TCX attachments. It writes the new config with the gate closed, then opens it. A best-effort UDP send encourages gateway ARP resolution. Successful application exchanges establish operational readiness.
5. On egress, an ancestral endpoint is rewritten to the current prefix with the same host octet. The per-guest flow key consists of protocol, peer host octet, local port and remote port. Its value records both socket-facing IPs. The reverse path restores those IPs before local socket lookup. IPv4 header and TCP or UDP pseudo-header checksums are adjusted incrementally. UDP zero checksums remain disabled. Address changes invalidate the packet hash.
6. Incoming TCP SYNs for a listener bound to an earlier address are projected to its original prefix. Wildcard listeners accept native connections. A fresh listener on the current IP wins over a stale listener map entry after a restart. For a conflicting projected TCP key, a socket lookup distinguishes an existing connection from a retired socket or listener. An active connection keeps its mapping. An unrepresentable conflict is rejected. Native port reuse can remove a stale projection. The next gated scan also removes stale keys.

The daemon exposes `translation_errors` for failed map writes, invalid translations, checksum failures and statistics insertion failures. `parse_errors` counts malformed or unsupported peer packets, including fragments. Both counters are cumulative in guest memory and are inherited at restore. Normal chaos drops are counted separately per peer and direction. Barrier drops happen before peer parsing.

## Clock and hook behavior

The relevant upstream Virtax source files are listed here so the behavior can be checked against the installed version.

| Upstream path | Relevant behavior |
| --- | --- |
| `worker/bin/src/work.rs`, `worker/bin/src/services/hooks.rs` | A capture of an already-paused machine skips the running-guest before-capture callback. Hook notification is bounded by a ten-second worker wait. |
| `guest/init/src/services.rs` | Init proxies calls to the guest service over a Unix socket. Its hook wait is five seconds. It counts a transport-level successful reply as answered even when the returned boolean is false. The daemon therefore returns RPC errors for failed hooks and configuration. |
| `worker/vmm/src/vm/arch/x86_64/state.rs` | The x86 save path records the KVM clock. Restore sets the saved clock with flags cleared and restores the saved processor MSRs, ordering TSC before TSC deadline. |
| `worker/vmm/src/vm/mod.rs`, `worker/vmm/src/vm/comeback.rs`, `guest/init/src/comeback.rs` | Pause stops vCPU execution. Resume and restore supply host time through the comeback mechanism. The guest module can set the wall clock. |
| `worker/vmm/tests/comeback.rs` | The upstream time checks use wall-clock seconds. These tests do not establish a bound on elapsed guest monotonic time across every pause and restore. |

The lease uses guest `Instant`. Its original deadline determines validity even on retries. A late release reports expiry and invalidates the checkpoint. The single watchdog polls after individual 100 ms sleeps. For a 60-second lease it requires 120 actual polls within or after the final twelve seconds before automatic release. A clock jump therefore cannot immediately spend the entire safety interval on the first post-restore poll. This extra protection applies only to automatic reopening. It never renews an acknowledgement.

A successful Point captures the *prepared* gate. The restore hook checks this state independently of how long the Point has been stored. After an address change the watchdog refuses to reopen using the old configuration. The protection is bounded. If restore stalls with the old IP for longer than the guard interval, automatic release can invalidate the restore and the child must fail readiness. A paused VM cannot run a watchdog. The host recovery command must resume it. A failed child restore requires cleanup. Closed epoch IDs remain in guest memory to reject delayed requests, growing with the number of operations.

## Capacity and unsupported cases

| Resource | Per-guest bound | Behavior |
| --- | ---: | --- |
| Ancestral prefixes | 256 | Each fresh generation consumes a slot. Prefixes remain for the lifetime of the lineage. No automatic eviction. |
| Loopback pins | Up to 257 addresses used by the design | One address for the current generation and one for each predecessor. Address installation or readback failures prevent readiness. |
| Projected flows | 65,536 | Non-LRU hash map. Oversize scans fail. Failed packet-path insertions drop the packet, increment a diagnostic and preserve existing entries. |
| IP-bound listeners | 4,096 | Wildcard listeners need no entry. An ambiguous wildcard and IP-bound combination on the same port fails preparation. |
| Chaos rules | 1,024 | A bidirectional rule uses two direction keys. |
| Peer statistics | 256 | Indexed by IPv4 host octet. |

These are map and addressing bounds. The host may reach memory, disk, CPU, subnet or Virtax limits much earlier. A depth of 256 has not been established in live VMs. The compiler targets x86. The parser only discovers IPv4 socket tables. IPv6, IPv4-mapped sockets in IPv6 tables, multiple interfaces, VLAN encapsulation, multicast, external connection continuity and general NAT are outside the supported model. Translation of ICMP is limited to echo traffic. The UDP test exercises connected datagrams. UDP has no TCP-like reconnect or delivery guarantee. Concurrent listener rebinding and socket creation after the final scan remain races. Two simultaneous sockets that project to the same on-wire tuple cannot both be represented. A stream may also fail if application timeouts, retransmission limits or external systems intervene.

The gate does not drain host tap queues, guest receive queues, socket buffers or netem queues. TCP can retransmit missing bytes when both sides retain compatible state. No guarantee covers all in-flight packets, cross-node transactions or arbitrary application-level consistency.

## Verification

The dependency-free checks run on a development machine.

```bash
./crates/multiverse-guestd/tests/portable.sh
```

For real packet tests build a trusted checkout on a disposable Linux host with iproute2, Python 3, Clang with BPF headers, the Rust toolchain and the required namespace and kernel capabilities.

```bash
binary=$(./scripts/test-networking.sh --build)
sudo ./scripts/test-networking.sh "$binary"
```

A root shell on the disposable host can run `./scripts/test-networking.sh` directly. Missing operating system or privilege prerequisites yield `SKIPPED` and exit 77. The script creates two uniquely named namespaces and a private veth pair, checks both completion markers and removes only the namespaces it created. Interruption by SIGKILL bypasses shell cleanup. Inspect the run-specific namespace names before any manual cleanup. The Rust test refuses to configure the host network namespace.

The test changes addresses twice, keeps multiple TCP streams open, checks socket cookies and endpoint tuples, sends a request behind the barrier, checks bidirectional sequenced exchanges, opens additional child connections, reuses a closed socket's port and restarts an IP-bound listener on the new IP. It also checks one-sided gating in both directions, connected UDP with and without checksums, a simulated watchdog clock jump, actual kernel flow-map exhaustion, and continued progress of an existing connection after exhaustion. These address changes are a Linux networking test. VM-level fork evidence must come from the separate Virtax runs.

Each `NETNS` line summarizes a fixed-order comparison on the same connection. The three modes are bare veth, classifiers with native addressing and active translation. Each mode performs 20 warm-up exchanges, 200 timed eight-byte request/reply exchanges and a verified 4 MiB transfer plus a final acknowledgement. Divide bytes by elapsed bulk seconds to obtain effective throughput. Client process CPU time covers the timed exchanges, bulk transfer and test overhead. Client namespace TCP retransmission deltas come from `/proc/net/snmp`. These measurements include scheduler, route and TCP stack effects. They neither isolate classifier execution time nor directly estimate packet loss.

## Running guest timeout found in fault testing

A controlled eight-second delay before pausing one gated VM left that VM running while its two peers were paused. The guest had `tcp_retries2=15`. Its two client sockets accumulated unsent bytes and showed timer 04 in `/proc/net/tcp`. Both disappeared, `TcpExtTCPAbortOnTimeout` rose from 0 to 2 and the client reported ETIMEDOUT on both. The restored service began exchanging data on two new connections. This was a continuity failure.

The observed behavior is consistent with Linux's [TCP probe timer](https://github.com/torvalds/linux/blob/v6.18/net/ipv4/tcp_timer.c#L360-L406) and [probe retransmission logic](https://github.com/torvalds/linux/blob/v6.18/net/ipv4/tcp_output.c). A local transmit failure can lead to repeated probes while the egress gate remains closed. The probe count can reach the configured limit even when the ordinary TCP retransmission timeout count stays flat. The test did not trace individual kernel functions.

The coordinator now budgets two seconds in aggregate to close, verify and pause, with a separate two-second budget for resume and release. This changes the production timeout, keeping the same failure assertions and the eight-second post-capture timeout while every vCPU is paused. No TCP retry sysctls are changed. Recovery also checks saved session evidence. These bounds mitigate the observed failure on a responsive worker. A killed coordinator, delayed recovery or long fault can still break TCP. Run recovery promptly.
