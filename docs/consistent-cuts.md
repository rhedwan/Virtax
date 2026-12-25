# Consistent cuts, checked connection by connection

A cluster snapshot is a set of per-machine Virtax Points. It is only useful if
all of them show one instant that really happened. If machine B's Point holds
bytes that machine A's Point has not sent yet, the fork starts in a state that
never existed: A's copy writes different bytes for the same TCP sequence
numbers, or B's copy drops data it believes A already holds.

Multiverse keeps that from happening with an eBPF gate on every member's
`eth0`, and it also proves it for every snapshot.

## The ledger

`multiverse_tc.c` keeps a `CUT_LEDGER` map in every guest. For each TCP
connection to another member it records, in raw TCP sequence space, the
highest sequence number and ACK the guest sent and the highest it received.
Both hooks update it only for packets they let through, and the gate drops
packets before the ledger sees them. A packet reaches a receiver only after it
left its sender, so in any real instant, for every connection and direction:

- the receiver's highest received byte is not after the sender's highest sent
  byte (otherwise: `orphan-data`), and
- the highest ACK a machine received is not after the highest ACK its peer
  sent (otherwise: `orphan-ack`).

An entry heard from a peer that has no record of the connection, and that was
not closed with a FIN or a reset, is an `orphan-connection`. Sequence numbers
are compared modulo 2^32. Each entry also keeps the sequence number of the SYN
that opened it, so a reused four-tuple is never compared with the connection
that used it before. The check needs no overlay, no extra header and no change
to the applications: it reads the sequence numbers TCP already carries. The
pure check is [`crates/multiverse-core/src/cut.rs`](../crates/multiverse-core/src/cut.rs).

What it does not cover: UDP and ICMP; connections to addresses outside the
branch, which no Point in the cut can vouch for (they are counted as
`external`); and connections that carried no packet since the guest service
attached its hooks at boot. Behind a closed gate, guestd forgets entries of
connections it no longer has a socket for and that ended with a FIN each way
or a reset.

## Capturing the first packet

The [etcd example](../examples/etcd-cluster.toml) sets `wait_for_network = true`
under `[defaults]`. At cold boot, the CLI waits for every guest to confirm both
network hooks are attached before it lets any etcd process start. A fork
resumes those processes directly. Other topologies keep their usual startup
order unless they opt in. Each node needs an OCI image, an absolute command
and the `multiverse` guest service.

Build the CLI from this revision and refresh any cached `multiverse-guestd:v0.4.0`
image before using this option. Earlier builds under the same tag lack the
launcher. In the snapshot proof, `matched_syn` counts connections for which
both guests saw the same opening SYN. The etcd test requires this count to
equal `connections` and verifies that both forks restored the sealed cut.

## Three readings of every ledger

1. **Verify.** After every member has closed its gate, the coordinator reads
   each ledger (`GetLedger`). The cross-member check runs on these readings.
   A cut that fails is never published (except for the `apart` control).
2. **Release.** The guest reads its ledger again under its lock just before it
   opens the gate, and returns the digest with the release. It must equal the
   Verify digest: nothing crossed the gate while the Point was being taken.
3. **Restore.** In a fork, `after-start-from-point` reads the ledger the Point
   holds before the fork's gate first opens. The fork is refused unless that
   digest equals the one the cut was checked with. This proves the Point is
   the instant that was checked, even if Virtax took it later than asked.

The digests, the counts and every violation are stored with the snapshot in
`state.json` (`snapshots.<name>.cut`). The published `multiverse-guestd:v0.4.0`
image includes the ledger. With a guest service that predates it, snapshots are
taken as before, carry no proof, and the CLI prints a warning.

## Capture modes

`multiverse --capture MODE snapshot ...`, or `MULTIVERSE_CAPTURE=MODE`.

| Mode | What happens behind the closed gates |
| --- | --- |
| `paused` (default) | Pause every member, capture, wait until the pool holds every Point, resume, release. |
| `running` | Never pause. Capture each member while it runs; release once every guest's own kernel log reports the capture's freeze (`virtax_guest: resumed N`). |
| `apart` | A negative control. Members are captured one after another, each behind its own gate, with traffic flowing in between. The check must flag it, and a fork of it needs `--allow-inconsistent-cut`. |

## Tests

- `scripts/test-networking.sh` runs the ledger on real Linux TCP in two
  network namespaces: cuts behind two closed gates check consistent across two
  address switches with translated sockets, the restore reads exactly the
  gated ledger, and a cut taken one side at a time with 20 requests in between
  is caught.
- `scripts/bench-cut.py` boots [`examples/mesh-cluster.toml`](../examples/mesh-cluster.toml):
  six machines, each streaming hash-chained records to every other over one
  TCP connection per pair (15 connections, 30 streams). Every record names the
  hash of the one before it and the wall-clock nanosecond it was made at, so a
  fork that re-creates a record in another history breaks the chain at the
  receiver. Each round snapshots the live mesh, reads the cut proof and the
  parent's longest silence, forks the snapshot and checks that every stream in
  the fork carried on: same connection, unbroken chain, records still
  arriving.

## Results

Run on the 2-vCPU, 7.8 GiB test worker (nested KVM, Virtax 0.1.20): six
1-vCPU machines with 256 MiB each, every pair streaming 500 records a second
each way. The three modes take turns, round by round. Each round removes its
fork and its snapshot, so the next one starts from the same six machines.
Raw rows, per-step timings and per-node traces: [results/cut/bench.json](../results/cut/bench.json).

| Capture | Rounds | Cut check | Forks where all 30 streams carried on | Gate closed, median (max) | Longest stream silence on the parent, median (max) |
| --- | ---: | --- | ---: | ---: | ---: |
| `paused` | 24 | 24 of 24 consistent | 24 of 24 | 1,253 ms (2,893 ms) | 1,498 ms (3,204 ms) |
| `running` | 16 (2 aborted) | 14 of 14 consistent | 14 of 14 | 1,140 ms (1,481 ms) | 1,297 ms (1,729 ms) |
| `apart` | 8 | 8 of 8 inconsistent (30 to 30 violations each) | 0 of 8 | 551 ms (1,641 ms) | 690 ms (1,643 ms) |

Captures that were aborted, with no snapshot published:
- `running` round 8: taken failed on m1: RPC deadline exceeded: deadline has elapsed, m2: RPC deadline exceeded: deadline has elapsed, m6: RPC deadline exceeded: deadline has elapsed
- `running` round 11: taken failed on m2: RPC deadline exceeded: deadline has elapsed, m4: RPC deadline exceeded: deadline has elapsed, m5: RPC deadline exceeded: deadline has elapsed, m6: RPC deadline exceeded: deadline has elapsed

- Every published snapshot was sealed when its gates opened, and every fork,
  the `apart` ones included, restored exactly the ledger its cut was checked
  with (46 of 46).
- Every `apart` round had 30 violations, one per directed stream, and the
  first was always `orphan-data`: a later machine's Point held bytes an
  earlier one's Point had not sent (14 to 32 KB). Forked anyway, no stream
  delivered another record.
- The parent's 30 streams stayed connected and unbroken through all 48
  captures, the aborted ones included: a stream that breaks stays marked
  broken, and the last round found none. "Longest silence" is the largest gap
  between two records on any parent stream during the round, so it includes
  TCP's retransmission after the gate opens.
- The two aborted `running` captures are Virtax holding a machine paused for
  its freeze past the 2-second budget Multiverse allows a running member
  behind a closed gate. The coordinator released every gate and removed the
  Points; nothing was published.

The kernel test (`scripts/test-networking.sh`) prints
`NETNS ledger gated_cuts=consistent apart_cut_orphans=1`.
