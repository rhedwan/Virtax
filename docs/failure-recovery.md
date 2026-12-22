# Recovering interrupted operations

Use one state path per cluster on a trusted local filesystem. It must support advisory file locks, atomic rename and directory sync. State contains the topology including any application environment variables. Protect the parent directory, keep it private and do not publish state or raw logs. Do not rename, copy or edit an active file. Symlink and hard-link aliases of the file are refused. The lock files alongside it are intentionally persistent. Processes must cooperate and use the same path. No mechanism fences a second independent controller or an out-of-band Virtax operator.

## Recovery procedure

1. Stop competing operations on this cluster. Locate the original state path in the CLI invocation or the test's initial output. Retain it until reconciliation finishes. Keep the same Virtax control target and access.
2. Run the following against that file. The first command is safe to repeat. Confirm the affected branches are running, the expected generation is present, translation and parse errors are zero and every guest reports an open gate. Then check workload probes and data invariants.

```bash
multiverse --state "$state" recover
multiverse --state "$state" status main
multiverse --state "$state" exec main node-1 -- /bin/mv-kv probe --json
```

3. If recovery fails, inspect the named operation and its errors. The following read-only views show pending work without dumping application configuration. Match **both** the generated name and the operation label, and compare known IDs. Preserve any ambiguous resource. Restore control connectivity and resolve timeouts or conflicting lifecycle requests before retrying.

```bash
jq '.pending | to_entries[] | {epoch:.key, branch:.value.branch, phase:.value.phase, expected:.value.expected, uncertain:.value.uncertain}' "$state"
for kind in machine point disk network; do
  vx --json "$kind" list | jq --arg key "${kind}s" '.[$key][] | select(.labels["multiverse-op"]) | {id,name,phase,owner:.labels["multiverse-op"]}'
done
```

4. A message that the journal cleared but the workload is unhealthy means mechanical recovery succeeded. A changed TCP identity still fails the recovery check, even when the application has reconnected. Correct application faults, heal injected rules or rewind from a verified checkpoint. A later empty recovery pass does not establish workload health. A paused VM cannot run its watchdog, so do not wait for the guest lease to resume it. Do not destroy a parent to fix a failed checkpoint.

## Failure boundaries

| Interruption | Journal and compensation |
| --- | --- |
| Before preparation | Operation name, branch and membership reserved before dispatch. No speculative resume on a failed preflight. |
| Quiesce or verify | Release the recorded epoch on all attempted guests, including missing replies. Releasing an unseen epoch prevents a delayed acquire. |
| Pause through resume | Check stable ownership and lifecycle. For capture or Point readiness failures, first allow up to six seconds for the provisional captures to settle. Attempt resume even if settling fails. Wait for Running and release the matching gates. Check mechanical health, then reconcile partial Points. Validate saved sessions after the journal clears. |
| Gate release or parent health | Retry incomplete release. Discard uncommitted Points. A failed workload check is reported separately once VM and gate recovery succeeds. |
| Network, image, disk, VM or restored service | Remove owned provisional VMs, writable disks and networks, including creations found by operation metadata after a missing reply. Return a failed subnet to the allocation pool only after reconciliation. |
| Parallel fork | Wait for local outcomes from all siblings. Successful branches remain committed individually. The command returns an error if any sibling failed. |
| Rewind | Build a new incarnation on a separate subnet and check readiness. Atomically publish the new branch and journal retirement of the old one. Before this swap the old branch remains available. After it, a retirement error requires recovery of the old resources. Budget headroom for both. |
| Deletion | Reserve retirement intent with known IDs before deletion. Check references and owner labels, avoid cascading disk deletion, then verify absence in full inventory. A changed or missing owner can leave manual work. Cached image bases have separate retirement records. |

[State writes](../crates/multiverse-core/src/storage.rs) use a private temporary file, sync, atomic replacement and directory sync. Each mutation reloads under the short metadata lock. Lifecycle operations take a shared cluster lock and ordered branch locks. Recovery, initialization, pruning and whole-cluster teardown use the exclusive cluster lock. Interrupting the CLI releases operating system locks, leaving the last durable phase for explicit recovery. Rollback cannot reverse external application writes.

[Reconciliation](../crates/multiverse-core/src/recovery.rs) retries after uncertain outcomes. An interrupted provisioning or a pause or capture with uncertain remote completion requires explicit recovery and two passes separated by two seconds. This finite interval cannot prove that a late RPC will never finish. Inspect the recorded IDs and label again if the control service had a long outage. Legacy manifests without ownership evidence cannot safely authorize automated deletion. A corrupt or missing journal, storage failure, unavailable controller, blocked guest or indefinitely delayed mutation can require manual intervention. Preserve the relevant inventory. Never use a global cleanup or a subnet match as an ownership test.

## Test-only guest service overlay

[with-test-guest.sh](../scripts/with-test-guest.sh) requires explicit disposable-host mode, root, an idle dedicated worker, an existing installed service and a local static guest binary. It holds a host test lock, temporarily bind-mounts the binary read-only on the worker's cached service executable, and checks the restored checksum at exit. Reserve the worker exclusively. Other service starts could also see the test binary. Do not rebuild it mid-test. This harness is specific to the observed worker layout.

An uncatchable signal to the wrapper or a host crash can bypass its trap. If interrupted, first finish recovery of this run's VMs. Inspect `findmnt` and the inode and device of the exact cached executable and local build. Unmount only the proven test bind mount if still present. Verify the original executable against its pre-run checksum. The interruption tests signal individual CLI children, leaving the wrapper in place.
