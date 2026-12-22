//! A write-ahead intent and an operation label bridge the interval between
//! remote creation and receiving a resource ID. Never delete by prefix alone.
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use tokio::time::{sleep, timeout};
use virtax::Phase;

use crate::engine::unwrap_arrival;
use crate::resources::{OWNER, owned, settle, verified_owner};
use crate::state::{Pending, Work};
use crate::{ClusterState, MultiverseEngine, storage};

/// Retirement has a complete manifest. Only a failed create/capture may
/// have succeeded remotely without returning its resource ID.
fn candidate(op: &Pending, resource: &str) -> bool {
    op.expected.contains(resource)
        || matches!(op.work, Work::Provision { .. } | Work::Checkpoint { .. })
}

// A name without a matching owner can block journal retirement, but can
// never authorize deletion. This includes an RPC that lost its response.
fn related(owner: &str, name: &str, labels: &std::collections::BTreeMap<String, String>) -> bool {
    name.starts_with(&format!("mv-{owner}-")) || labels.get(OWNER).is_some_and(|v| v == owner)
}

/// Scan the unfiltered inventory. An ownership label can be removed or
/// changed after creation. Absence from a label query cannot prove deletion.
fn verify_absent(
    op: &Pending,
    kind: &str,
    inventory: impl IntoIterator<Item = (String, bool)>,
) -> Result<()> {
    let remaining = inventory
        .into_iter()
        .filter_map(|(resource, related)| {
            if related {
                Some(resource)
            } else if op.expected.contains(&resource) {
                Some(format!("{resource} (missing or changed ownership)"))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    ensure!(
        remaining.is_empty(),
        "{kind} still present: {}",
        remaining.join(", ")
    );
    Ok(())
}

impl MultiverseEngine {
    pub(crate) async fn finish<T>(&self, id: &str, result: Result<T>) -> Result<T> {
        match result {
            Ok(value) => Ok(value),
            Err(cause) => {
                // A rename may have succeeded before a directory sync failed.
                // Reload first. Never compensate a committed operation.
                if let Err(err) = self.reconcile(id, false).await {
                    bail!("{cause:#}; operation {id} recovery: {err:#}")
                }
                Err(cause)
            }
        }
    }

    pub async fn recover(&self) -> Result<()> {
        let _locks = self.store.lock(true, &[])?;
        if !self.store.exists()? {
            return Ok(());
        }
        self.drain().await
    }

    async fn drain(&self) -> Result<()> {
        let mut errors = Vec::new();
        let state = self.store.load()?;
        // Parent recovery has priority even if there are many failed forks.
        let mut pending = state.pending.iter().collect::<Vec<_>>();
        pending.sort_by_key(|(_, p)| !matches!(p.work, Work::Checkpoint { .. }));
        for (id, p) in pending {
            if let Err(err) = self.reconcile(id, true).await {
                errors.push(format!(
                    "{} {}/{} {id}: {err:#}",
                    state.name, p.branch, p.phase
                ));
            }
        }
        ensure!(errors.is_empty(), "recovery errors: {}", errors.join(" | "));
        Ok(())
    }

    pub(crate) async fn reconcile(&self, id: &str, explicit: bool) -> Result<()> {
        let state = self.store.load()?;
        let Some(p) = state.pending.get(id) else {
            return Ok(());
        };
        verified_owner(id)?;
        let passes = if p.uncertain && explicit { 2 } else { 1 };
        for pass in 0..passes {
            if pass != 0 {
                sleep(Duration::from_secs(2)).await;
            }
            // An accepted capture can continue to freeze the VM and disk
            // after the request returned. Do not race resume or Point
            // removal against that work. Even if settling times out, always
            // attempt compensation on every recorded parent.
            let mut errors = Vec::new();
            if let Work::Checkpoint { members, .. } = &p.work {
                if matches!(p.phase.as_str(), "capture" | "ready") {
                    let captures = async {
                        let points = self.client.points().list().label(OWNER, id).await?;
                        settle(points.iter().map(|pt| async {
                            self.client.point(&pt.id).ready().await?;
                            Ok(())
                        }))
                        .await?;
                        Ok::<_, anyhow::Error>(())
                    };
                    if let Err(err) = timeout(Duration::from_secs(6), captures)
                        .await
                        .context("settling pending captures exceeded deadline")
                        .and_then(|v| v)
                    {
                        errors.push(format!("settle captures: {err:#}"));
                    }
                }
                if let Err(err) = self.recover_parent(id, p, members).await {
                    errors.push(format!("{err:#}"));
                }
            }
            if let Err(err) = timeout(Duration::from_secs(60), self.remove_owned(id, p, &state))
                .await
                .context("resource reconciliation deadline")
                .and_then(|v| v)
            {
                errors.push(format!("{err:#}"));
            }
            ensure!(errors.is_empty(), "{}", errors.join(" | "));
        }
        ensure!(
            !p.uncertain || explicit,
            "{} RPC outcome uncertain; run multiverse recover to rescan",
            p.phase
        );
        self.store.update(|state| {
            if let Work::RetireBase { disk, .. } = &p.work {
                state.base_disks.retain(|_, d| d != disk);
                state.base_owners.remove(disk);
            }
            if let Work::Provision { subnet } = &p.work {
                state.released.insert(subnet.clone());
            }
            state.pending.remove(id);
            Ok(())
        })?;
        // An unhealthy application is actionable, but must not permanently
        // lock a mechanically recovered branch out of heal, rewind or destroy.
        if let Work::Checkpoint { members, .. } = &p.work
            && !matches!(p.phase.as_str(), "reserved" | "preflight")
        {
            self.verify_parent_workload(p, members)
                .await
                .context("journal cleared and gates released, parent workload unhealthy")?;
        }
        Ok(())
    }

    async fn remove_owned(&self, id: &str, p: &Pending, state: &ClusterState) -> Result<()> {
        #[cfg(feature = "fault-injection")]
        crate::faults::at("cleanup", &p.branch, "before").await?;
        let c = &self.client;
        match &p.work {
            Work::Checkpoint { .. } | Work::RetirePoint => {
                ensure!(
                    !state.snapshots.values().any(|s| s.epoch == id),
                    "epoch is committed"
                );
                let points = c.points().list().label(OWNER, id).await?;
                settle(points.iter().map(|pt| async {
                    ensure!(
                        candidate(p, pt.id.as_ref())
                            && owned(id, &pt.name, &pt.labels)
                            && !state.snapshots.values().any(|s| s
                                .points
                                .values()
                                .any(|sp| sp.point_id == pt.id.to_string())),
                        "ambiguous or referenced Point {}",
                        pt.id
                    );
                    c.point(&pt.id)
                        .remove()
                        .await
                        .with_context(|| format!("remove Point {}", pt.id))?;
                    Ok(())
                }))
                .await?;
                verify_absent(
                    p,
                    "Points",
                    c.points()
                        .list()
                        .await?
                        .iter()
                        .map(|pt| (pt.id.to_string(), related(id, &pt.name, &pt.labels))),
                )?;
            }
            Work::RetireBase { disk, owner } => {
                verified_owner(owner)?;
                ensure!(
                    state.base_owners.get(disk) == Some(owner),
                    "disk owner mismatch"
                );
                let disks = c.disks().list().label(OWNER, owner).await?;
                if let Some(d) = disks.iter().find(|d| d.id.to_string() == *disk) {
                    ensure!(
                        owned(owner, &d.name, &d.labels)
                            && d.labels.get("multiverse-role").is_some_and(|v| v == "base")
                            && !d.frozen,
                        "refuse ambiguous base disk {disk}"
                    );
                    c.disk(&d.id)
                        .remove()
                        .await
                        .with_context(|| format!("remove base disk {disk}"))?;
                }
                ensure!(
                    !c.disks()
                        .list()
                        .await?
                        .iter()
                        .any(|d| d.id.to_string() == *disk),
                    "base disk {disk} still present or lost owner label"
                );
            }
            Work::Provision { .. } | Work::RetireBranch => {
                ensure!(
                    !state.branches.values().any(|b| b.owner == id),
                    "operation still owns a committed branch"
                );
                let machines = c.machines().list().label(OWNER, id).await?;
                let vms = settle(machines.iter().map(|vm| async {
                    ensure!(
                        candidate(p, vm.id.as_ref())
                            && owned(id, &vm.name, &vm.labels)
                            && !state.branches.values().any(|b| b
                                .nodes
                                .values()
                                .any(|n| n.machine_id == vm.id.to_string())),
                        "ambiguous or referenced VM {}",
                        vm.id
                    );
                    if vm.phase != Phase::Stopped || vm.wanted != Phase::Stopped {
                        unwrap_arrival(c.machine(&vm.id).stop().force().wait().await?, &vm.name)?;
                    }
                    // Do not cascade to any extra, externally attached disks.
                    c.machine(&vm.id)
                        .remove()
                        .await
                        .with_context(|| format!("remove VM {}", vm.id))?;
                    Ok(())
                }))
                .await;
                let disks = c.disks().list().label(OWNER, id).await?;
                let boot = settle(
                    disks
                        .iter()
                        .filter(|d| !state.base_owners.contains_key(&d.id.to_string()))
                        .map(|d| async {
                            ensure!(
                                candidate(p, d.id.as_ref())
                                    && owned(id, &d.name, &d.labels)
                                    && !d.frozen
                                    && !state.base_disks.values().any(|v| *v == d.id.to_string())
                                    && !state.branches.values().any(|b| b
                                        .nodes
                                        .values()
                                        .any(|n| n.boot_disk_id == d.id.to_string())),
                                "refuse ambiguous disk {}",
                                d.id
                            );
                            c.disk(&d.id)
                                .remove()
                                .await
                                .with_context(|| format!("remove disk {}", d.id))?;
                            Ok(())
                        }),
                )
                .await;
                let networks = c.networks().list().label(OWNER, id).await?;
                let nets = settle(networks.iter().map(|n| async {
                    ensure!(
                        candidate(p, n.id.as_ref())
                            && owned(id, &n.name, &n.labels)
                            && !state
                                .branches
                                .values()
                                .any(|b| b.network_id == n.id.to_string()),
                        "refuse ambiguous network {}",
                        n.id
                    );
                    c.network(&n.id)
                        .remove()
                        .await
                        .with_context(|| format!("remove network {}", n.id))?;
                    Ok(())
                }))
                .await;
                let errors = [vms, boot, nets]
                    .into_iter()
                    .filter_map(Result::err)
                    .map(|e| format!("{e:#}"))
                    .collect::<Vec<_>>();
                ensure!(errors.is_empty(), "{}", errors.join(" | "));
                verify_absent(
                    p,
                    "VMs",
                    c.machines()
                        .list()
                        .await?
                        .iter()
                        .map(|vm| (vm.id.to_string(), related(id, &vm.name, &vm.labels))),
                )?;
                verify_absent(
                    p,
                    "networks",
                    c.networks()
                        .list()
                        .await?
                        .iter()
                        .map(|net| (net.id.to_string(), related(id, &net.name, &net.labels))),
                )?;
                verify_absent(
                    p,
                    "disks",
                    c.disks().list().await?.iter().map(|disk| {
                        (
                            disk.id.to_string(),
                            related(id, &disk.name, &disk.labels)
                                && !state.base_owners.contains_key(&disk.id.to_string()),
                        )
                    }),
                )?;
            }
        }
        Ok(())
    }

    pub async fn destroy_branch(&self, branch: &str) -> Result<()> {
        let _locks = self.store.begin(&[branch])?;
        let owner = self.store.update(|state| retire_branch(state, branch))?;
        self.reconcile(&owner, true).await
    }

    pub async fn prune_snapshot(&self, name: &str) -> Result<()> {
        let _locks = self.store.lock(true, &[])?;
        let epoch = self.store.update(|state| {
            ensure!(
                state.pending.is_empty(),
                "recover unfinished operations before pruning"
            );
            retire_snapshot(state, name)
        })?;
        self.reconcile(&epoch, true).await
    }

    pub async fn destroy_all(&self, keep_base_disks: bool) -> Result<()> {
        let _locks = self.store.lock(true, &[])?;
        if !self.store.exists()? {
            return Ok(());
        }
        self.drain().await?;
        self.store.update(|s| {
            for name in s.branches.keys().cloned().collect::<Vec<_>>() {
                retire_branch(s, &name)?;
            }
            for name in s.snapshots.keys().cloned().collect::<Vec<_>>() {
                retire_snapshot(s, &name)?;
            }
            if !keep_base_disks {
                for disk in s.base_disks.values() {
                    let owner = s.base_owners.get(disk).context("unowned base disk")?;
                    verified_owner(owner)?;
                    s.pending.insert(
                        storage::operation_id()?,
                        Pending::new(
                            "base",
                            Work::RetireBase {
                                disk: disk.clone(),
                                owner: owner.clone(),
                            },
                        ),
                    );
                }
            }
            Ok(())
        })?;
        self.drain().await?;
        if !keep_base_disks {
            self.store.delete()?;
        }
        Ok(())
    }
}

fn retire_branch(s: &mut ClusterState, name: &str) -> Result<String> {
    let owner = s.branch(name)?.owner.clone();
    verified_owner(&owner)?;
    let item = Pending::retire_branch(s.branch(name)?);
    ensure!(
        s.pending.insert(owner.clone(), item).is_none(),
        "owner busy"
    );
    s.branches.remove(name);
    Ok(owner)
}

fn retire_snapshot(s: &mut ClusterState, name: &str) -> Result<String> {
    let snap = s.snapshot(name)?;
    verified_owner(&snap.epoch)?;
    let epoch = snap.epoch.clone();
    let item = Pending::retire_snapshot(snap);
    ensure!(
        s.pending.insert(epoch.clone(), item).is_none(),
        "Point owner busy"
    );
    s.snapshots.remove(name);
    Ok(epoch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mislabeled_or_untracked_resources_prevent_retirement() {
        let mut retire = Pending::new("main", Work::RetireBranch);
        retire.expected.insert("owned".into());
        assert!(candidate(&retire, "owned"));
        assert!(!candidate(&retire, "unexpected"));
        let remaining = [("owned".to_owned(), false)];
        let error = verify_absent(&retire, "VMs", remaining).unwrap_err();
        assert!(error.to_string().contains("missing or changed ownership"));
        assert!(verify_absent(&retire, "VMs", [("unexpected".to_owned(), true)]).is_err());
        assert!(verify_absent(&retire, "VMs", [("unrelated".to_owned(), false)]).is_ok());
        assert!(verify_absent(&retire, "VMs", []).is_ok());
    }

    #[test]
    fn timeout_before_returning_id_still_requires_label_and_name() {
        let owner = "0123456789abcdef0123456789abcdef";
        let name = format!("mv-{owner}-node");
        let labels = std::collections::BTreeMap::new();
        let op = Pending::new(
            "child",
            Work::Provision {
                subnet: "10.64.3.0/24".into(),
            },
        );
        assert!(candidate(&op, "late"));
        assert!(!owned(owner, &name, &labels));
        assert!(
            verify_absent(
                &op,
                "disks",
                [("late".to_owned(), related(owner, &name, &labels))]
            )
            .is_err()
        );
    }
}
