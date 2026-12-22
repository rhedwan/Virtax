//! Only compiled for the explicit integration-test feature. A delayed response
//! occurs *after* an actual RPC, allowing deadline and orphan handling to run.
use anyhow::{Result, bail};

pub async fn at(phase: &str, node: &str, edge: &str) -> Result<()> {
    if std::env::var("MV_DISPOSABLE_HOST").as_deref() != Ok("1") {
        return Ok(());
    }
    let Ok(request) = std::env::var("MV_TEST_FAULT") else {
        return Ok(());
    };
    for spec in request.split(',') {
        let mut parts = spec.split('/');
        let action = parts.next();
        if parts.next() != Some(phase) || parts.next() != Some(node) || parts.next() != Some(edge) {
            continue;
        }
        eprintln!("fault {phase}/{node}/{edge}");
        match action {
            Some("error") => bail!("injected {phase}/{node}/{edge}"),
            Some("stall") => std::future::pending::<()>().await,
            _ => bail!("unknown test fault"),
        }
    }
    Ok(())
}
