use anyhow::Result;
use std::sync::Arc;

use teagarden_metrics::{server::metrics_router, stats::RingBuffer, MetricsRegistry};

pub async fn serve(bind: &str) -> Result<()> {
    let addr: std::net::SocketAddr = bind
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid bind address '{bind}': {e}"))?;

    let registry = MetricsRegistry::new();
    let ring = Arc::new(RingBuffer::new());

    println!("Starting metrics server on http://{bind}");
    println!("  NOTE: the mount and upload paths do not feed these counters yet, so they");
    println!("  read zero except for what is recorded inside this process.");
    println!("  Prometheus: http://{bind}/metrics");
    println!("  Stats JSON: http://{bind}/stats");

    let app = metrics_router(registry, ring);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}
