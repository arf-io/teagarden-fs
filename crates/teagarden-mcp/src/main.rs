//! Binary entry point for the teagarden MCP server.
//!
//! Initialises tracing and the shared `AppState`, then runs the server over
//! stdio.
//!
//! stdio is the ONLY transport. An HTTP transport was deliberately removed: the
//! MCP server performs no authentication, and a loopback-bound HTTP MCP server is
//! reachable from any web page the user visits via DNS rebinding (the class of
//! issue behind RUSTSEC-2026-0189). Shipping no HTTP surface makes that
//! unreachable by construction rather than by configuration.

use anyhow::Result;
use tracing_subscriber::EnvFilter;

use teagarden_mcp::{AppState, TeagardenMcpServer};

#[cfg(not(feature = "transport-stdio"))]
compile_error!("The `transport-stdio` feature is required: stdio is the only transport.");

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let state = AppState::new();
    let server = TeagardenMcpServer::new(state);

    run(server).await
}

#[cfg(feature = "transport-stdio")]
async fn run(server: TeagardenMcpServer) -> Result<()> {
    use rmcp::ServiceExt;

    tracing::info!("teagarden-mcp starting on stdio");
    let service = server.serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;
    Ok(())
}
