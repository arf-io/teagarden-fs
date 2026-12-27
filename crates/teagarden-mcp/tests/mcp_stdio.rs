//! In-application test for the MCP server: a REAL rmcp client drives the REAL server
//! over a real rmcp transport (an in-process duplex), exercising the actual
//! `initialize` handshake, JSON-RPC framing, and tool dispatch — not the internal
//! tool functions in isolation. This is the "in-application test of every delivered
//! surface" the project requires for the MCP gateway.
use rmcp::{model::CallToolRequestParams, ServiceExt};

use teagarden_mcp::{AppState, TeagardenMcpServer};

#[tokio::test]
async fn mcp_server_handshakes_and_dispatches_over_the_real_transport() {
    // A bidirectional in-process pipe stands in for the stdio transport; both halves
    // are AsyncRead+AsyncWrite, which rmcp turns into a transport automatically.
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);

    // Serve the real MCP server on one end.
    let server = TeagardenMcpServer::new(AppState::new());
    let server_task = tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });

    // Connect a real MCP client on the other end — this performs the protocol
    // `initialize` handshake (a regression in the server's capabilities/version
    // handling fails here).
    let client = ()
        .serve(client_io)
        .await
        .expect("MCP initialize handshake over the real transport");

    // The server reports peer info from the handshake.
    let info = client
        .peer_info()
        .expect("the handshake yields server info");
    assert_eq!(
        info.server_info.as_ref().map(|i| i.name.as_str()),
        Some("teagarden")
    );

    // List tools over the real JSON-RPC request/response path.
    let tools = client.list_all_tools().await.expect("tools/list");
    let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "audit_log_read",
            "file_read",
            "file_write",
            "memory_delete",
            "memory_get",
            "memory_list",
            "memory_set",
            "metrics_get",
            "share_accept",
            "share_create",
            "share_list",
            "share_revoke",
            "volume_create",
            "volume_list",
            "volume_mount",
            "volume_status",
            "volume_unmount",
        ]
    );

    // A client builds its arguments from the advertised schema.
    let memory_set = tools.iter().find(|t| t.name == "memory_set").unwrap();
    let properties = memory_set.input_schema["properties"]
        .as_object()
        .expect("memory_set advertises its arguments");
    assert!(properties.contains_key("key") && properties.contains_key("value"));

    // Call tools with arguments and without, and read the replies back.
    let call = |name: &'static str, arguments: serde_json::Value| {
        let client = &client;
        async move {
            let mut request = CallToolRequestParams::new(name);
            if let serde_json::Value::Object(map) = arguments {
                request = request.with_arguments(map);
            }
            let result = client.call_tool(request).await.expect("tools/call");
            let text = &result.content[0].as_text().expect("a text reply").text;
            serde_json::from_str::<serde_json::Value>(text).expect("a JSON reply")
        }
    };
    let stored = call(
        "memory_set",
        serde_json::json!({ "key": "a.b", "value": { "n": 7 } }),
    )
    .await;
    assert_eq!(stored["status"], "stored");
    let read = call("memory_get", serde_json::json!({ "key": "a.b" })).await;
    assert_eq!(read["value"]["n"], 7);
    let metrics = call("metrics_get", serde_json::Value::Null).await;
    assert!(metrics.is_object());

    // Clean shutdown.
    client.cancel().await.ok();
    server_task.abort();
}
