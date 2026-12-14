use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::automation::{AutomationRuntime, CallContext, Frontend};
use crate::ssh::ProgressCallback;

const LATEST_PROTOCOL_VERSION: &str = "2025-11-25";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    LATEST_PROTOCOL_VERSION,
];
const MAX_CONCURRENT_TOOL_CALLS: usize = 32;
const OUTBOUND_QUEUE_CAPACITY: usize = 256;
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30);

struct StdioServer {
    allow_config_import: bool,
    runtime: Arc<AutomationRuntime>,
    shutdown: CancellationToken,
    calls: Arc<Semaphore>,
    in_flight: Arc<StdMutex<HashMap<String, Arc<CancellationToken>>>>,
}

impl StdioServer {
    fn new(allow_config_import: bool) -> Arc<Self> {
        Arc::new(Self {
            allow_config_import,
            runtime: AutomationRuntime::new(),
            shutdown: CancellationToken::new(),
            calls: Arc::new(Semaphore::new(MAX_CONCURRENT_TOOL_CALLS)),
            in_flight: Arc::new(StdMutex::new(HashMap::new())),
        })
    }

    fn register_in_flight(&self, id: &Value) -> (Arc<CancellationToken>, InFlightGuard) {
        let token = Arc::new(CancellationToken::new());
        let key = request_id_key(id);
        if let Some(ref key) = key {
            let mut map = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(key.clone(), token.clone());
        }
        let guard = InFlightGuard {
            map: self.in_flight.clone(),
            key,
            token: token.clone(),
        };
        (token, guard)
    }

    fn cancel_request(&self, request_id: &Value) -> bool {
        let Some(key) = request_id_key(request_id) else {
            return false;
        };
        let token = {
            let map = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&key).cloned()
        };
        if let Some(token) = token {
            token.cancel();
            true
        } else {
            false
        }
    }
}

struct InFlightGuard {
    map: Arc<StdMutex<HashMap<String, Arc<CancellationToken>>>>,
    key: Option<String>,
    token: Arc<CancellationToken>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            if map
                .get(&key)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.token))
            {
                map.remove(&key);
            }
        }
    }
}

fn request_id_key(id: &Value) -> Option<String> {
    if id.is_null() {
        return None;
    }
    serde_json::to_string(id).ok()
}

pub(crate) fn run_stdio() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("create MCP runtime")?;
    let allow_config_import = std::env::args().any(|arg| arg == "--allow-config-import");

    // Dedicated OS threads for blocking stdin/stdout keep the async Tokio
    // worker pool completely non-blocking without needing tokio's `io-std`.
    let (inbound_tx, inbound_rx) = mpsc::channel::<std::io::Result<String>>(64);
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Value>(OUTBOUND_QUEUE_CAPACITY);

    let reader_thread = std::thread::Builder::new()
        .name("mcp-stdio-reader".into())
        .spawn(move || {
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                let is_err = line.is_err();
                if inbound_tx.blocking_send(line).is_err() || is_err {
                    break;
                }
            }
        })
        .context("spawn MCP stdin reader thread")?;

    let writer_thread = std::thread::Builder::new()
        .name("mcp-stdio-writer".into())
        .spawn(move || -> Result<()> {
            let mut stdout = std::io::stdout().lock();
            while let Some(message) = outbound_rx.blocking_recv() {
                serde_json::to_writer(&mut stdout, &message).context("write MCP response")?;
                stdout.write_all(b"\n").context("finish MCP response")?;
                stdout.flush().context("flush MCP response")?;
            }
            Ok(())
        })
        .context("spawn MCP stdout writer thread")?;

    let server = StdioServer::new(allow_config_import);
    let serve_result = runtime.block_on(serve_channel(inbound_rx, outbound_tx, server));

    let write_result = writer_thread
        .join()
        .map_err(|_| anyhow::anyhow!("MCP stdout writer thread panicked"))
        .and_then(|res| res);
    // Do not block forever on reader_thread if stdin is still open on error;
    // on normal EOF it has already exited.
    if serve_result.is_ok() {
        let _ = reader_thread.join();
    }

    serve_result?;
    write_result
}

async fn serve_channel(
    mut inbound: mpsc::Receiver<std::io::Result<String>>,
    tx: mpsc::Sender<Value>,
    server: Arc<StdioServer>,
) -> Result<()> {
    let reaper_runtime = server.runtime.clone();
    let reaper_stop = server.shutdown.clone();
    let reaper = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = reaper_stop.cancelled() => break,
                _ = tokio::time::sleep(MAINTENANCE_INTERVAL) => {
                    reaper_runtime.evict_expired().await;
                }
            }
        }
    });

    let mut tasks = JoinSet::new();
    let mut read_error = None;

    loop {
        // Reap completed tool tasks so JoinSet stays bounded across long sessions.
        while tasks.try_join_next().is_some() {}

        let line = match inbound.recv().await {
            Some(Ok(line)) => line,
            Some(Err(err)) => {
                read_error = Some(anyhow::Error::new(err).context("read MCP request"));
                break;
            }
            None => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let request = match serde_json::from_str::<Value>(&line) {
            Ok(request) => request,
            Err(error) => {
                let _ = tx
                    .send(error_response(Value::Null, -32700, &error.to_string()))
                    .await;
                continue;
            }
        };

        let id = request.get("id").cloned();
        let method = request.get("method").and_then(Value::as_str);

        // Notifications have no `id` and never receive a JSON-RPC response.
        let Some(id) = id else {
            if method == Some("notifications/cancelled") {
                if let Some(request_id) = request.pointer("/params/requestId") {
                    server.cancel_request(request_id);
                }
            }
            continue;
        };

        let params = request.get("params").cloned().unwrap_or_else(|| json!({}));

        // Control and metadata requests execute immediately so `ping`,
        // `initialize`, and `tools/list` are never blocked by active commands.
        match method {
            Some("initialize") => {
                let _ = tx.send(success_response(id, initialize(&params))).await;
            }
            Some("ping") => {
                let _ = tx.send(success_response(id, json!({}))).await;
            }
            Some("tools/list") => {
                let _ = tx
                    .send(success_response(
                        id,
                        json!({ "tools": super::tools::definitions() }),
                    ))
                    .await;
            }
            Some("tools/call") => {
                let Ok(permit) = server.calls.clone().try_acquire_owned() else {
                    let _ = tx
                        .send(error_response(id, -32000, "server busy; retry later"))
                        .await;
                    continue;
                };
                let (cancel_token, in_flight_guard) = server.register_in_flight(&id);
                let progress = progress_callback(&params, &tx);
                let server = server.clone();
                let tx = tx.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let _guard = in_flight_guard;
                    let response = tokio::select! {
                        biased;
                        _ = cancel_token.cancelled() => {
                            error_response(id.clone(), -32800, "request cancelled")
                        }
                        response = call_tool(
                            id.clone(),
                            &params,
                            server.allow_config_import,
                            Some(server.runtime.clone()),
                            Some(server.shutdown.clone()),
                            progress,
                        ) => response,
                    };
                    let _ = tx.send(response).await;
                });
            }
            Some(_) => {
                let _ = tx
                    .send(error_response(id, -32601, "method not found"))
                    .await;
            }
            None => {
                let _ = tx.send(error_response(id, -32600, "invalid request")).await;
            }
        }
    }

    // Wait for all in-flight JSON-RPC requests to finish before closing stdout
    // (piped callers send requests and close stdin immediately).
    while tasks.join_next().await.is_some() {}

    server.shutdown.cancel();
    reaper.abort();
    drop(tx);

    // Tear down any lingering background jobs and pooled SSH connections so the
    // process exits cleanly.
    server.runtime.shutdown().await;

    if let Some(err) = read_error {
        return Err(err);
    }
    Ok(())
}

fn progress_callback(params: &Value, tx: &mpsc::Sender<Value>) -> Option<ProgressCallback> {
    let token = params
        .pointer("/_meta/progressToken")
        .filter(|value| value.is_string() || value.is_number())?
        .clone();
    let tx = tx.clone();
    Some(Arc::new(move |step: u64, message: String| {
        let _ = tx.try_send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": {
                "progressToken": token,
                "progress": step,
                "message": message,
            }
        }));
    }))
}

#[cfg(test)]
async fn handle(request: Value, allow_config_import: bool) -> Option<Value> {
    let id = request.get("id").cloned()?;
    let method = request.get("method").and_then(Value::as_str);
    let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
    match method {
        Some("initialize") => Some(success_response(id, initialize(&params))),
        Some("ping") => Some(success_response(id, json!({}))),
        Some("tools/list") => Some(success_response(
            id,
            json!({ "tools": super::tools::definitions() }),
        )),
        Some("tools/call") => Some(
            call_tool(id, &params, allow_config_import, None, None, None).await,
        ),
        Some(_) => Some(error_response(id, -32601, "method not found")),
        None => Some(error_response(id, -32600, "invalid request")),
    }
}

fn initialize(params: &Value) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(LATEST_PROTOCOL_VERSION);
    let protocol_version = SUPPORTED_PROTOCOL_VERSIONS
        .contains(&requested)
        .then_some(requested)
        .unwrap_or(LATEST_PROTOCOL_VERSION);
    json!({
        "protocolVersion": protocol_version,
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": {
            "name": "meatshell",
            "title": "MeatShell MCP",
            "version": env!("CARGO_PKG_VERSION")
        },
        "instructions": "Manage saved MeatShell sessions and run permitted SSH automation without exposing stored secrets. For long-running commands, pass wait_seconds or background=true to run_command and poll with get_command_output."
    })
}

async fn call_tool(
    id: Value,
    params: &Value,
    allow_config_import: bool,
    runtime: Option<Arc<AutomationRuntime>>,
    session_cancel: Option<CancellationToken>,
    progress: Option<ProgressCallback>,
) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return error_response(id, -32602, "missing tool name");
    };
    let Some(arguments) = tool_arguments(params.get("arguments")) else {
        return error_response(id, -32602, "tool arguments must be a JSON object");
    };
    let ctx = CallContext {
        frontend: Frontend::Mcp {
            allow_config_import,
        },
        runtime,
        owner: None,
        session_cancel,
        progress,
    };
    match super::tools::call_mcp(name, &arguments, ctx).await {
        Ok(value) => success_response(
            id,
            json!({
                "content": [{ "type": "text", "text": pretty_json(&value) }],
                "structuredContent": value,
                "isError": false
            }),
        ),
        Err(error) => success_response(
            id,
            json!({
                "content": [{ "type": "text", "text": format!("{error:#}") }],
                "isError": true
            }),
        ),
    }
}

/// `tools/call` arguments as a JSON object. The spec requires an object, but
/// some MCP bridges relay it as a JSON-encoded string; without accepting that,
/// every required argument looked missing ("missing or invalid string
/// argument: session_id") while argument-less tools such as list_sessions
/// still worked. `None` for anything that is not (or does not encode) an object.
fn tool_arguments(arguments: Option<&Value>) -> Option<Value> {
    match arguments {
        None | Some(Value::Null) => Some(json!({})),
        Some(value @ Value::Object(_)) => Some(value.clone()),
        Some(Value::String(text)) if text.trim().is_empty() => Some(json!({})),
        Some(Value::String(text)) => match serde_json::from_str::<Value>(text) {
            Ok(value @ Value::Object(_)) => Some(value),
            _ => None,
        },
        Some(_) => None,
    }
}

fn pretty_json(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

fn success_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn initialize_negotiates_a_supported_version() {
        let response = handle(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            }),
            false,
        )
        .await
        .unwrap();
        assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(response["result"]["serverInfo"]["name"], "meatshell");
    }

    #[tokio::test]
    async fn notifications_do_not_receive_responses() {
        assert!(handle(
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            false
        )
        .await
        .is_none());
    }

    #[test]
    fn tool_arguments_accept_objects_and_json_encoded_objects() {
        let object = json!({ "session_id": "abc" });
        assert_eq!(tool_arguments(Some(&object)), Some(object.clone()));
        // Some bridges send the arguments object as a JSON string.
        let encoded = Value::String(r#"{"session_id":"abc"}"#.into());
        assert_eq!(tool_arguments(Some(&encoded)), Some(object));
        assert_eq!(tool_arguments(None), Some(json!({})));
        assert_eq!(tool_arguments(Some(&Value::Null)), Some(json!({})));
        assert_eq!(
            tool_arguments(Some(&Value::String(" ".into()))),
            Some(json!({}))
        );
        // Anything else is rejected instead of looking like missing arguments.
        assert_eq!(tool_arguments(Some(&json!([1, 2]))), None);
        assert_eq!(tool_arguments(Some(&Value::String("[1]".into()))), None);
        assert_eq!(
            tool_arguments(Some(&Value::String("not json".into()))),
            None
        );
    }

    #[tokio::test]
    async fn string_encoded_arguments_reach_the_tool() {
        // A required argument passed inside a JSON-encoded string must arrive;
        // the tool then fails on the session lookup, not on argument parsing.
        let response = handle(
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "get_session",
                    "arguments": r#"{"session_id":"no-such-session"}"#
                }
            }),
            false,
        )
        .await
        .unwrap();
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            !text.contains("missing or invalid string argument"),
            "{text}"
        );
    }

    async fn get_session_text(arguments: Value) -> String {
        let response = handle(
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": { "name": "get_session", "arguments": arguments }
            }),
            false,
        )
        .await
        .unwrap();
        response["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn schema_shaped_session_id_reaches_the_tool() {
        // Arguments come from params.arguments with snake_case keys; parsing
        // succeeds and the tool fails later, on the lookup or the config.
        for arguments in [
            json!({ "session_id": "no-such-session" }),
            json!({ "saved_session_id": "no-such-session" }),
        ] {
            let text = get_session_text(arguments).await;
            assert!(
                !text.contains("missing or invalid string argument"),
                "{text}"
            );
        }
    }

    #[tokio::test]
    async fn missing_session_id_names_the_keys_that_arrived() {
        let text = get_session_text(json!({ "unexpected": "x" })).await;
        assert!(
            text.contains("missing or invalid string argument: session_id"),
            "{text}"
        );
        assert!(text.contains("unexpected"), "{text}");
    }

    #[tokio::test]
    async fn non_object_arguments_are_invalid_params() {
        let response = handle(
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": { "name": "get_session", "arguments": [1] }
            }),
            false,
        )
        .await
        .unwrap();
        assert_eq!(response["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn lists_tools() {
        let response = handle(
            json!({
                "jsonrpc": "2.0",
                "id": "tools",
                "method": "tools/list"
            }),
            false,
        )
        .await
        .unwrap();
        assert_eq!(response["result"]["tools"].as_array().unwrap().len(), 12);
    }

    #[tokio::test]
    async fn stdio_serves_multiple_requests_and_drains_on_eof() {
        let (in_tx, in_rx) = mpsc::channel(16);
        let (out_tx, mut out_rx) = mpsc::channel(16);
        let server = StdioServer::new(false);
        let task = tokio::spawn(serve_channel(in_rx, out_tx, server));

        for line in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":"t","method":"tools/list"}"#,
        ] {
            in_tx.send(Ok(line.to_string())).await.unwrap();
        }
        drop(in_tx); // EOF

        task.await.unwrap().unwrap();
        let mut responses = Vec::new();
        while let Some(msg) = out_rx.recv().await {
            responses.push(msg);
        }
        assert_eq!(responses.len(), 3);
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[1]["id"], 2);
        assert_eq!(responses[2]["id"], "t");
        assert_eq!(responses[2]["result"]["tools"].as_array().unwrap().len(), 12);
    }

    #[tokio::test]
    async fn cancel_request_triggers_registered_token() {
        let server = StdioServer::new(false);
        let (token, guard) = server.register_in_flight(&json!(42));
        assert!(!token.is_cancelled());
        assert!(server.cancel_request(&json!(42)));
        assert!(token.is_cancelled());
        drop(guard);
        assert!(!server.cancel_request(&json!(42)));
    }
}
