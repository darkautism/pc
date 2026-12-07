use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rmcp::ErrorData as McpError;
use rquickjs::{
    AsyncContext, AsyncRuntime, CatchResultExt, Function, Promise,
    function::Async as AsyncFn,
};
use serde::Serialize;

use crate::tools::{BashParams, EditParams, ExecParams, PcMcp, ReadParams, WriteParams};

pub(crate) const DEFAULT_CODE_TIMEOUT_SECS: u64 = 30;
pub(crate) const MAX_CODE_TIMEOUT_SECS: u64 = 60;
const MEMORY_LIMIT_BYTES: usize = 64 * 1024 * 1024;
const MAX_STACK_BYTES: usize = 2 * 1024 * 1024;
const MAX_LOG_ENTRIES: usize = 500;
const MAX_LOG_BYTES: usize = 64 * 1024;

const BOOTSTRAP_JS: &str = r#"
const __fmt = (args) => args.map((arg) => {
    if (typeof arg === "string") return arg;
    try {
        return JSON.stringify(arg);
    } catch (_) {
        return String(arg);
    }
}).join(" ");

globalThis.console = Object.freeze({
    log: (...args) => __pc_log(__fmt(args)),
    info: (...args) => __pc_log(__fmt(args)),
    warn: (...args) => __pc_log("[warn] " + __fmt(args)),
    error: (...args) => __pc_log("[error] " + __fmt(args)),
});

const __wrap = (name) => async (params = {}) => {
    const raw = await __pc_call(name, JSON.stringify(params ?? {}));
    const parsed = JSON.parse(raw);
    if (!parsed.ok) {
        throw new Error(parsed.error || (name + " failed"));
    }
    return parsed.data;
};

globalThis.tools = Object.freeze({
    read: __wrap("read"),
    write: __wrap("write"),
    edit: __wrap("edit"),
    bash: __wrap("bash"),
    exec: __wrap("exec"),
    mcp: Object.freeze({
        servers: () => __wrap("mcp.servers")({}),
        list: (server) => __wrap("mcp.list")(server ? { server } : {}),
        describe: (server, tool) => __wrap("mcp.describe")({ server, tool }),
        call: (server, tool, args = {}) => __wrap("mcp.call")({ server, tool, args }),
    }),
});
"#;

#[derive(Debug, Serialize)]
struct BridgeResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub(crate) struct ScriptExecution {
    pub value: serde_json::Value,
    pub logs: Vec<String>,
}

#[derive(Default)]
struct LogBuffer {
    lines: Vec<String>,
    bytes: usize,
    dropped: usize,
}

impl LogBuffer {
    fn push(&mut self, line: String) {
        if self.lines.len() >= MAX_LOG_ENTRIES
            || self.bytes.saturating_add(line.len()) > MAX_LOG_BYTES
        {
            self.dropped += 1;
            return;
        }
        self.bytes = self.bytes.saturating_add(line.len());
        self.lines.push(line);
    }

    fn into_lines(mut self) -> Vec<String> {
        if self.dropped > 0 {
            self.lines.push(format!(
                "[console output truncated: {} additional log call(s) omitted]",
                self.dropped
            ));
        }
        self.lines
    }
}

pub(crate) async fn run_script(
    mcp: PcMcp,
    script: &str,
    timeout_secs: Option<u64>,
) -> Result<ScriptExecution, McpError> {
    let clamped_secs = timeout_secs
        .unwrap_or(DEFAULT_CODE_TIMEOUT_SECS)
        .clamp(1, MAX_CODE_TIMEOUT_SECS);
    let script = script.to_string();

    tokio::task::spawn_blocking(move || {
        let local_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| McpError::internal_error(format!("init codemode runtime: {e}"), None))?;
        local_rt.block_on(run_script_local(mcp, script, clamped_secs))
    })
    .await
    .map_err(|e| McpError::internal_error(format!("codemode task failed: {e}"), None))?
}

async fn run_script_local(
    mcp: PcMcp,
    script: String,
    clamped_secs: u64,
) -> Result<ScriptExecution, McpError> {
    let timeout = Duration::from_secs(clamped_secs);
    let deadline = Instant::now() + timeout;

    let rt = AsyncRuntime::new()
        .map_err(|e| McpError::internal_error(format!("init JS runtime: {e}"), None))?;
    rt.set_memory_limit(MEMORY_LIMIT_BYTES).await;
    rt.set_max_stack_size(MAX_STACK_BYTES).await;
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)))
        .await;

    let context = AsyncContext::full(&rt)
        .await
        .map_err(|e| McpError::internal_error(format!("init JS context: {e}"), None))?;

    let logs = Arc::new(Mutex::new(LogBuffer::default()));
    let wrapped_script = format!(
        r#"(async () => {{
    const __result = await (async () => {{
{script}
    }})();
    if (__result === undefined) return "null";
    try {{
        return JSON.stringify(__result);
    }} catch (_) {{
        return JSON.stringify(String(__result));
    }}
}})()"#
    );

    let exec_logs = logs.clone();
    let run_future = context.async_with(async move |ctx| -> Result<String, String> {
        let globals = ctx.globals();

        let log_sink = exec_logs.clone();
        let log_fn = Function::new(ctx.clone(), move |line: String| {
            if let Ok(mut guard) = log_sink.lock() {
                guard.push(line);
            }
        })
        .map_err(|e| format!("bind __pc_log: {e}"))?;
        globals
            .set("__pc_log", log_fn)
            .map_err(|e| format!("register __pc_log: {e}"))?;

        let call_mcp = mcp.clone();
        let call_fn = Function::new(
            ctx.clone(),
            AsyncFn(move |name: String, args_json: String| {
                let mcp = call_mcp.clone();
                async move { dispatch_tool(&mcp, &name, &args_json).await }
            }),
        )
        .map_err(|e| format!("bind __pc_call: {e}"))?;
        globals
            .set("__pc_call", call_fn)
            .map_err(|e| format!("register __pc_call: {e}"))?;

        ctx.eval::<(), _>(BOOTSTRAP_JS)
            .catch(&ctx)
            .map_err(|e| format!("codemode bootstrap error: {e}"))?;

        let promise: Promise = ctx
            .eval(wrapped_script)
            .catch(&ctx)
            .map_err(|e| format!("JS syntax/eval error: {e}"))?;

        promise
            .into_future::<String>()
            .await
            .catch(&ctx)
            .map_err(|e| format!("JS runtime error: {e}"))
    });

    let raw_json = match tokio::time::timeout(timeout, run_future).await {
        Ok(Ok(Ok(json))) => json,
        Ok(Ok(Err(message))) => {
            if Instant::now() >= deadline {
                return Err(McpError::internal_error(
                    format!("codemode script timed out after {clamped_secs}s"),
                    None,
                ));
            }
            return Err(McpError::internal_error(message, None));
        }
        Ok(Err(job_error)) => {
            if Instant::now() >= deadline {
                return Err(McpError::internal_error(
                    format!("codemode script timed out after {clamped_secs}s"),
                    None,
                ));
            }
            return Err(McpError::internal_error(
                format!("JS job error: {job_error}"),
                None,
            ));
        }
        Err(_) => {
            return Err(McpError::internal_error(
                format!("codemode script timed out after {clamped_secs}s"),
                None,
            ));
        }
    };

    let value: serde_json::Value = serde_json::from_str(&raw_json).unwrap_or(serde_json::Value::String(raw_json));
    let collected_logs = logs
        .lock()
        .map(|mut guard| std::mem::take(&mut *guard).into_lines())
        .unwrap_or_default();

    Ok(ScriptExecution {
        value,
        logs: collected_logs,
    })
}

async fn dispatch_tool(mcp: &PcMcp, name: &str, args_json: &str) -> String {
    let outcome: Result<serde_json::Value, String> = match name {
        "read" => match serde_json::from_str::<ReadParams>(args_json) {
            Ok(params) => mcp
                .read_for_code(params)
                .await
                .map_err(|e| e.message.to_string()),
            Err(e) => Err(format!("invalid read params: {e}")),
        },
        "write" => match serde_json::from_str::<WriteParams>(args_json) {
            Ok(params) => mcp
                .write_internal(params)
                .await
                .and_then(|out| {
                    serde_json::to_value(out)
                        .map_err(|e| McpError::internal_error(e.to_string(), None))
                })
                .map_err(|e| e.message.to_string()),
            Err(e) => Err(format!("invalid write params: {e}")),
        },
        "edit" => match serde_json::from_str::<EditParams>(args_json) {
            Ok(params) => mcp
                .edit_internal(params)
                .await
                .and_then(|out| {
                    serde_json::to_value(out)
                        .map_err(|e| McpError::internal_error(e.to_string(), None))
                })
                .map_err(|e| e.message.to_string()),
            Err(e) => Err(format!("invalid edit params: {e}")),
        },
        "bash" => match serde_json::from_str::<BashParams>(args_json) {
            Ok(params) => mcp
                .bash_internal(params)
                .await
                .and_then(|out| {
                    serde_json::to_value(out)
                        .map_err(|e| McpError::internal_error(e.to_string(), None))
                })
                .map_err(|e| e.message.to_string()),
            Err(e) => Err(format!("invalid bash params: {e}")),
        },
        "exec" => match serde_json::from_str::<ExecParams>(args_json) {
            Ok(params) => mcp
                .exec_internal(params)
                .await
                .and_then(|out| {
                    serde_json::to_value(out)
                        .map_err(|e| McpError::internal_error(e.to_string(), None))
                })
                .map_err(|e| e.message.to_string()),
            Err(e) => Err(format!("invalid exec params: {e}")),
        },
        "mcp.servers" => Ok(mcp.mcp_servers_for_code().await),
        "mcp.list" => match serde_json::from_str::<serde_json::Value>(args_json) {
            Ok(val) => {
                let server = val.get("server").and_then(serde_json::Value::as_str);
                mcp.mcp_list_for_code(server)
                    .await
                    .map_err(|e| e.message.to_string())
            }
            Err(e) => Err(format!("invalid mcp.list params: {e}")),
        },
        "mcp.describe" => match serde_json::from_str::<serde_json::Value>(args_json) {
            Ok(val) => {
                let server = val.get("server").and_then(serde_json::Value::as_str);
                let tool = val.get("tool").and_then(serde_json::Value::as_str);
                match (server, tool) {
                    (Some(s), Some(t)) => mcp
                        .mcp_describe_for_code(s, t)
                        .await
                        .map_err(|e| e.message.to_string()),
                    _ => Err("mcp.describe requires (server, tool)".to_string()),
                }
            }
            Err(e) => Err(format!("invalid mcp.describe params: {e}")),
        },
        "mcp.call" => match serde_json::from_str::<serde_json::Value>(args_json) {
            Ok(val) => {
                let server = val.get("server").and_then(serde_json::Value::as_str);
                let tool = val.get("tool").and_then(serde_json::Value::as_str);
                let args = val.get("args").cloned().unwrap_or(serde_json::Value::Null);
                match (server, tool) {
                    (Some(s), Some(t)) => mcp
                        .mcp_call_for_code(s, t, args)
                        .await
                        .map_err(|e| e.message.to_string()),
                    _ => Err("mcp.call requires (server, tool, args?)".to_string()),
                }
            }
            Err(e) => Err(format!("invalid mcp.call params: {e}")),
        },
        other => Err(format!("unknown tool: {other}")),
    };

    let response = match outcome {
        Ok(data) => BridgeResponse {
            ok: true,
            data: Some(data),
            error: None,
        },
        Err(error) => BridgeResponse {
            ok: false,
            data: None,
            error: Some(error),
        },
    };
    serde_json::to_string(&response).unwrap_or_else(|_| {
        r#"{"ok":false,"error":"failed to serialize tool response"}"#.to_string()
    })
}
