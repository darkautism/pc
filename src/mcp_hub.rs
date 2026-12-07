use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::Arc,
};

use axum::http::header::{HeaderName, HeaderValue};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rmcp::{
    ErrorData as McpError, RoleClient, ServiceExt,
    model::{CallToolRequestParams, ContentBlock, ResourceContents, Tool},
    service::RunningService,
    transport::{
        StreamableHttpClientTransport, TokioChildProcess,
        streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, RwLock};
use tracing::{info, warn};
use uuid::Uuid;

use crate::config::McpServerConfig;

struct CachedSession {
    config: McpServerConfig,
    service: Arc<RunningService<RoleClient, ()>>,
}

#[derive(Default)]
pub struct McpHub {
    configs: RwLock<BTreeMap<String, McpServerConfig>>,
    sessions: Mutex<HashMap<String, CachedSession>>,
}

impl McpHub {
    pub fn new(configs: BTreeMap<String, McpServerConfig>) -> Self {
        Self {
            configs: RwLock::new(configs),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub async fn reload(&self, new_configs: BTreeMap<String, McpServerConfig>) {
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|name, cached| {
            new_configs
                .get(name)
                .is_some_and(|cfg| cfg.enabled && *cfg == cached.config)
        });
        drop(sessions);

        let mut configs = self.configs.write().await;
        *configs = new_configs;
        let enabled: Vec<String> = configs
            .iter()
            .filter(|(_, cfg)| cfg.enabled)
            .map(|(name, _)| name.clone())
            .collect();
        info!(mcp_servers = ?enabled, "upstream MCP server config updated");
    }

    pub async fn enabled_servers(&self) -> Vec<(String, Option<String>)> {
        let configs = self.configs.read().await;
        configs
            .iter()
            .filter(|(_, cfg)| cfg.enabled)
            .map(|(name, cfg)| (name.clone(), cfg.description.clone()))
            .collect()
    }

    pub async fn servers_json(&self) -> Value {
        let servers = self.enabled_servers().await;
        let items: Vec<Value> = servers
            .into_iter()
            .map(|(name, description)| {
                json!({
                    "name": name,
                    "description": description,
                })
            })
            .collect();
        Value::Array(items)
    }

    pub async fn list_tools(&self, server: Option<&str>) -> Result<Value, McpError> {
        let target_names: Vec<String> = if let Some(name) = server {
            vec![name.to_string()]
        } else {
            self.enabled_servers()
                .await
                .into_iter()
                .map(|(name, _)| name)
                .collect()
        };

        let mut results = Vec::new();
        for name in target_names {
            let tools = self.fetch_server_tools(&name).await?;
            for tool in tools {
                results.push(json!({
                    "server": name,
                    "name": tool.name,
                    "description": tool.description,
                }));
            }
        }
        Ok(Value::Array(results))
    }

    pub async fn describe_tool(&self, server: &str, tool_name: &str) -> Result<Value, McpError> {
        let tools = self.fetch_server_tools(server).await?;
        let tool = tools
            .into_iter()
            .find(|t| t.name.as_ref() == tool_name)
            .ok_or_else(|| {
                McpError::internal_error(
                    format!("upstream MCP tool '{tool_name}' not found on server '{server}'"),
                    None,
                )
            })?;

        Ok(json!({
            "server": server,
            "name": tool.name,
            "description": tool.description,
            "inputSchema": tool.input_schema,
            "annotations": tool.annotations,
        }))
    }

    pub async fn call_tool(
        &self,
        server: &str,
        tool_name: &str,
        args: Value,
        readonly_mode: bool,
        image_dir: &Path,
    ) -> Result<Value, McpError> {
        if readonly_mode {
            let tools = self.fetch_server_tools(server).await?;
            let is_readonly = tools
                .iter()
                .find(|t| t.name.as_ref() == tool_name)
                .and_then(|t| t.annotations.as_ref())
                .and_then(|a| a.read_only_hint)
                .unwrap_or(false);
            if !is_readonly {
                return Err(McpError::internal_error(
                    format!(
                        "upstream MCP tool '{server}.{tool_name}' is disabled in readonly mode"
                    ),
                    None,
                ));
            }
        }

        let arguments: Option<Map<String, Value>> = match args {
            Value::Null => None,
            Value::Object(map) => Some(map),
            other => {
                return Err(McpError::internal_error(
                    format!("upstream MCP tool arguments must be a JSON object, got {other}"),
                    None,
                ));
            }
        };

        let mut params = CallToolRequestParams::new(tool_name.to_string());
        if let Some(map) = arguments {
            params = params.with_arguments(map);
        }

        let service = self.get_or_connect(server).await?;
        let response = match service.call_tool(params.clone()).await {
            Ok(res) => res,
            Err(first_err) => {
                warn!(server, tool = tool_name, error = %first_err, "upstream MCP call failed; reconnecting once");
                self.drop_session(server).await;
                let service = self.get_or_connect(server).await?;
                service.call_tool(params).await.map_err(|e| {
                    McpError::internal_error(
                        format!("upstream MCP call '{server}.{tool_name}' failed: {e}"),
                        None,
                    )
                })?
            }
        };

        let mut texts = Vec::new();
        let mut images = Vec::new();
        for block in &response.content {
            match block {
                ContentBlock::Text(t) => texts.push(t.text.clone()),
                ContentBlock::Image(img) => {
                    if let Ok(saved) =
                        save_image_blob(image_dir, &img.data, &img.mime_type).await
                    {
                        images.push(json!({
                            "path": saved,
                            "mimeType": img.mime_type,
                            "note": "saved image from upstream MCP; call read tool to inspect",
                        }));
                    }
                }
                ContentBlock::Resource(res) => match &res.resource {
                    ResourceContents::TextResourceContents { text, .. } => {
                        texts.push(text.clone());
                    }
                    ResourceContents::BlobResourceContents {
                        blob, mime_type, ..
                    } => {
                        let mime = mime_type.as_deref().unwrap_or("application/octet-stream");
                        if mime.starts_with("image/")
                            && let Ok(saved) = save_image_blob(image_dir, blob, mime).await
                        {
                            images.push(json!({
                                "path": saved,
                                "mimeType": mime,
                                "note": "saved image from upstream MCP; call read tool to inspect",
                            }));
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        let mut out = json!({
            "isError": response.is_error.unwrap_or(false),
            "text": texts.join("\n"),
        });
        if let Some(structured) = response.structured_content {
            out["structured"] = structured;
        }
        if !images.is_empty() {
            out["images"] = Value::Array(images);
        }
        Ok(out)
    }

    async fn fetch_server_tools(&self, server: &str) -> Result<Vec<Tool>, McpError> {
        let service = self.get_or_connect(server).await?;
        match service.list_all_tools().await {
            Ok(tools) => Ok(tools),
            Err(first_err) => {
                warn!(server, error = %first_err, "upstream MCP list_tools failed; reconnecting once");
                self.drop_session(server).await;
                let service = self.get_or_connect(server).await?;
                service.list_all_tools().await.map_err(|e| {
                    McpError::internal_error(
                        format!("upstream MCP '{server}' list_tools failed: {e}"),
                        None,
                    )
                })
            }
        }
    }

    async fn drop_session(&self, server: &str) {
        self.sessions.lock().await.remove(server);
    }

    async fn get_or_connect(
        &self,
        server: &str,
    ) -> Result<Arc<RunningService<RoleClient, ()>>, McpError> {
        let cfg = {
            let configs = self.configs.read().await;
            let cfg = configs.get(server).ok_or_else(|| {
                McpError::internal_error(format!("unknown upstream MCP server '{server}'"), None)
            })?;
            if !cfg.enabled {
                return Err(McpError::internal_error(
                    format!("upstream MCP server '{server}' is disabled"),
                    None,
                ));
            }
            cfg.clone()
        };

        {
            let sessions = self.sessions.lock().await;
            if let Some(cached) = sessions.get(server)
                && cached.config == cfg
            {
                return Ok(cached.service.clone());
            }
        }

        let service = connect_upstream(server, &cfg).await?;
        let service = Arc::new(service);
        let mut sessions = self.sessions.lock().await;
        sessions.insert(
            server.to_string(),
            CachedSession {
                config: cfg,
                service: service.clone(),
            },
        );
        Ok(service)
    }
}

async fn connect_upstream(
    server: &str,
    cfg: &McpServerConfig,
) -> Result<RunningService<RoleClient, ()>, McpError> {
    if let Some(command) = cfg.command.as_deref() {
        let mut cmd = tokio::process::Command::new(command);
        cmd.args(&cfg.args);
        if let Some(cwd) = cfg.cwd.as_ref() {
            cmd.current_dir(cwd);
        }
        for (k, v) in &cfg.env {
            cmd.env(k, v);
        }
        let transport = TokioChildProcess::new(cmd).map_err(|e| {
            McpError::internal_error(
                format!("spawn upstream MCP '{server}' ({command}): {e}"),
                None,
            )
        })?;
        return ().serve(transport).await.map_err(|e| {
            McpError::internal_error(
                format!("initialize upstream stdio MCP '{server}': {e}"),
                None,
            )
        });
    }

    if let Some(url) = cfg.url.as_deref() {
        let mut transport_cfg = StreamableHttpClientTransportConfig::with_uri(url.to_string());
        for (k, v) in &cfg.headers {
            if k.eq_ignore_ascii_case("authorization") {
                let token = v
                    .strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
                    .unwrap_or(v);
                transport_cfg.auth_header = Some(token.to_string());
                continue;
            }
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                McpError::internal_error(
                    format!("invalid header name '{k}' for upstream MCP '{server}': {e}"),
                    None,
                )
            })?;
            let value = HeaderValue::from_str(v).map_err(|e| {
                McpError::internal_error(
                    format!("invalid header value for '{k}' on upstream MCP '{server}': {e}"),
                    None,
                )
            })?;
            transport_cfg.custom_headers.insert(name, value);
        }
        let transport = StreamableHttpClientTransport::from_config(transport_cfg);
        return ().serve(transport).await.map_err(|e| {
            McpError::internal_error(
                format!("initialize upstream HTTP MCP '{server}' ({url}): {e}"),
                None,
            )
        });
    }

    Err(McpError::internal_error(
        format!("upstream MCP '{server}' must configure either 'command' (stdio) or 'url' (http)"),
        None,
    ))
}

async fn save_image_blob(dir: &Path, base64_data: &str, mime_type: &str) -> anyhow::Result<String> {
    let bytes = STANDARD.decode(base64_data)?;
    tokio::fs::create_dir_all(dir).await?;
    let ext = match mime_type {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        _ => "bin",
    };
    let path = dir.join(format!("mcp-image-{}.{ext}", Uuid::new_v4()));
    tokio::fs::write(&path, bytes).await?;
    Ok(path.to_string_lossy().to_string())
}
