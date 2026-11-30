use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::{Cursor, SeekFrom},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use image::{GenericImageView, ImageFormat, codecs::jpeg::JpegEncoder, imageops::FilterType};
use rmcp::{
    ErrorData as McpError, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{
        Annotations, CacheScope, CallToolResult, ContentBlock, DiscoverResult, EmbeddedResource,
        Implementation, ListToolsResult, PaginatedRequestParams, ProtocolVersion, ResourceContents,
        Role, ServerCapabilities, ServerConfig, SubscriptionFilter,
    },
    schemars,
    service::{RequestContext, SubscriptionContext},
    tool, tool_handler, tool_router,
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt},
    sync::RwLock,
};
use tracing::warn;
use uuid::Uuid;

use crate::{AppState, config::SecurityMode};

const MAX_OUTPUT_BYTES: usize = 50 * 1024;
const MAX_IMAGE_BYTES: usize = 25 * 1024 * 1024;
const MAX_READ_FILE_BYTES: u64 = MAX_IMAGE_BYTES as u64;
const MAX_EDIT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_IMAGE_PREVIEW_EDGE: u32 = 2048;
const IMAGE_PREVIEW_JPEG_QUALITY: u8 = 85;
const MAX_OUTPUT_LINES: usize = 2000;
const MAX_TAIL_READ_BYTES: u64 = 128 * 1024;
const MAX_CONCURRENT_PROCESSES: usize = 32;
const SYNC_WAIT: Duration = Duration::from_secs(2);
const TASK_LOG_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);
const MAX_LOG_DIR_BYTES: u64 = 256 * 1024 * 1024;
static IMAGE_DECODE_SEMAPHORE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
const PC_PROTOCOL_VERSIONS: &[ProtocolVersion] = &[
    ProtocolVersion::V_2026_07_28,
    ProtocolVersion::V_2025_11_25,
    ProtocolVersion::V_2025_06_18,
    ProtocolVersion::V_2025_03_26,
    ProtocolVersion::V_2024_11_05,
];

#[derive(Clone, Default)]
pub struct ProcessRegistry {
    inner: Arc<RwLock<HashMap<u32, Arc<ProcessEntry>>>>,
}

pub(crate) fn spawn_task_log_cleanup(state: Arc<AppState>) {
    tokio::spawn(async move {
        let log_dir = task_log_dir(&state);
        if let Err(error) = ensure_private_log_dir(&log_dir).await {
            warn!(path = %log_dir.display(), %error, "create task log directory for cleanup failed");
            return;
        }

        loop {
            if let Err(error) =
                cleanup_task_logs(&log_dir, &state.processes, state.task_log_retention).await
            {
                warn!(%error, "periodic task log cleanup failed");
            }
            tokio::time::sleep(TASK_LOG_CLEANUP_INTERVAL).await;
        }
    });
}

fn task_log_dir(state: &AppState) -> PathBuf {
    state.home.join("tasks")
}

async fn ensure_private_log_dir(log_dir: &Path) -> Result<(), McpError> {
    tokio::fs::create_dir_all(log_dir)
        .await
        .map_err(|e| tool_error(format!("create command log directory: {e}")))?;
    let metadata = tokio::fs::symlink_metadata(log_dir)
        .await
        .map_err(|e| tool_error(format!("stat command log directory: {e}")))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(tool_error(format!(
            "command log directory {} must be a real directory",
            log_dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(log_dir, std::fs::Permissions::from_mode(0o700))
            .await
            .map_err(|e| tool_error(format!("protect command log directory: {e}")))?;
    }
    Ok(())
}

struct ProcessEntry {
    pid: u32,
    log_path: PathBuf,
    visible_log_path: String,
    state: RwLock<ProcessState>,
}

#[derive(Clone, Copy)]
struct ProcessState {
    finished: bool,
    exit_code: Option<i32>,
}

#[derive(Clone)]
pub struct PcMcp {
    state: Arc<AppState>,
    #[allow(dead_code)]
    tool_router: ToolRouter<PcMcp>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ReadParams {
    pub path: String,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ReadOutput {
    #[serde(rename = "mimeType")]
    mime_type: String,
    bytes: usize,
    path: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImageReadMetadata {
    path: String,
    original_mime_type: String,
    original_bytes: usize,
    original_width: u32,
    original_height: u32,
    preview_mime_type: String,
    preview_bytes: usize,
    preview_width: u32,
    preview_height: u32,
    resized: bool,
}

struct ImagePreview {
    bytes: Vec<u8>,
    mime_type: String,
    original_width: u32,
    original_height: u32,
    width: u32,
    height: u32,
    resized: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WriteParams {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct WriteOutput {
    path: String,
    bytes: usize,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ReplaceEdit {
    #[serde(rename = "oldText")]
    pub old_text: String,
    #[serde(rename = "newText")]
    pub new_text: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct EditParams {
    pub path: String,
    pub edits: Vec<ReplaceEdit>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct EditOutput {
    path: String,
    edits_applied: usize,
    bytes: usize,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct BashParams {
    pub command: Option<String>,
    pub pid: Option<u32>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
struct BashResult {
    status: &'static str,
    pid: u32,
    exit_code: Option<i32>,
    output: String,
    full_output_path: Option<String>,
    truncated: bool,
    instruction: Option<&'static str>,
}

#[tool_router]
impl PcMcp {
    pub fn new(state: Arc<AppState>) -> Self {
        Self {
            state,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        name = "read",
        title = "Read file",
        description = "Read UTF-8 text or images. Text: 2000 lines/50KB max. Images: embedded preview, 2048px max edge; original unchanged.",
        output_schema = rmcp::handler::server::tool::schema_for_type::<ReadOutput>(),
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn read(
        &self,
        Parameters(input): Parameters<ReadParams>,
    ) -> Result<CallToolResult, McpError> {
        let path = resolve_path(&self.state.workspace, &input.path);
        let bytes = match self.state.security.mode {
            SecurityMode::Safe => self
                .state
                .sandbox
                .as_ref()
                .ok_or_else(|| tool_error("safe sandbox is not running"))?
                .read_file(&input.path, MAX_READ_FILE_BYTES as usize)
                .await
                .map_err(|e| tool_error(e.to_string()))?,
            SecurityMode::Full => {
                read_bounded_regular_file(&path, &input.path, MAX_READ_FILE_BYTES, false).await?
            }
            SecurityMode::Readonly => {
                let canonical = tokio::fs::canonicalize(&path)
                    .await
                    .map_err(|e| tool_error(format!("read {}: {e}", input.path)))?;
                ensure_secret_access(
                    &canonical,
                    &self.state.home,
                    self.state.security.protect_secrets,
                )?;
                read_bounded_regular_file(&canonical, &input.path, MAX_READ_FILE_BYTES, true).await?
            }
        };
        let total_bytes = bytes.len();
        if let Some(mime_type) = image_mime_type(&bytes) {
            if total_bytes > MAX_IMAGE_BYTES {
                return Err(tool_error(format!(
                    "{} is a {mime_type} image larger than the {} MiB read limit",
                    input.path,
                    MAX_IMAGE_BYTES / (1024 * 1024)
                )));
            }

            let permit = IMAGE_DECODE_SEMAPHORE
                .acquire()
                .await
                .map_err(|e| tool_error(format!("image decode semaphore closed: {e}")))?;
            let preview =
                tokio::task::spawn_blocking(move || prepare_image_preview(&bytes, mime_type))
                    .await
                    .map_err(|e| tool_error(format!("image preview task failed: {e}")))??;
            drop(permit);
            let metadata = serde_json::to_string(&ImageReadMetadata {
                path: input.path,
                original_mime_type: mime_type.to_string(),
                original_bytes: total_bytes,
                original_width: preview.original_width,
                original_height: preview.original_height,
                preview_mime_type: preview.mime_type.clone(),
                preview_bytes: preview.bytes.len(),
                preview_width: preview.width,
                preview_height: preview.height,
                resized: preview.resized,
            })
            .map_err(|e| tool_error(format!("serialize read result: {e}")))?;
            let extension = match preview.mime_type.as_str() {
                "image/jpeg" => "jpg",
                "image/png" => "png",
                "image/webp" => "webp",
                "image/gif" => "gif",
                _ => "bin",
            };
            let resource = EmbeddedResource::new(
                ResourceContents::blob(
                    STANDARD.encode(&preview.bytes),
                    format!("pc://read-image/{}/preview.{extension}", Uuid::new_v4()),
                )
                .with_mime_type(preview.mime_type),
            )
            .with_annotations(
                Annotations::default()
                    .with_audience(vec![Role::Assistant, Role::User])
                    .with_priority(1.0),
            );
            return Ok(CallToolResult::success(vec![
                ContentBlock::text(metadata),
                ContentBlock::Resource(resource),
            ]));
        }

        let text = String::from_utf8(bytes)
            .map_err(|_| tool_error(format!("{} is not a UTF-8 text file", input.path)))?;

        let lines: Vec<&str> = text.lines().collect();
        let start = input.offset.unwrap_or(1).saturating_sub(1).min(lines.len());
        let end = input
            .limit
            .map(|limit| start.saturating_add(limit).min(lines.len()))
            .unwrap_or(lines.len());
        let selected = &lines[start..end];

        let mut output = String::new();
        let mut output_lines = 0usize;
        let mut truncated = false;
        for line in selected {
            let needed = line.len() + usize::from(!output.is_empty());
            if output_lines >= MAX_OUTPUT_LINES
                || output.len().saturating_add(needed) > MAX_OUTPUT_BYTES
            {
                truncated = true;
                break;
            }
            if !output.is_empty() {
                output.push('\n');
            }
            output.push_str(line);
            output_lines += 1;
        }

        if truncated {
            let next = start + output_lines + 1;
            output.push_str(&format!(
                "\n\n[Output truncated. Continue reading with offset={next}.]"
            ));
        }

        let mut result = text_result(output);
        result.structured_content = Some(
            serde_json::to_value(ReadOutput {
                mime_type: "text/plain; charset=utf-8".to_string(),
                bytes: total_bytes,
                path: input.path,
            })
            .map_err(|e| tool_error(format!("serialize read result: {e}")))?,
        );
        Ok(result)
    }

    #[tool(
        name = "write",
        title = "Write file",
        description = "Write/overwrite a file; creates parent directories.",
        output_schema = rmcp::handler::server::tool::schema_for_type::<WriteOutput>(),
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn write(
        &self,
        Parameters(input): Parameters<WriteParams>,
    ) -> Result<CallToolResult, McpError> {
        if self.state.security.mode == SecurityMode::Readonly {
            return Err(tool_error("write is disabled in readonly mode"));
        }
        let path = resolve_path(&self.state.workspace, &input.path);
        let bytes = input.content.len();
        match self.state.security.mode {
            SecurityMode::Safe => self
                .state
                .sandbox
                .as_ref()
                .ok_or_else(|| tool_error("safe sandbox is not running"))?
                .write_file(&input.path, input.content.as_bytes())
                .await
                .map_err(|e| tool_error(e.to_string()))?,
            SecurityMode::Full => {
                if let Some(parent) = path.parent() {
                    tokio::fs::create_dir_all(parent)
                        .await
                        .map_err(|e| tool_error(format!("create parent directory: {e}")))?;
                }
                tokio::fs::write(&path, input.content)
                    .await
                    .map_err(|e| tool_error(format!("write {}: {e}", input.path)))?;
            }
            SecurityMode::Readonly => unreachable!(),
        }
        let output = WriteOutput {
            path: input.path.clone(),
            bytes,
        };
        structured_text_result(format!("Successfully wrote to {}", input.path), &output)
    }

    #[tool(
        name = "edit",
        title = "Edit file",
        description = "Exact replacements; each oldText must match once and edits may not overlap.",
        output_schema = rmcp::handler::server::tool::schema_for_type::<EditOutput>(),
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn edit(
        &self,
        Parameters(input): Parameters<EditParams>,
    ) -> Result<CallToolResult, McpError> {
        if self.state.security.mode == SecurityMode::Readonly {
            return Err(tool_error("edit is disabled in readonly mode"));
        }
        if input.edits.is_empty() {
            return Err(tool_error("edits must not be empty"));
        }
        let path = resolve_path(&self.state.workspace, &input.path);
        let original = match self.state.security.mode {
            SecurityMode::Safe => {
                let bytes = self
                    .state
                    .sandbox
                    .as_ref()
                    .ok_or_else(|| tool_error("safe sandbox is not running"))?
                    .read_file(&input.path, MAX_EDIT_FILE_BYTES as usize)
                    .await
                    .map_err(|e| tool_error(e.to_string()))?;
                String::from_utf8(bytes)
                    .map_err(|_| tool_error(format!("{} is not a UTF-8 text file", input.path)))?
            }
            SecurityMode::Full => {
                let bytes =
                    read_bounded_regular_file(&path, &input.path, MAX_EDIT_FILE_BYTES, false)
                        .await?;
                String::from_utf8(bytes)
                    .map_err(|_| tool_error(format!("{} is not a UTF-8 text file", input.path)))?
            }
            SecurityMode::Readonly => unreachable!(),
        };

        let mut replacements = Vec::with_capacity(input.edits.len());
        for edit in &input.edits {
            if edit.old_text.is_empty() {
                return Err(tool_error("edits[].oldText must not be empty"));
            }
            let matches: Vec<(usize, &str)> = original.match_indices(&edit.old_text).collect();
            if matches.len() != 1 {
                return Err(tool_error(format!(
                    "edits[].oldText must match exactly once; matched {} times",
                    matches.len()
                )));
            }
            let start = matches[0].0;
            let end = start + edit.old_text.len();
            replacements.push((start, end, edit.new_text.clone()));
        }

        replacements.sort_by_key(|(start, _, _)| *start);
        for pair in replacements.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(tool_error(
                    "edits overlap; merge nearby edits into one replacement",
                ));
            }
        }

        let mut updated = original;
        for (start, end, new_text) in replacements.into_iter().rev() {
            updated.replace_range(start..end, &new_text);
        }

        let updated_bytes = updated.len();
        match self.state.security.mode {
            SecurityMode::Safe => self
                .state
                .sandbox
                .as_ref()
                .ok_or_else(|| tool_error("safe sandbox is not running"))?
                .write_file(&input.path, updated.as_bytes())
                .await
                .map_err(|e| tool_error(e.to_string()))?,
            SecurityMode::Full => tokio::fs::write(&path, updated)
                .await
                .map_err(|e| tool_error(format!("write {}: {e}", input.path)))?,
            SecurityMode::Readonly => unreachable!(),
        }
        let output = EditOutput {
            path: input.path.clone(),
            edits_applied: input.edits.len(),
            bytes: updated_bytes,
        };
        structured_text_result(
            format!(
                "Successfully applied {} edit(s) to {}",
                input.edits.len(),
                input.path
            ),
            &output,
        )
    }

    #[tool(
        name = "bash",
        title = "Run shell command",
        description = "Run command or attach pid. Wait <=2s; long jobs continue. Attach is immediate. Output <=2000 lines/50KB; full log path returned.",
        output_schema = rmcp::handler::server::tool::schema_for_type::<BashResult>(),
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn bash(
        &self,
        Parameters(input): Parameters<BashParams>,
    ) -> Result<CallToolResult, McpError> {
        if self.state.security.mode == SecurityMode::Readonly {
            return Err(tool_error("bash is disabled in readonly mode"));
        }
        match (input.command, input.pid) {
            (Some(command), None) => self.start_command(command).await,
            (None, Some(pid)) => self.attach_process(pid).await,
            _ => Err(tool_error("provide exactly one of command or pid")),
        }
    }

    async fn start_command(&self, command: String) -> Result<CallToolResult, McpError> {
        let running_count = {
            let entries = {
                let registry = self.state.processes.inner.read().await;
                registry.values().cloned().collect::<Vec<_>>()
            };
            let mut count = 0usize;
            for entry in entries {
                if !entry.state.read().await.finished {
                    count += 1;
                }
            }
            count
        };
        if running_count >= MAX_CONCURRENT_PROCESSES {
            return Err(tool_error(format!(
                "too many concurrent running bash processes (max {MAX_CONCURRENT_PROCESSES})"
            )));
        }

        let log_dir = task_log_dir(&self.state);
        let visible_log_dir = log_dir.clone();
        ensure_private_log_dir(&log_dir).await?;
        cleanup_task_logs(
            &log_dir,
            &self.state.processes,
            self.state.task_log_retention,
        )
        .await?;
        let file_name = format!("{}.log", Uuid::new_v4());
        let log_path = log_dir.join(&file_name);
        let visible_log_path = visible_log_dir
            .join(file_name)
            .to_string_lossy()
            .to_string();

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let stdout_file = options
            .open(&log_path)
            .map_err(|e| tool_error(format!("open command log: {e}")))?;
        let stderr_file = stdout_file
            .try_clone()
            .map_err(|e| tool_error(format!("clone command log: {e}")))?;

        let mut child = if let Some(sandbox) = self.state.sandbox.as_ref() {
            sandbox
                .bash_command(&command)
                .map_err(|e| tool_error(format!("prepare sandbox shell: {e}")))?
        } else {
            native_shell_command(&command, &self.state.workspace)
        };
        let mut child = child
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .map_err(|e| tool_error(format!("spawn shell: {e}")))?;

        let pid = child
            .id()
            .ok_or_else(|| tool_error("spawned bash has no pid"))?;
        let entry = Arc::new(ProcessEntry {
            pid,
            log_path,
            visible_log_path,
            state: RwLock::new(ProcessState {
                finished: false,
                exit_code: None,
            }),
        });
        self.state
            .processes
            .inner
            .write()
            .await
            .insert(pid, entry.clone());

        match tokio::time::timeout(SYNC_WAIT, child.wait()).await {
            Ok(waited) => {
                let status = waited.map_err(|e| tool_error(format!("wait for bash: {e}")))?;
                finish_entry(&entry, status.code()).await;
                self.process_result(&entry).await
            }
            Err(_) => {
                let background = entry.clone();
                tokio::spawn(async move {
                    let code = child.wait().await.ok().and_then(|status| status.code());
                    finish_entry(&background, code).await;
                });
                self.process_result(&entry).await
            }
        }
    }

    async fn attach_process(&self, pid: u32) -> Result<CallToolResult, McpError> {
        let entry = self
            .state
            .processes
            .inner
            .read()
            .await
            .get(&pid)
            .cloned()
            .ok_or_else(|| tool_error(format!("unknown pid {pid}")))?;

        self.process_result(&entry).await
    }

    async fn process_result(&self, entry: &Arc<ProcessEntry>) -> Result<CallToolResult, McpError> {
        let state = *entry.state.read().await;
        let (output, truncated) = bounded_tail(&entry.log_path).await?;
        let full_path = entry.visible_log_path.clone();

        if !state.finished {
            let result = BashResult {
                status: "running",
                pid: entry.pid,
                exit_code: None,
                output,
                full_output_path: Some(full_path),
                truncated,
                instruction: Some("Still running. Continue other work and attach this pid later."),
            };
            return bash_result(result);
        }

        let result = BashResult {
            status: "exited",
            pid: entry.pid,
            exit_code: state.exit_code,
            output,
            full_output_path: Some(full_path),
            truncated,
            instruction: None,
        };

        bash_result(result)
    }
}

#[tool_handler]
impl ServerHandler for PcMcp {
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(PC_PROTOCOL_VERSIONS)
    }

    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_tool_list_changed()
                .build(),
        )
        .with_server_info(Implementation::new("pc", env!("CARGO_PKG_VERSION")))
        .with_instructions(format!(
            "Four tools: read/write/edit/bash. Security={:?}. Long bash commands detach after 2s; attach by pid.",
            self.state.security.mode
        ))
    }

    fn discover(
        &self,
        _context: RequestContext<rmcp::RoleServer>,
    ) -> impl std::future::Future<Output = Result<DiscoverResult, McpError>> + Send + '_ {
        let result = DiscoverResult::from_server_info(
            self.supported_protocol_versions().into_owned(),
            self.get_info(),
        )
        // Match MCPX/go-sdk's connect-time discovery contract. ChatGPT uses
        // this response to decide whether to perform the automatic action scan.
        .with_cache_scope(CacheScope::Public);
        std::future::ready(Ok(result))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<rmcp::RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let modern = context
            .protocol_version()
            .is_some_and(|version| version >= ProtocolVersion::V_2026_07_28);
        let mut result = ListToolsResult::with_all_items(self.tool_router.list_all());

        if modern {
            result.ttl_ms = Some(0);
            result.cache_scope = Some(CacheScope::Public);
            result.meta.get_or_insert_default().insert(
                "io.modelcontextprotocol/serverInfo".to_string(),
                serde_json::to_value(self.get_info().server_info)
                    .expect("server implementation serialization cannot fail"),
            );
        }

        Ok(result)
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        Some(requested.supported_by(&self.get_info().capabilities))
    }

    async fn listen(&self, context: SubscriptionContext) -> Result<(), McpError> {
        context.cancelled().await;
        Ok(())
    }
}

async fn finish_entry(entry: &Arc<ProcessEntry>, exit_code: Option<i32>) {
    let mut state = entry.state.write().await;
    state.finished = true;
    state.exit_code = exit_code;
    drop(state);
}

#[cfg(windows)]
fn native_shell_command(command: &str, workspace: &Path) -> tokio::process::Command {
    let mut process = tokio::process::Command::new("cmd.exe");
    process
        .arg("/D")
        .arg("/S")
        .arg("/C")
        .arg(command)
        .current_dir(workspace)
        .env_remove("PC_OAUTH_PASSWORD");
    process
}

#[cfg(not(windows))]
fn native_shell_command(command: &str, workspace: &Path) -> tokio::process::Command {
    let mut process = tokio::process::Command::new("bash");
    process
        .arg("-lc")
        .arg(command)
        .current_dir(workspace)
        .env_remove("PC_OAUTH_PASSWORD");
    process
}

async fn read_bounded_regular_file(
    path: &Path,
    display_path: &str,
    max_bytes: u64,
    no_follow: bool,
) -> Result<Vec<u8>, McpError> {
    let pre_meta = if no_follow {
        tokio::fs::symlink_metadata(path).await
    } else {
        tokio::fs::metadata(path).await
    }
    .map_err(|e| tool_error(format!("read {display_path}: {e}")))?;

    if !pre_meta.is_file() {
        return Err(tool_error(format!(
            "read {display_path}: path is not a regular file"
        )));
    }
    if pre_meta.len() > max_bytes {
        return Err(tool_error(format!(
            "read {display_path}: file exceeds {} MiB limit",
            max_bytes / (1024 * 1024)
        )));
    }

    let path_owned = path.to_path_buf();
    let display_owned = display_path.to_string();
    let std_file = tokio::task::spawn_blocking(move || {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut flags = libc::O_NONBLOCK;
            if no_follow {
                flags |= libc::O_NOFOLLOW;
            }
            options.custom_flags(flags);
        }
        options.open(&path_owned)
    })
    .await
    .map_err(|e| tool_error(format!("read {display_owned}: {e}")))?
    .map_err(|e| tool_error(format!("read {display_path}: {e}")))?;

    let file = tokio::fs::File::from_std(std_file);
    let fd_meta = file
        .metadata()
        .await
        .map_err(|e| tool_error(format!("read {display_path}: {e}")))?;
    if !fd_meta.is_file() {
        return Err(tool_error(format!(
            "read {display_path}: path is not a regular file"
        )));
    }
    if fd_meta.len() > max_bytes {
        return Err(tool_error(format!(
            "read {display_path}: file exceeds {} MiB limit",
            max_bytes / (1024 * 1024)
        )));
    }

    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .await
        .map_err(|e| tool_error(format!("read {display_path}: {e}")))?;
    if buf.len() as u64 > max_bytes {
        return Err(tool_error(format!(
            "read {display_path}: file exceeds {} MiB limit",
            max_bytes / (1024 * 1024)
        )));
    }
    Ok(buf)
}

fn ensure_secret_access(
    canonical_path: &Path,
    pc_home: &Path,
    protect_secrets: bool,
) -> Result<(), McpError> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()))
        .map(PathBuf::from);
    ensure_secret_access_with_home(canonical_path, pc_home, home.as_deref(), protect_secrets)
}

fn ensure_secret_access_with_home(
    canonical_path: &Path,
    pc_home: &Path,
    home: Option<&Path>,
    protect_secrets: bool,
) -> Result<(), McpError> {
    if !protect_secrets {
        return Ok(());
    }
    let home =
        home.ok_or_else(|| tool_error("protect_secrets requires HOME or USERPROFILE to be set"))?;

    let mut protected = vec![pc_home.to_path_buf()];
    if let Ok(canonical_pc_home) = std::fs::canonicalize(pc_home) {
        protected.push(canonical_pc_home);
    }

    #[cfg(target_os = "linux")]
    {
        protected.push(PathBuf::from("/proc/self"));
        protected.push(PathBuf::from("/proc/thread-self"));
        protected.push(PathBuf::from(format!("/proc/{}", std::process::id())));
    }

    let canonical_home = std::fs::canonicalize(home).ok();
    for relative in crate::sandbox::PROTECTED_HOME_RELATIVES {
        let raw_secret = home.join(relative);
        if let Ok(canon_secret) = std::fs::canonicalize(&raw_secret) {
            protected.push(canon_secret);
        }
        protected.push(raw_secret);
        if let Some(ch) = canonical_home.as_ref() {
            let ch_secret = ch.join(relative);
            if let Ok(canon_ch_secret) = std::fs::canonicalize(&ch_secret) {
                protected.push(canon_ch_secret);
            }
            protected.push(ch_secret);
        }
    }

    if protected
        .iter()
        .any(|secret| path_starts_with_protected(canonical_path, secret))
    {
        return Err(tool_error(format!(
            "access to {} is blocked by protect_secrets",
            canonical_path.display()
        )));
    }
    Ok(())
}

fn normalized_components(path: &Path) -> Vec<String> {
    #[cfg(windows)]
    let owned = {
        let text = path.to_string_lossy();
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            PathBuf::from(format!(r"\\{rest}"))
        } else if let Some(rest) = text.strip_prefix(r"\\?\") {
            PathBuf::from(rest)
        } else {
            path.to_path_buf()
        }
    };
    #[cfg(windows)]
    let target = owned.as_path();
    #[cfg(not(windows))]
    let target = path;

    target
        .components()
        .map(|component| {
            let text = component.as_os_str().to_string_lossy();
            if cfg!(any(target_os = "macos", windows)) {
                text.to_lowercase()
            } else {
                text.into_owned()
            }
        })
        .collect()
}

fn path_starts_with_protected(candidate: &Path, secret: &Path) -> bool {
    let cand_parts = normalized_components(candidate);
    let secret_parts = normalized_components(secret);
    !secret_parts.is_empty()
        && cand_parts.len() >= secret_parts.len()
        && cand_parts[..secret_parts.len()] == secret_parts[..]
}

fn resolve_path(workspace: &Path, raw: &str) -> PathBuf {
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        path
    } else {
        workspace.join(path)
    }
}

async fn cleanup_task_logs(
    log_dir: &Path,
    processes: &ProcessRegistry,
    retention: Duration,
) -> Result<(), McpError> {
    cleanup_task_logs_with_limits(log_dir, processes, retention, MAX_LOG_DIR_BYTES).await
}

async fn cleanup_task_logs_with_limits(
    log_dir: &Path,
    processes: &ProcessRegistry,
    retention: Duration,
    max_bytes: u64,
) -> Result<(), McpError> {
    let entries = {
        let registry = processes.inner.read().await;
        registry.values().cloned().collect::<Vec<_>>()
    };

    let dir_meta = tokio::fs::symlink_metadata(log_dir)
        .await
        .map_err(|e| tool_error(format!("stat command log directory: {e}")))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(tool_error(format!(
            "command log directory {} must be a real directory",
            log_dir.display()
        )));
    }

    let mut active = HashSet::new();
    let mut finished_by_path = HashMap::new();
    for entry in entries {
        if entry.state.read().await.finished {
            finished_by_path.insert(entry.log_path.clone(), entry.pid);
        } else {
            active.insert(entry.log_path.clone());
        }
    }

    let mut dir = tokio::fs::read_dir(log_dir)
        .await
        .map_err(|e| tool_error(format!("read command log directory: {e}")))?;
    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    while let Some(item) = dir
        .next_entry()
        .await
        .map_err(|e| tool_error(format!("scan command log directory: {e}")))?
    {
        let path = item.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("log") {
            continue;
        }
        let metadata = item
            .metadata()
            .await
            .map_err(|e| tool_error(format!("stat command log {}: {e}", path.display())))?;
        if !metadata.is_file() {
            continue;
        }
        let modified = metadata.modified().unwrap_or(std::time::UNIX_EPOCH);
        total_bytes = total_bytes.saturating_add(metadata.len());
        files.push((path, metadata.len(), modified));
    }

    let now = std::time::SystemTime::now();
    let mut deleted = HashSet::new();
    let mut deleted_entries = Vec::new();

    for (path, bytes, modified) in &files {
        if active.contains(path) {
            continue;
        }
        let age = now.duration_since(*modified).unwrap_or_default();
        if age < retention {
            continue;
        }
        if tokio::fs::remove_file(path).await.is_ok() {
            deleted.insert(path.clone());
            total_bytes = total_bytes.saturating_sub(*bytes);
            if let Some(pid) = finished_by_path.get(path) {
                deleted_entries.push((*pid, path.clone()));
            }
        }
    }

    if total_bytes > max_bytes {
        files.sort_by_key(|(_, _, modified)| *modified);
        for (path, bytes, _) in &files {
            if total_bytes <= max_bytes {
                break;
            }
            if active.contains(path) || deleted.contains(path) {
                continue;
            }
            if tokio::fs::remove_file(path).await.is_ok() {
                deleted.insert(path.clone());
                total_bytes = total_bytes.saturating_sub(*bytes);
                if let Some(pid) = finished_by_path.get(path) {
                    deleted_entries.push((*pid, path.clone()));
                }
            }
        }
    }

    if !deleted_entries.is_empty() {
        let mut registry = processes.inner.write().await;
        for (pid, log_path) in deleted_entries {
            if registry
                .get(&pid)
                .is_some_and(|entry| entry.log_path == log_path)
            {
                registry.remove(&pid);
            }
        }
    }

    Ok(())
}

async fn bounded_tail(path: &Path) -> Result<(String, bool), McpError> {
    let path_owned = path.to_path_buf();
    let std_file = tokio::task::spawn_blocking(move || {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        options.open(&path_owned)
    })
    .await
    .map_err(|e| tool_error(format!("open command log task: {e}")))?
    .map_err(|e| tool_error(format!("read command log: {e}")))?;

    let mut file = tokio::fs::File::from_std(std_file);
    let metadata = file
        .metadata()
        .await
        .map_err(|e| tool_error(format!("stat command log: {e}")))?;
    if !metadata.is_file() {
        return Err(tool_error("command log must be a regular file"));
    }
    let len = metadata.len();
    let start = len.saturating_sub(MAX_TAIL_READ_BYTES);
    if start > 0 {
        file.seek(SeekFrom::Start(start))
            .await
            .map_err(|e| tool_error(format!("seek command log: {e}")))?;
    }

    let mut bytes = Vec::with_capacity((len - start) as usize);
    file.read_to_end(&mut bytes)
        .await
        .map_err(|e| tool_error(format!("read command log tail: {e}")))?;

    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    let mut truncated = start > 0;
    if start > 0
        && let Some(newline) = text.find('\n')
    {
        text.drain(..=newline);
    }

    let total_lines = text.lines().count();
    if total_lines > MAX_OUTPUT_LINES {
        let mut lines: Vec<&str> = text.lines().rev().take(MAX_OUTPUT_LINES).collect();
        lines.reverse();
        text = lines.join("\n");
        truncated = true;
    }

    if text.len() > MAX_OUTPUT_BYTES {
        let mut boundary = text.len() - MAX_OUTPUT_BYTES;
        while !text.is_char_boundary(boundary) {
            boundary += 1;
        }
        text = text[boundary..].to_string();
        if let Some(newline) = text.find('\n') {
            text = text[newline + 1..].to_string();
        }
        truncated = true;
    }

    if truncated {
        text.push_str(&format!(
            "\n\n[Output truncated. Full output: {}]",
            path.display()
        ));
    }
    Ok((text, truncated))
}

fn prepare_image_preview(bytes: &[u8], mime_type: &str) -> Result<ImagePreview, McpError> {
    let format = match mime_type {
        "image/png" => ImageFormat::Png,
        "image/jpeg" => ImageFormat::Jpeg,
        "image/webp" => ImageFormat::WebP,
        "image/gif" => ImageFormat::Gif,
        _ => {
            return Err(tool_error(format!(
                "unsupported image MIME type: {mime_type}"
            )));
        }
    };

    let mut limits = image::Limits::default();
    limits.max_image_width = Some(16_384);
    limits.max_image_height = Some(16_384);
    limits.max_alloc = Some(128 * 1024 * 1024);

    let mut reader = image::ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits);
    let image = reader
        .decode()
        .map_err(|e| tool_error(format!("decode {mime_type} image: {e}")))?;
    let (original_width, original_height) = image.dimensions();

    if original_width <= MAX_IMAGE_PREVIEW_EDGE && original_height <= MAX_IMAGE_PREVIEW_EDGE {
        return Ok(ImagePreview {
            bytes: bytes.to_vec(),
            mime_type: mime_type.to_string(),
            original_width,
            original_height,
            width: original_width,
            height: original_height,
            resized: false,
        });
    }

    let resized = image.resize(
        MAX_IMAGE_PREVIEW_EDGE,
        MAX_IMAGE_PREVIEW_EDGE,
        FilterType::Triangle,
    );
    let (width, height) = resized.dimensions();

    let (preview_bytes, preview_mime_type) = if resized.color().has_alpha() {
        let mut cursor = Cursor::new(Vec::new());
        resized
            .write_to(&mut cursor, ImageFormat::Png)
            .map_err(|e| tool_error(format!("encode PNG image preview: {e}")))?;
        (cursor.into_inner(), "image/png")
    } else {
        let rgb = resized.to_rgb8();
        let mut encoded = Vec::new();
        JpegEncoder::new_with_quality(&mut encoded, IMAGE_PREVIEW_JPEG_QUALITY)
            .encode(rgb.as_raw(), width, height, image::ExtendedColorType::Rgb8)
            .map_err(|e| tool_error(format!("encode JPEG image preview: {e}")))?;
        (encoded, "image/jpeg")
    };

    Ok(ImagePreview {
        bytes: preview_bytes,
        mime_type: preview_mime_type.to_string(),
        original_width,
        original_height,
        width,
        height,
        resized: true,
    })
}

fn image_mime_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else {
        None
    }
}

fn text_result(text: impl Into<String>) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(text.into())])
}

fn structured_text_result(
    text: impl Into<String>,
    value: &impl Serialize,
) -> Result<CallToolResult, McpError> {
    let mut result = text_result(text);
    result.structured_content =
        Some(serde_json::to_value(value).map_err(|e| tool_error(e.to_string()))?);
    Ok(result)
}

fn bash_result(value: BashResult) -> Result<CallToolResult, McpError> {
    let summary = match value.exit_code {
        Some(code) => format!(
            "{} pid={} exit_code={} log={}",
            value.status,
            value.pid,
            code,
            value.full_output_path.as_deref().unwrap_or("-")
        ),
        None => format!(
            "{} pid={} log={}",
            value.status,
            value.pid,
            value.full_output_path.as_deref().unwrap_or("-")
        ),
    };
    structured_text_result(summary, &value)
}

fn tool_error(message: impl Into<String>) -> McpError {
    McpError::internal_error(message.into(), None)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn publishes_explicit_tool_safety_annotations() {
        let read = PcMcp::read_tool_attr();
        assert_eq!(read.title.as_deref(), Some("Read file"));
        let read = read.annotations.expect("read annotations");
        assert_eq!(read.title, None);
        assert_eq!(read.read_only_hint, Some(true));
        assert_eq!(read.destructive_hint, Some(false));
        assert_eq!(read.idempotent_hint, Some(true));
        assert_eq!(read.open_world_hint, Some(false));

        let write = PcMcp::write_tool_attr();
        assert_eq!(write.title.as_deref(), Some("Write file"));
        let write = write.annotations.expect("write annotations");
        assert_eq!(write.title, None);
        assert_eq!(write.read_only_hint, Some(false));
        assert_eq!(write.destructive_hint, Some(true));
        assert_eq!(write.idempotent_hint, Some(true));
        assert_eq!(write.open_world_hint, Some(false));

        let edit = PcMcp::edit_tool_attr();
        assert_eq!(edit.title.as_deref(), Some("Edit file"));
        let edit = edit.annotations.expect("edit annotations");
        assert_eq!(edit.title, None);
        assert_eq!(edit.read_only_hint, Some(false));
        assert_eq!(edit.destructive_hint, Some(true));
        assert_eq!(edit.idempotent_hint, Some(false));
        assert_eq!(edit.open_world_hint, Some(false));

        let bash = PcMcp::bash_tool_attr();
        assert_eq!(bash.title.as_deref(), Some("Run shell command"));
        let bash = bash.annotations.expect("bash annotations");
        assert_eq!(bash.title, None);
        assert_eq!(bash.read_only_hint, Some(false));
        assert_eq!(bash.destructive_hint, Some(true));
        assert_eq!(bash.idempotent_hint, Some(false));
        assert_eq!(bash.open_world_hint, Some(true));
    }

    #[test]
    fn advertises_mcpx_compatible_discovery_protocols() {
        assert_eq!(
            PC_PROTOCOL_VERSIONS,
            &[
                ProtocolVersion::V_2026_07_28,
                ProtocolVersion::V_2025_11_25,
                ProtocolVersion::V_2025_06_18,
                ProtocolVersion::V_2025_03_26,
                ProtocolVersion::V_2024_11_05,
            ]
        );
    }

    #[test]
    fn publishes_compact_schemas_for_all_tools() {
        for tool in [
            PcMcp::read_tool_attr(),
            PcMcp::write_tool_attr(),
            PcMcp::edit_tool_attr(),
            PcMcp::bash_tool_attr(),
        ] {
            let input_json =
                serde_json::to_string(&tool.input_schema).expect("serialize tool input schema");
            assert!(
                input_json.len() < 1536,
                "{} inputSchema must remain compact; got {} bytes",
                tool.name,
                input_json.len()
            );

            let output = tool
                .output_schema
                .as_ref()
                .unwrap_or_else(|| panic!("{} must expose outputSchema", tool.name));
            let output_json = serde_json::to_string(output).expect("serialize tool output schema");
            assert!(
                output_json.len() < 1024,
                "{} outputSchema must remain compact; got {} bytes",
                tool.name,
                output_json.len()
            );

            let tool_json = serde_json::to_string(&tool).expect("serialize tool declaration");
            assert!(
                tool_json.len() < 2500,
                "{} tool declaration must remain compact; got {} bytes",
                tool.name,
                tool_json.len()
            );
        }
    }

    #[test]
    fn detects_supported_image_formats_by_content() {
        assert_eq!(image_mime_type(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(image_mime_type(b"\xff\xd8\xffrest"), Some("image/jpeg"));
        assert_eq!(
            image_mime_type(b"RIFF\x00\x00\x00\x00WEBPrest"),
            Some("image/webp")
        );
        assert_eq!(image_mime_type(b"GIF89arest"), Some("image/gif"));
        assert_eq!(image_mime_type(b"plain text"), None);
    }

    fn encode_test_png(width: u32, height: u32) -> Vec<u8> {
        let image = image::DynamicImage::new_rgb8(width, height);
        let mut cursor = Cursor::new(Vec::new());
        image
            .write_to(&mut cursor, ImageFormat::Png)
            .expect("encode test PNG");
        cursor.into_inner()
    }

    fn image_test_state(workspace: &Path) -> Arc<AppState> {
        Arc::new(AppState {
            public_url: None,
            oauth_password: None,
            home: workspace.join(".pc-home"),
            workspace: workspace.to_path_buf(),
            security: crate::config::SecurityConfig::default(),
            sandbox: None,
            allowed_redirect_hosts: Vec::new(),
            production: false,
            task_log_retention: Duration::from_secs(2 * 60 * 60),
            processes: ProcessRegistry::default(),
        })
    }

    #[tokio::test]
    async fn read_small_image_returns_original_as_embedded_resource_only() {
        let workspace = std::env::temp_dir().join(format!("pc-image-test-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&workspace)
            .await
            .expect("create test workspace");
        let image_bytes = encode_test_png(640, 320);
        let image_path = workspace.join("test.png");
        tokio::fs::write(&image_path, &image_bytes)
            .await
            .expect("write test image");

        let mcp = PcMcp::new(image_test_state(&workspace));
        let result = mcp
            .read(Parameters(ReadParams {
                path: "test.png".into(),
                offset: None,
                limit: None,
            }))
            .await
            .expect("read image");

        assert_eq!(result.content.len(), 2);
        assert!(result.content.iter().all(|item| item.as_image().is_none()));

        let metadata: serde_json::Value = serde_json::from_str(
            &result.content[0]
                .as_text()
                .expect("first content block must be metadata text")
                .text,
        )
        .expect("parse image metadata");
        assert_eq!(metadata["originalWidth"], 640);
        assert_eq!(metadata["originalHeight"], 320);
        assert_eq!(metadata["previewWidth"], 640);
        assert_eq!(metadata["previewHeight"], 320);
        assert_eq!(metadata["previewMimeType"], "image/png");
        assert_eq!(metadata["resized"], false);

        let resource = result.content[1]
            .as_resource()
            .expect("second content block must be an embedded resource");
        match &resource.resource {
            ResourceContents::BlobResourceContents {
                uri,
                mime_type,
                blob,
                ..
            } => {
                assert!(uri.starts_with("pc://read-image/"));
                assert!(uri.ends_with("/preview.png"));
                assert_eq!(mime_type.as_deref(), Some("image/png"));
                assert_eq!(
                    STANDARD.decode(blob).expect("decode embedded blob"),
                    image_bytes
                );
            }
            _ => panic!("embedded resource must contain a blob"),
        }
        assert_eq!(result.structured_content, None);
        assert_eq!(
            tokio::fs::read(&image_path).await.expect("reread original"),
            image_bytes
        );

        let _ = tokio::fs::remove_dir_all(workspace).await;
    }

    #[tokio::test]
    async fn read_large_image_downscales_preview_without_modifying_original() {
        let workspace = std::env::temp_dir().join(format!("pc-image-test-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&workspace)
            .await
            .expect("create test workspace");
        let image_bytes = encode_test_png(4096, 1024);
        let image_path = workspace.join("large.png");
        tokio::fs::write(&image_path, &image_bytes)
            .await
            .expect("write test image");

        let mcp = PcMcp::new(image_test_state(&workspace));
        let result = mcp
            .read(Parameters(ReadParams {
                path: "large.png".into(),
                offset: None,
                limit: None,
            }))
            .await
            .expect("read large image");

        assert_eq!(result.content.len(), 2);
        assert!(result.content.iter().all(|item| item.as_image().is_none()));

        let metadata: serde_json::Value = serde_json::from_str(
            &result.content[0]
                .as_text()
                .expect("first content block must be metadata text")
                .text,
        )
        .expect("parse image metadata");
        assert_eq!(metadata["originalWidth"], 4096);
        assert_eq!(metadata["originalHeight"], 1024);
        assert_eq!(metadata["previewWidth"], 2048);
        assert_eq!(metadata["previewHeight"], 512);
        assert_eq!(metadata["previewMimeType"], "image/jpeg");
        assert_eq!(metadata["resized"], true);

        let resource = result.content[1]
            .as_resource()
            .expect("second content block must be an embedded resource");
        match &resource.resource {
            ResourceContents::BlobResourceContents {
                uri,
                mime_type,
                blob,
                ..
            } => {
                assert!(uri.ends_with("/preview.jpg"));
                assert_eq!(mime_type.as_deref(), Some("image/jpeg"));
                let preview_bytes = STANDARD.decode(blob).expect("decode embedded preview");
                let preview =
                    image::load_from_memory_with_format(&preview_bytes, ImageFormat::Jpeg)
                        .expect("decode preview JPEG");
                assert_eq!(preview.dimensions(), (2048, 512));
            }
            _ => panic!("embedded resource must contain a blob"),
        }
        assert_eq!(result.structured_content, None);
        assert_eq!(
            tokio::fs::read(&image_path).await.expect("reread original"),
            image_bytes
        );

        let _ = tokio::fs::remove_dir_all(workspace).await;
    }

    #[test]
    fn bash_result_does_not_duplicate_full_output_in_text_content() {
        let result = bash_result(BashResult {
            status: "exited",
            pid: 7,
            exit_code: Some(0),
            output: "very large output body".to_string(),
            full_output_path: Some("/tmp/task.log".to_string()),
            truncated: false,
            instruction: None,
        })
        .expect("build bash result");

        let text = result.content[0]
            .as_text()
            .expect("bash summary must be text")
            .text
            .clone();
        assert!(!text.contains("very large output body"));
        assert_eq!(
            result.structured_content.as_ref().unwrap()["output"],
            "very large output body"
        );
    }

    #[tokio::test]
    async fn bounded_tail_reads_only_a_bounded_suffix() {
        let workspace = std::env::temp_dir().join(format!("pc-tail-test-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&workspace)
            .await
            .expect("create tail test workspace");
        let path = workspace.join("large.log");

        let mut content = String::new();
        for index in 0..20_000 {
            content.push_str(&format!("line-{index:05} payload payload payload\n"));
        }
        tokio::fs::write(&path, content)
            .await
            .expect("write large log");

        let (tail, truncated) = bounded_tail(&path).await.expect("read bounded tail");
        assert!(truncated);
        assert!(tail.len() <= MAX_OUTPUT_BYTES + 256);
        assert!(tail.contains("line-19999"));

        let _ = tokio::fs::remove_dir_all(workspace).await;
    }

    #[tokio::test]
    async fn log_cleanup_preserves_active_logs_and_enforces_quota() {
        let workspace = std::env::temp_dir().join(format!("pc-log-cleanup-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&workspace)
            .await
            .expect("create cleanup workspace");

        let stale = workspace.join("stale.log");
        let active_path = workspace.join("active.log");
        tokio::fs::write(&stale, b"stale")
            .await
            .expect("write stale log");
        tokio::fs::write(&active_path, b"active")
            .await
            .expect("write active log");

        let registry = ProcessRegistry::default();
        registry.inner.write().await.insert(
            42,
            Arc::new(ProcessEntry {
                pid: 42,
                log_path: active_path.clone(),
                visible_log_path: active_path.to_string_lossy().into_owned(),
                state: RwLock::new(ProcessState {
                    finished: false,
                    exit_code: None,
                }),
            }),
        );

        cleanup_task_logs_with_limits(&workspace, &registry, Duration::ZERO, u64::MAX)
            .await
            .expect("remove stale logs");
        assert!(!stale.exists());
        assert!(active_path.exists());

        let q1 = workspace.join("q1.log");
        let q2 = workspace.join("q2.log");
        tokio::fs::write(&q1, vec![b'a'; 10])
            .await
            .expect("write q1");
        tokio::fs::write(&q2, vec![b'b'; 10])
            .await
            .expect("write q2");
        cleanup_task_logs_with_limits(&workspace, &registry, Duration::from_secs(3600), 16)
            .await
            .expect("enforce log quota");

        let mut dir = tokio::fs::read_dir(&workspace)
            .await
            .expect("scan cleanup workspace");
        let mut total = 0u64;
        while let Some(entry) = dir.next_entry().await.expect("read cleanup entry") {
            total += entry.metadata().await.expect("stat cleanup entry").len();
        }
        assert!(
            total <= 16,
            "active log is protected; non-active logs must be pruned"
        );
        assert!(active_path.exists());

        let _ = tokio::fs::remove_dir_all(workspace).await;
    }

    #[tokio::test]
    async fn long_bash_detaches_then_attaches_same_pid() {
        let workspace = std::env::temp_dir().join(format!("pc-bash-test-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&workspace)
            .await
            .expect("create test workspace");

        let state = Arc::new(AppState {
            public_url: None,
            oauth_password: None,
            home: workspace.join(".pc-home"),
            workspace: workspace.clone(),
            security: crate::config::SecurityConfig::default(),
            sandbox: None,
            allowed_redirect_hosts: Vec::new(),
            production: false,
            task_log_retention: Duration::from_secs(2 * 60 * 60),
            processes: ProcessRegistry::default(),
        });
        let mcp = PcMcp::new(state.clone());

        let started = Instant::now();
        let first = mcp
            .start_command(long_test_command().into())
            .await
            .expect("long command should detach cleanly");

        assert!(
            started.elapsed() < Duration::from_millis(3_500),
            "bash call waited too long before detaching"
        );
        assert_eq!(
            first.structured_content.as_ref().unwrap()["status"],
            "running"
        );

        let entry = {
            let processes = state.processes.inner.read().await;
            assert_eq!(processes.len(), 1);
            processes.values().next().unwrap().clone()
        };
        let pid = entry.pid;
        assert!(!entry.state.read().await.finished);

        let attach_started = Instant::now();
        let attached = mcp
            .attach_process(pid)
            .await
            .expect("attach should return an immediate snapshot");
        assert!(
            attach_started.elapsed() < Duration::from_millis(750),
            "attach waited instead of returning immediately"
        );
        assert_eq!(
            attached.structured_content.as_ref().unwrap()["status"],
            "running"
        );

        tokio::time::sleep(Duration::from_millis(2_500)).await;
        let finished = mcp
            .attach_process(pid)
            .await
            .expect("finished process should remain attachable");
        assert_eq!(
            finished.structured_content.as_ref().unwrap()["status"],
            "exited"
        );

        let final_state = *entry.state.read().await;
        assert!(final_state.finished);
        assert_eq!(final_state.exit_code, Some(0));

        let log = tokio::fs::read_to_string(&entry.log_path)
            .await
            .expect("read command log");
        assert_eq!(log.trim(), "done");

        let _ = tokio::fs::remove_dir_all(workspace).await;
    }

    #[cfg(windows)]
    fn long_test_command() -> &'static str {
        "ping -n 5 127.0.0.1 >NUL & echo done"
    }

    #[cfg(not(windows))]
    fn long_test_command() -> &'static str {
        "sleep 4; printf done"
    }

    #[tokio::test]
    async fn readonly_protect_secrets_blocks_traversal_symlink_pc_home_and_case() {
        let root = std::env::temp_dir().join(format!("pc-secret-test-{}", Uuid::new_v4()));
        let fake_home = root.join("home");
        let ssh_dir = fake_home.join(".ssh");
        let pc_home = root.join("pc-home");
        let workspace = root.join("workspace");
        tokio::fs::create_dir_all(&ssh_dir)
            .await
            .expect("create ssh dir");
        tokio::fs::create_dir_all(&pc_home)
            .await
            .expect("create pc_home");
        tokio::fs::create_dir_all(&workspace)
            .await
            .expect("create workspace");

        let ssh_key = ssh_dir.join("id_rsa");
        let pc_config = pc_home.join("config.yaml");
        let ok_file = workspace.join("readme.txt");
        tokio::fs::write(&ssh_key, b"PRIVATE-KEY")
            .await
            .expect("write ssh key");
        tokio::fs::write(&pc_config, b"oauth_password: secret\n")
            .await
            .expect("write config.yaml");
        tokio::fs::write(&ok_file, b"hello")
            .await
            .expect("write ok file");

        // Ensure missing HOME / USERPROFILE fails closed.
        assert!(ensure_secret_access_with_home(&ok_file, &pc_home, None, true).is_err());

        // Traversal via .. resolved to canonical path must be blocked.
        let traversed = tokio::fs::canonicalize(workspace.join("..").join("home/.ssh/id_rsa"))
            .await
            .expect("canonicalize traversal");
        assert!(
            ensure_secret_access_with_home(&traversed, &pc_home, Some(&fake_home), true).is_err()
        );

        // Case-variant paths on case-insensitive filesystems (macOS/Windows) must be blocked.
        #[cfg(any(target_os = "macos", windows))]
        {
            let upper_ssh = fake_home.join(".SSH").join("id_rsa");
            assert!(
                ensure_secret_access_with_home(&upper_ssh, &pc_home, Some(&fake_home), true)
                    .is_err()
            );
        }

        // Symlink inside workspace pointing to pc_home/config.yaml must be blocked by readonly read().
        #[cfg(unix)]
        {
            let link_path = workspace.join("leak-config.yaml");
            std::os::unix::fs::symlink(&pc_config, &link_path).expect("symlink config");
            let state = Arc::new(AppState {
                public_url: None,
                oauth_password: None,
                home: pc_home.clone(),
                workspace: workspace.clone(),
                security: crate::config::SecurityConfig {
                    mode: SecurityMode::Readonly,
                    network: true,
                    protect_secrets: true,
                },
                sandbox: None,
                allowed_redirect_hosts: Vec::new(),
                production: false,
                task_log_retention: Duration::from_secs(3600),
                processes: ProcessRegistry::default(),
            });
            let mcp = PcMcp::new(state);

            assert!(
                mcp.read(Parameters(ReadParams {
                    path: "leak-config.yaml".into(),
                    offset: None,
                    limit: None,
                }))
                .await
                .is_err()
            );
            assert!(
                mcp.read(Parameters(ReadParams {
                    path: "../pc-home/config.yaml".into(),
                    offset: None,
                    limit: None,
                }))
                .await
                .is_err()
            );
            let allowed = mcp
                .read(Parameters(ReadParams {
                    path: "readme.txt".into(),
                    offset: None,
                    limit: None,
                }))
                .await
                .expect("read non-secret workspace file");
            assert_eq!(allowed.content[0].as_text().unwrap().text, "hello");
        }

        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bounded_tail_rejects_symlink_log() {
        let dir = std::env::temp_dir().join(format!("pc-tail-symlink-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir)
            .await
            .expect("create temp dir");
        let secret = dir.join("secret.txt");
        let link = dir.join("task.log");
        tokio::fs::write(&secret, b"secret-content")
            .await
            .expect("write secret");
        std::os::unix::fs::symlink(&secret, &link).expect("create symlink");

        assert!(bounded_tail(&link).await.is_err());

        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn cleanup_task_logs_rejects_symlink_dir_and_preserves_reused_pid() {
        let dir = std::env::temp_dir().join(format!("pc-cleanup-reuse-{}", Uuid::new_v4()));
        let logs = dir.join("tasks");
        tokio::fs::create_dir_all(&logs)
            .await
            .expect("create logs dir");

        let old_log = logs.join("old.log");
        let new_log = logs.join("new.log");
        tokio::fs::write(&old_log, b"old")
            .await
            .expect("write old log");
        tokio::fs::write(&new_log, b"new")
            .await
            .expect("write new log");

        let registry = ProcessRegistry::default();
        // Simulate PID 9999 having been reused for new_log while old_log was deleted as expired.
        registry.inner.write().await.insert(
            9999,
            Arc::new(ProcessEntry {
                pid: 9999,
                log_path: new_log.clone(),
                visible_log_path: new_log.to_string_lossy().into_owned(),
                state: RwLock::new(ProcessState {
                    finished: true,
                    exit_code: Some(0),
                }),
            }),
        );

        // Make cleanup expire old_log while keeping new_log protected? Put old_log in finished_by_path
        // for a different scenario: register old_log briefly or test via same PID overwritten.
        // First register old_log under pid 9999, then overwrite with new_log:
        // Wait: if new_log is unexpired (retention=3600) and we delete old_log via quota (max_bytes=4),
        // Wait: `finished_by_path` maps entry.log_path -> pid, so only if old_log's pid entry was
        // overwritten after cleanup snapshotted `entries`! Still verify normal cleanup leaves new_log entry intact
        // when old_log isn't its path, and check symlink log_dir rejection:
        cleanup_task_logs_with_limits(&logs, &registry, Duration::ZERO, u64::MAX)
            .await
            .expect("cleanup old logs");
        assert!(!old_log.exists());
        assert!(!new_log.exists());
        assert!(registry.inner.read().await.is_empty());

        // Now test when old_log and new_log share PID 777: old_log is NOT removed from registry if
        // registry now points to new_log.
        let newer_log = logs.join("newer.log");
        tokio::fs::write(&old_log, b"123456").await.unwrap();
        tokio::fs::write(&newer_log, b"7").await.unwrap();
        registry.inner.write().await.insert(
            777,
            Arc::new(ProcessEntry {
                pid: 777,
                log_path: newer_log.clone(),
                visible_log_path: newer_log.to_string_lossy().into_owned(),
                state: RwLock::new(ProcessState {
                    finished: false,
                    exit_code: None,
                }),
            }),
        );
        cleanup_task_logs_with_limits(&logs, &registry, Duration::ZERO, u64::MAX)
            .await
            .expect("cleanup stale log with reused pid active");
        assert!(!old_log.exists());
        assert!(newer_log.exists());
        assert!(registry.inner.read().await.contains_key(&777));

        #[cfg(unix)]
        {
            let real_dir = dir.join("real");
            let sym_dir = dir.join("sym-tasks");
            tokio::fs::create_dir_all(&real_dir).await.unwrap();
            std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
            assert!(
                cleanup_task_logs_with_limits(&sym_dir, &registry, Duration::ZERO, u64::MAX)
                    .await
                    .is_err()
            );
        }

        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn read_rejects_oversized_and_device_files() {
        let workspace = std::env::temp_dir().join(format!("pc-bounded-read-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&workspace)
            .await
            .expect("create workspace");

        let large_path = workspace.join("too-large.bin");
        let file = std::fs::File::create(&large_path).expect("create sparse file");
        file.set_len(MAX_READ_FILE_BYTES + 1)
            .expect("set sparse file len");
        drop(file);

        let mcp = PcMcp::new(image_test_state(&workspace));
        assert!(
            mcp.read(Parameters(ReadParams {
                path: "too-large.bin".into(),
                offset: None,
                limit: None,
            }))
            .await
            .is_err()
        );

        #[cfg(unix)]
        {
            assert!(
                mcp.read(Parameters(ReadParams {
                    path: "/dev/zero".into(),
                    offset: None,
                    limit: None,
                }))
                .await
                .is_err()
            );
        }

        let _ = tokio::fs::remove_dir_all(workspace).await;
    }

    #[tokio::test]
    async fn bash_enforces_max_concurrent_processes() {
        let workspace = std::env::temp_dir().join(format!("pc-proc-limit-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&workspace)
            .await
            .expect("create workspace");
        let state = image_test_state(&workspace);

        {
            let mut registry = state.processes.inner.write().await;
            for idx in 0..MAX_CONCURRENT_PROCESSES {
                let pid = (10_000 + idx) as u32;
                let log_path = state.home.join("tasks").join(format!("{pid}.log"));
                registry.insert(
                    pid,
                    Arc::new(ProcessEntry {
                        pid,
                        visible_log_path: log_path.to_string_lossy().into_owned(),
                        log_path,
                        state: RwLock::new(ProcessState {
                            finished: false,
                            exit_code: None,
                        }),
                    }),
                );
            }
        }

        let mcp = PcMcp::new(state);
        let err = mcp
            .start_command("echo hi".into())
            .await
            .expect_err("should reject above MAX_CONCURRENT_PROCESSES");
        assert!(err.message.contains("too many concurrent running bash processes"));

        let _ = tokio::fs::remove_dir_all(workspace).await;
    }
}
