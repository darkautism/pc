use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, ensure};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use clap::{Parser, Subcommand};
use notify::{EventKind, RecursiveMode, Watcher};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};
use tracing::{info, warn};
use url::Url;

mod config;
mod sandbox;
mod service;
mod tools;

use config::{ConfigOverrides, PcConfig, SecurityConfig, SecurityMode};
use oauth::{OAuthConfig, OAuthState, RedirectPolicy, TokenPrefixes};
use sandbox::SafeSandbox;
use tools::{PcMcp, ProcessRegistry};

#[derive(Parser, Debug)]
struct Args {
    #[command(subcommand)]
    command: Option<CliCommand>,

    #[arg(long, env = "PC_LISTEN")]
    listen: Option<SocketAddr>,

    #[arg(long, env = "PC_PUBLIC_URL")]
    public_url: Option<String>,

    #[arg(long, env = "PC_OAUTH_PASSWORD")]
    oauth_password: Option<String>,

    #[arg(long, env = "PC_HOME")]
    home: Option<PathBuf>,

    #[arg(long, env = "PC_WORKSPACE")]
    workspace: Option<PathBuf>,

    #[arg(long, env = "PC_SECURITY_MODE")]
    security_mode: Option<SecurityMode>,

    #[arg(long, env = "PC_SECURITY_NETWORK")]
    security_network: Option<bool>,

    #[arg(long, env = "PC_SECURITY_PROTECT_SECRETS")]
    security_protect_secrets: Option<bool>,

    #[arg(long, env = "PC_ALLOWED_REDIRECT_HOSTS")]
    allowed_redirect_hosts: Option<String>,

    #[arg(long, env = "PC_TASK_LOG_RETENTION_SECS")]
    task_log_retention_secs: Option<u64>,

    #[arg(
        long,
        env = "PC_PRODUCTION",
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    production: Option<bool>,
}

#[derive(Subcommand, Debug)]
enum CliCommand {
    /// Manage pc as a native per-user background service.
    Service {
        #[command(subcommand)]
        action: service::ServiceAction,
    },
}

pub(crate) struct AppState {
    pub public_url: Option<String>,
    pub oauth_password: Option<String>,
    pub home: PathBuf,
    pub workspace: PathBuf,
    pub security: SecurityConfig,
    pub sandbox: Option<Arc<SafeSandbox>>,
    pub allowed_redirect_hosts: Vec<String>,
    pub production: bool,
    pub task_log_retention: Duration,
    pub processes: ProcessRegistry,
}

fn main() -> anyhow::Result<()> {
    // Safe-mode commands re-exec this binary and must enter the rootless sandbox
    // before Tokio creates worker threads, matching LazyTeam's mini-sandbox design.
    if let Some(result) = sandbox::maybe_handle_entrypoint() {
        return result;
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main())
}

async fn async_main() -> anyhow::Result<()> {
    let log_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("pc=info"));
    tracing_subscriber::fmt().with_env_filter(log_filter).init();

    #[cfg(target_os = "linux")]
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        warn!(
            error = %std::io::Error::last_os_error(),
            "failed to disable process dumpability (PR_SET_DUMPABLE=0)"
        );
    }

    info!(
        version = env!("CARGO_PKG_VERSION"),
        git_sha = env!("PC_BUILD_GIT_SHA"),
        "pc starting"
    );

    let args = Args::parse();
    if let Some(CliCommand::Service { action }) = args.command.as_ref() {
        return service::run(*action, args.home.as_deref());
    }

    let home = args.home.clone().unwrap_or(config::default_home()?);
    let PcConfig {
        workspace,
        oauth_password,
        public_url,
        production,
        allowed_redirect_hosts,
        listen,
        task_log_retention_secs,
        security,
    } = config::load_or_create(
        &home,
        ConfigOverrides {
            workspace: args.workspace.clone(),
            oauth_password: args.oauth_password.clone(),
            public_url: args.public_url.clone(),
            production: args.production,
            allowed_redirect_hosts: args.allowed_redirect_hosts.as_deref().map(parse_hosts),
            listen: args.listen,
            task_log_retention_secs: args.task_log_retention_secs,
            security_mode: args.security_mode,
            security_network: args.security_network,
            security_protect_secrets: args.security_protect_secrets,
        },
    )
    .await?;
    let public_url = public_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| v.trim_end_matches('/').to_string());
    let allowed_redirect_hosts = normalize_hosts(allowed_redirect_hosts);

    if let Some(public) = public_url.as_deref() {
        validate_public_url(public)?;
    }
    if production {
        let public = public_url
            .as_deref()
            .context("public_url is required in production")?;
        let parsed = Url::parse(public).context("parse public_url")?;
        ensure!(
            parsed.scheme() == "https" && parsed.host_str().is_some(),
            "public_url must be an absolute https:// URL in production"
        );
        ensure!(
            oauth_password.as_deref().is_some_and(|v| v.len() >= 16),
            "oauth_password must be at least 16 characters in production"
        );
        ensure!(
            !allowed_redirect_hosts.is_empty(),
            "allowed_redirect_hosts is required in production"
        );
    }

    let home = tokio::fs::canonicalize(&home)
        .await
        .with_context(|| format!("canonicalize PC_HOME {}", home.display()))?;
    let workspace = tokio::fs::canonicalize(&workspace)
        .await
        .with_context(|| format!("canonicalize workspace {}", workspace.display()))?;
    let sandbox = if security.mode == SecurityMode::Safe {
        Some(Arc::new(
            SafeSandbox::start(&workspace, &home, security.network, security.protect_secrets)
                .await?,
        ))
    } else {
        None
    };

    let state = Arc::new(AppState {
        public_url,
        oauth_password,
        home: home.clone(),
        workspace,
        security,
        sandbox,
        allowed_redirect_hosts,
        production,
        task_log_retention: Duration::from_secs(task_log_retention_secs),
        processes: ProcessRegistry::default(),
    });
    tools::spawn_task_log_cleanup(state.clone());

    let oauth_state = Arc::new(
        OAuthState::open(
            home.join("oauth.db"),
            OAuthConfig {
                service_name: "pc".into(),
                scope: "pc".into(),
                public_url: state.public_url.clone(),
                oauth_password: state.oauth_password.clone(),
                default_host: "127.0.0.1:8686".into(),
                token_prefixes: TokenPrefixes::new("pc"),
                redirect_policy: RedirectPolicy::Restricted {
                    production: state.production,
                    allowed_hosts: state.allowed_redirect_hosts.clone(),
                },
                client_id_metadata_document_supported: true,
            },
        )
        .await
        .context("open OAuth database")?,
    );

    if args.allowed_redirect_hosts.is_none() {
        if let Err(error) = spawn_oauth_redirect_allowlist_watch(
            home.clone(),
            oauth_state.clone(),
            state.production,
        ) {
            warn!(%error, "OAuth redirect allowlist hot reload unavailable; startup value remains active");
        }
    } else {
        info!(
            "OAuth redirect allowlist hot reload disabled because PC_ALLOWED_REDIRECT_HOSTS/--allowed-redirect-hosts overrides config.yaml"
        );
    }

    let mcp_config = mcp_http_config(state.public_url.as_deref())?;
    let root_mcp_config = mcp_http_config(state.public_url.as_deref())?;

    let mcp_state = state.clone();
    let mcp_service = StreamableHttpService::new(
        move || Ok(PcMcp::new(mcp_state.clone())),
        LocalSessionManager::default().into(),
        mcp_config,
    );

    let root_state = state.clone();
    let root_mcp_service = StreamableHttpService::new(
        move || Ok(PcMcp::new(root_state.clone())),
        LocalSessionManager::default().into(),
        root_mcp_config,
    );

    let mcp_router = build_mcp_router(root_mcp_service, mcp_service, oauth_state.clone());
    let rate_limiter = Arc::new(OAuthRateLimiter::default());

    let trace_layer = TraceLayer::new_for_http().make_span_with(|request: &Request| {
        tracing::debug_span!(
            "http_request",
            method = %request.method(),
            path = %request.uri().path(),
        )
    });

    let app = Router::new()
        .merge(oauth::router(oauth_state.clone()))
        .merge(mcp_router)
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(middleware::from_fn_with_state(
            rate_limiter,
            rate_limit_oauth,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_response_headers,
        ))
        .layer(trace_layer)
        .layer(middleware::from_fn(log_http_request))
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind(listen).await?;
    info!(
        listen = %listen,
        workspace = %state.workspace.display(),
        security_mode = ?state.security.mode,
        task_log_retention_secs = state.task_log_retention.as_secs(),
        version = env!("CARGO_PKG_VERSION"),
        git_sha = env!("PC_BUILD_GIT_SHA"),
        "pc listening"
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

const OAUTH_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_RATE_LIMIT_ENTRIES: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum OAuthEndpoint {
    Authorize,
    Register,
    Token,
}

impl OAuthEndpoint {
    fn from_path(path: &str) -> Option<Self> {
        match path {
            "/mcp/oauth/authorize" => Some(Self::Authorize),
            "/mcp/oauth/register" => Some(Self::Register),
            "/mcp/oauth/token" => Some(Self::Token),
            _ => None,
        }
    }

    fn limits(self) -> (u32, u32) {
        match self {
            Self::Authorize => (10, 60),
            Self::Register => (10, 30),
            Self::Token => (20, 120),
        }
    }
}

#[derive(Clone, Copy)]
struct WindowCounter {
    window_start: Instant,
    count: u32,
}

#[derive(Default)]
struct RateLimitState {
    per_client: HashMap<(OAuthEndpoint, IpAddr), WindowCounter>,
    global: HashMap<OAuthEndpoint, WindowCounter>,
}

#[derive(Default)]
struct OAuthRateLimiter {
    inner: Mutex<RateLimitState>,
}

impl OAuthRateLimiter {
    fn check(&self, path: &str, client_ip: IpAddr) -> bool {
        self.check_at(path, client_ip, Instant::now())
    }

    fn check_at(&self, path: &str, client_ip: IpAddr, now: Instant) -> bool {
        let Some(endpoint) = OAuthEndpoint::from_path(path) else {
            return true;
        };
        let (per_client_limit, global_limit) = endpoint.limits();

        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let global_entry = state.global.entry(endpoint).or_insert(WindowCounter {
            window_start: now,
            count: 0,
        });
        if now.duration_since(global_entry.window_start) >= OAUTH_RATE_WINDOW {
            global_entry.window_start = now;
            global_entry.count = 0;
        }
        if global_entry.count >= global_limit {
            return false;
        }

        if !state.per_client.contains_key(&(endpoint, client_ip))
            && state.per_client.len() >= MAX_RATE_LIMIT_ENTRIES
        {
            state
                .per_client
                .retain(|_, counter| now.duration_since(counter.window_start) < OAUTH_RATE_WINDOW);
            if state.per_client.len() >= MAX_RATE_LIMIT_ENTRIES {
                return false;
            }
        }

        let client_entry = state
            .per_client
            .entry((endpoint, client_ip))
            .or_insert(WindowCounter {
                window_start: now,
                count: 0,
            });
        if now.duration_since(client_entry.window_start) >= OAUTH_RATE_WINDOW {
            client_entry.window_start = now;
            client_entry.count = 0;
        }
        if client_entry.count >= per_client_limit {
            return false;
        }

        client_entry.count += 1;
        state.global.get_mut(&endpoint).expect("global entry").count += 1;
        true
    }
}

fn is_trusted_proxy_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_trusted_proxy_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn extract_client_ip(request: &Request) -> IpAddr {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    if !peer.is_unspecified()
        && is_trusted_proxy_ip(peer)
        && let Some(forwarded) = request
            .headers()
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
        && let Some(ip) = forwarded
            .split(',')
            .rev()
            .filter_map(|part| part.trim().parse::<IpAddr>().ok())
            .next()
    {
        return ip;
    }
    peer
}

async fn rate_limit_oauth(
    State(limiter): State<Arc<OAuthRateLimiter>>,
    request: Request,
    next: Next,
) -> Response {
    let client_ip = extract_client_ip(&request);
    if !limiter.check(request.uri().path(), client_ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            "rate limit exceeded",
        )
            .into_response();
    }
    next.run(request).await
}

async fn security_response_headers(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let is_oauth = request.uri().path().starts_with("/mcp/oauth/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    if is_oauth {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if state.production {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    response
}

fn build_mcp_router(
    root_mcp_service: StreamableHttpService<PcMcp, LocalSessionManager>,
    mcp_service: StreamableHttpService<PcMcp, LocalSessionManager>,
    oauth_state: Arc<OAuthState>,
) -> Router<Arc<AppState>> {
    Router::<Arc<AppState>>::new()
        .route_service("/", root_mcp_service)
        .route_service("/mcp", mcp_service)
        .route_layer(middleware::from_fn(normalize_chatgpt_action_scan))
        .route_layer(middleware::from_fn(mcp_streamable_response_headers))
        .route_layer(middleware::from_fn_with_state(
            oauth_state,
            oauth::require_mcp_auth,
        ))
}

async fn mcp_streamable_response_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let is_event_stream = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"));
    if is_event_stream {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-cache, no-transform"),
        );
    }
    response
}

async fn normalize_chatgpt_action_scan(request: Request, next: Next) -> Response {
    let is_tools_list = request
        .headers()
        .get("mcp-method")
        .and_then(|value| value.to_str().ok())
        == Some("tools/list");
    if !is_tools_list {
        return next.run(request).await;
    }

    let protocol_version = request
        .headers()
        .get("mcp-protocol-version")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("2026-07-28")
        .to_string();

    let (mut parts, body) = request.into_parts();
    let Ok(read_result) =
        tokio::time::timeout(Duration::from_secs(10), to_bytes(body, 1024 * 1024)).await
    else {
        return (
            axum::http::StatusCode::REQUEST_TIMEOUT,
            "tools/list request body timeout",
        )
            .into_response();
    };
    let Ok(bytes) = read_result else {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "invalid tools/list request body",
        )
            .into_response();
    };
    let Ok(mut payload) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        let request = Request::from_parts(parts, Body::from(bytes));
        return next.run(request).await;
    };

    if let Some(params) = payload
        .as_object_mut()
        .and_then(|root| root.get_mut("params"))
        .and_then(serde_json::Value::as_object_mut)
    {
        let meta = params
            .entry("_meta")
            .or_insert_with(|| serde_json::json!({}));
        if let Some(meta) = meta.as_object_mut() {
            meta.entry("io.modelcontextprotocol/protocolVersion")
                .or_insert_with(|| serde_json::Value::String(protocol_version));
            meta.entry("io.modelcontextprotocol/clientCapabilities")
                .or_insert_with(|| serde_json::json!({}));
        }
    }

    let Ok(rewritten) = serde_json::to_vec(&payload) else {
        let request = Request::from_parts(parts, Body::from(bytes));
        return next.run(request).await;
    };
    parts.headers.remove(header::TRANSFER_ENCODING);
    if let Ok(value) = header::HeaderValue::from_str(&rewritten.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, value);
    }
    next.run(Request::from_parts(parts, Body::from(rewritten)))
        .await
}

async fn log_http_request(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("-")
        .to_string();
    let mcp_method = request
        .headers()
        .get("mcp-method")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("-")
        .to_string();
    let protocol_version = request
        .headers()
        .get("mcp-protocol-version")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("-")
        .to_string();
    let started = Instant::now();

    info!(
        method = %method,
        host = %host,
        path = %path,
        mcp_method = %mcp_method,
        protocol_version = %protocol_version,
        "http request"
    );

    let (request, register_body) =
        if method == axum::http::Method::POST && path == "/mcp/oauth/register" {
            let (parts, body) = request.into_parts();
            match to_bytes(body, 64 * 1024).await {
                Ok(bytes) => (
                    Request::from_parts(parts, Body::from(bytes.clone())),
                    Some(bytes),
                ),
                Err(error) => {
                    warn!(%error, "read /mcp/oauth/register request body for diagnostics failed");
                    return (
                        StatusCode::BAD_REQUEST,
                        "invalid registration request body",
                    )
                        .into_response();
                }
            }
        } else {
            (request, None)
        };

    let response = next.run(request).await;
    let status = response.status();
    let response = if let Some(req_bytes) = register_body
        && !status.is_success()
    {
        let (parts, body) = response.into_parts();
        let resp_bytes = to_bytes(body, 1024).await.unwrap_or_default();
        let resp_preview: String = String::from_utf8_lossy(&resp_bytes)
            .chars()
            .take(512)
            .collect();
        let req_summary = summarize_register_request(&req_bytes);
        warn!(
            status = %status,
            request = %req_summary,
            response = %resp_preview,
            "oauth dynamic client registration rejected"
        );
        Response::from_parts(parts, Body::from(resp_bytes))
    } else {
        response
    };

    info!(
        method = %method,
        host = %host,
        path = %path,
        mcp_method = %mcp_method,
        protocol_version = %protocol_version,
        status = %status,
        elapsed_ms = started.elapsed().as_millis(),
        "http response"
    );
    response
}

fn summarize_register_request(bytes: &[u8]) -> String {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(value) => serde_json::json!({
            "redirect_uris": value.get("redirect_uris"),
            "token_endpoint_auth_method": value.get("token_endpoint_auth_method"),
            "client_name": value.get("client_name"),
        })
        .to_string(),
        Err(error) => format!("non-json ({} bytes): {error}", bytes.len()),
    }
}

fn parse_hosts(raw: &str) -> Vec<String> {
    normalize_hosts(raw.split(',').map(str::to_string).collect())
}

fn normalize_hosts(hosts: Vec<String>) -> Vec<String> {
    hosts
        .into_iter()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .collect()
}

fn config_event_requires_reload(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
    )
}

fn spawn_oauth_redirect_allowlist_watch(
    home: PathBuf,
    oauth_state: Arc<OAuthState>,
    production: bool,
) -> anyhow::Result<()> {
    let config_path = home.join("config.yaml");
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let mut watcher =
        notify::recommended_watcher(move |result: notify::Result<notify::Event>| match result {
            Ok(event)
                if config_event_requires_reload(&event.kind)
                    && event.paths.iter().any(|path| {
                        path.file_name().and_then(|name| name.to_str()) == Some("config.yaml")
                    }) =>
            {
                let _ = tx.send(());
            }
            Ok(_) => {}
            Err(error) => warn!(%error, "config watcher event failed"),
        })
        .context("create config watcher")?;
    watcher
        .watch(&home, RecursiveMode::NonRecursive)
        .with_context(|| format!("watch {}", home.display()))?;

    tokio::spawn(async move {
        let _watcher = watcher;
        while rx.recv().await.is_some() {
            tokio::time::sleep(Duration::from_millis(200)).await;
            while rx.try_recv().is_ok() {}

            match config::load_existing(&home).await {
                Ok(config) => {
                    let allowed_hosts = normalize_hosts(config.allowed_redirect_hosts);
                    if production && allowed_hosts.is_empty() {
                        warn!(
                            path = %config_path.display(),
                            "refusing to hot-reload an empty OAuth redirect allowlist in production"
                        );
                        continue;
                    }
                    oauth_state.set_redirect_policy(RedirectPolicy::Restricted {
                        production,
                        allowed_hosts: allowed_hosts.clone(),
                    });
                    info!(
                        path = %config_path.display(),
                        allowed_redirect_hosts = ?allowed_hosts,
                        "OAuth redirect allowlist reloaded"
                    );
                }
                Err(error) => warn!(
                    path = %config_path.display(),
                    %error,
                    "reload config.yaml failed; keeping previous OAuth redirect allowlist"
                ),
            }
        }
    });
    Ok(())
}

fn validate_public_url(raw: &str) -> anyhow::Result<()> {
    let parsed = Url::parse(raw).context("parse public_url")?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "public_url scheme must be http or https"
    );
    ensure!(
        parsed.host_str().is_some(),
        "public_url must contain a host"
    );
    ensure!(
        parsed.username().is_empty(),
        "public_url must not contain username"
    );
    ensure!(
        parsed.password().is_none(),
        "public_url must not contain password"
    );
    ensure!(
        parsed.query().is_none(),
        "public_url must not contain query"
    );
    ensure!(
        parsed.fragment().is_none(),
        "public_url must not contain fragment"
    );
    Ok(())
}

fn mcp_http_config(public_url: Option<&str>) -> anyhow::Result<StreamableHttpServerConfig> {
    let mut allowed_hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if let Some(public) = public_url {
        let parsed = Url::parse(public).context("parse public_url for MCP host guard")?;
        if let Some(host) = parsed.host_str() {
            let host = host.to_ascii_lowercase();
            if !allowed_hosts.contains(&host) {
                allowed_hosts.push(host);
            }
        }
    }
    Ok(StreamableHttpServerConfig::default()
        .with_allowed_hosts(allowed_hosts)
        // Match MCPX's ChatGPT-facing transport exactly: stateless Streamable
        // HTTP with the default SSE response mode. In particular, do not force
        // application/json for POST responses; MCPX leaves JSONResponse disabled.
        .with_legacy_session_mode(false)
        .with_stateless_protocol_metadata_required(false)
        .with_json_response(false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn config_watcher_ignores_read_access_events() {
        use notify::event::{AccessKind, ModifyKind};

        assert!(!config_event_requires_reload(&EventKind::Access(
            AccessKind::Any
        )));
        assert!(config_event_requires_reload(&EventKind::Modify(
            ModifyKind::Any
        )));
    }

    #[test]
    fn mcp_transport_uses_modern_stateless_discovery() {
        let config = mcp_http_config(None).expect("MCP HTTP config");
        assert!(!config.legacy_session_mode);
        assert!(
            !config.stateless_protocol_metadata_required,
            "automatic ChatGPT tools/list must not require per-request _meta"
        );
        assert!(
            !config.json_response,
            "MCPX-compatible ChatGPT discovery uses Streamable HTTP SSE responses"
        );
    }

    #[tokio::test]
    async fn chatgpt_action_discovery_accepts_plain_tools_list_after_discover() {
        let workspace =
            std::env::temp_dir().join(format!("pc-action-discovery-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&workspace)
            .await
            .expect("create workspace");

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
        let service_state = state.clone();
        let service = StreamableHttpService::new(
            move || Ok(PcMcp::new(service_state.clone())),
            LocalSessionManager::default().into(),
            mcp_http_config(None).expect("MCP HTTP config"),
        );
        let root_service_state = state.clone();
        let root_service = StreamableHttpService::new(
            move || Ok(PcMcp::new(root_service_state.clone())),
            LocalSessionManager::default().into(),
            mcp_http_config(None).expect("root MCP HTTP config"),
        );
        let app = Router::new()
            .route_service("/", root_service)
            .route_service("/mcp", service)
            .route_layer(middleware::from_fn(normalize_chatgpt_action_scan))
            .route_layer(middleware::from_fn(mcp_streamable_response_headers));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        let discover = r#"{"jsonrpc":"2.0","id":"d1","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"chatgpt-action-scan","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let discover_response = raw_mcp_post(addr, "/mcp", "server/discover", discover).await;
        assert!(
            discover_response.starts_with("HTTP/1.1 200"),
            "discover failed: {discover_response}"
        );
        assert!(
            discover_response
                .to_ascii_lowercase()
                .contains("content-type: text/event-stream"),
            "discover must use MCPX-compatible SSE response mode: {discover_response}"
        );
        assert!(
            discover_response
                .to_ascii_lowercase()
                .contains("cache-control: no-cache, no-transform"),
            "discover must preserve Streamable HTTP no-transform semantics: {discover_response}"
        );
        assert!(
            discover_response.contains("2026-07-28"),
            "discover did not advertise modern protocol: {discover_response}"
        );
        assert!(
            discover_response.contains(r#""cacheScope":"public""#),
            "discover must match MCPX/go-sdk public cache scope: {discover_response}"
        );
        assert!(
            discover_response.contains(r#""name":"pc""#),
            "discover must identify pc rather than the rmcp library: {discover_response}"
        );

        // This intentionally has no per-request _meta. MCPX accepts this shape,
        // and ChatGPT's automatic action scan uses it immediately after discover.
        let list = r#"{"jsonrpc":"2.0","id":"d2","method":"tools/list","params":{}}"#;
        let list_response = raw_mcp_post(addr, "/mcp", "tools/list", list).await;
        assert!(
            list_response.starts_with("HTTP/1.1 200"),
            "automatic tools/list failed: {list_response}"
        );
        assert!(
            list_response
                .to_ascii_lowercase()
                .contains("content-type: text/event-stream"),
            "tools/list must use MCPX-compatible SSE response mode: {list_response}"
        );
        for tool in ["read", "write", "edit", "bash"] {
            assert!(
                list_response.contains(&format!(r#""name":"{tool}""#)),
                "tools/list missing {tool}: {list_response}"
            );
        }
        assert!(
            list_response.contains(
                r#""io.modelcontextprotocol/serverInfo":{"name":"pc","version":"0.1.0"}"#
            ),
            "tools/list must carry the same server identity metadata as server/discover: {list_response}"
        );

        let root_discover = raw_mcp_post(addr, "/", "server/discover", discover).await;
        assert!(
            root_discover.starts_with("HTTP/1.1 200"),
            "root MCP compatibility alias must remain usable: {root_discover}"
        );

        server.abort();
        let _ = tokio::fs::remove_dir_all(workspace).await;
    }

    async fn raw_mcp_post(addr: SocketAddr, path: &str, method: &str, body: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect test server");
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: {method}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read response");
        String::from_utf8(response).expect("HTTP response is UTF-8")
    }

    #[test]
    fn default_listen_address_is_loopback() {
        let parsed = Args::try_parse_from(["pc"]).expect("parse default args");
        assert_eq!(parsed.listen, None);
        let cfg = PcConfig::default();
        assert!(cfg.listen.ip().is_loopback());
        assert_eq!(cfg.listen.to_string(), "127.0.0.1:8686");
    }

    #[test]
    fn oauth_rate_limiter_enforces_per_client_and_global_limits() {
        let limiter = OAuthRateLimiter::default();
        let now = Instant::now();
        let c1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let c2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let c3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
        let c4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));

        // Per-client cap for /mcp/oauth/register is 10.
        for _ in 0..10 {
            assert!(limiter.check_at("/mcp/oauth/register", c1, now));
        }
        assert!(!limiter.check_at("/mcp/oauth/register", c1, now));

        // Other clients still allowed until global cap (30) is reached.
        for _ in 0..10 {
            assert!(limiter.check_at("/mcp/oauth/register", c2, now));
        }
        for _ in 0..10 {
            assert!(limiter.check_at("/mcp/oauth/register", c3, now));
        }
        assert!(!limiter.check_at("/mcp/oauth/register", c4, now));

        // Normal MCP endpoint is not limited.
        for _ in 0..50 {
            assert!(limiter.check_at("/mcp", c1, now));
        }

        // Window resets after 60s.
        let later = now + Duration::from_secs(61);
        assert!(limiter.check_at("/mcp/oauth/register", c1, later));
    }

    #[tokio::test]
    async fn security_headers_are_applied_to_responses() {
        use axum::routing::get;

        let workspace =
            std::env::temp_dir().join(format!("pc-sec-headers-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&workspace).await.unwrap();

        let state = Arc::new(AppState {
            public_url: Some("https://pc.example.com".into()),
            oauth_password: None,
            home: workspace.join(".pc-home"),
            workspace: workspace.clone(),
            security: crate::config::SecurityConfig::default(),
            sandbox: None,
            allowed_redirect_hosts: vec!["client.example.com".into()],
            production: true,
            task_log_retention: Duration::from_secs(3600),
            processes: ProcessRegistry::default(),
        });

        let app = Router::new()
            .route("/mcp/oauth/authorize", get(|| async { "ok" }))
            .route(
                "/.well-known/oauth-authorization-server",
                get(|| async { "ok" }),
            )
            .layer(middleware::from_fn_with_state(
                state.clone(),
                security_response_headers,
            ))
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        let check = |path: &str| {
            let path = path.to_string();
            async move {
                let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
                stream.write_all(req.as_bytes()).await.unwrap();
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.unwrap();
                String::from_utf8(buf).unwrap().to_ascii_lowercase()
            }
        };

        let oauth_resp = check("/mcp/oauth/authorize").await;
        assert!(oauth_resp.contains("x-frame-options: deny"));
        assert!(oauth_resp.contains("x-content-type-options: nosniff"));
        assert!(oauth_resp.contains("referrer-policy: no-referrer"));
        assert!(oauth_resp.contains("cache-control: no-store"));
        assert!(oauth_resp.contains("strict-transport-security: max-age=31536000; includesubdomains"));
        assert!(oauth_resp.contains("content-security-policy:"));
        assert!(!oauth_resp.contains("form-action"));

        let meta_resp = check("/.well-known/oauth-authorization-server").await;
        assert!(meta_resp.contains("x-frame-options: deny"));
        assert!(meta_resp.contains("strict-transport-security: max-age=31536000; includesubdomains"));
        assert!(!meta_resp.contains("cache-control: no-store"));

        server.abort();
        let _ = tokio::fs::remove_dir_all(workspace).await;
    }

    #[tokio::test]
    async fn unauthenticated_tools_list_is_rejected_before_body_rewrite() {
        let root = std::env::temp_dir().join(format!("pc-auth-order-{}", uuid::Uuid::new_v4()));
        let home = root.join("home");
        let workspace = root.join("workspace");
        tokio::fs::create_dir_all(&home).await.unwrap();
        tokio::fs::create_dir_all(&workspace).await.unwrap();

        let state = Arc::new(AppState {
            public_url: None,
            oauth_password: Some("test-password-123456".to_string()),
            home: home.clone(),
            workspace: workspace.clone(),
            security: crate::config::SecurityConfig::default(),
            sandbox: None,
            allowed_redirect_hosts: Vec::new(),
            production: false,
            task_log_retention: Duration::from_secs(3600),
            processes: ProcessRegistry::default(),
        });
        let oauth_state = Arc::new(
            OAuthState::open(
                home.join("oauth.db"),
                OAuthConfig {
                    service_name: "pc".into(),
                    scope: "pc".into(),
                    public_url: None,
                    oauth_password: state.oauth_password.clone(),
                    default_host: "127.0.0.1:8686".into(),
                    token_prefixes: TokenPrefixes::new("pc"),
                    redirect_policy: RedirectPolicy::Restricted {
                        production: false,
                        allowed_hosts: Vec::new(),
                    },
                    client_id_metadata_document_supported: true,
                },
            )
            .await
            .expect("open OAuth DB"),
        );

        let service_state = state.clone();
        let mcp_service = StreamableHttpService::new(
            move || Ok(PcMcp::new(service_state.clone())),
            LocalSessionManager::default().into(),
            mcp_http_config(None).expect("MCP HTTP config"),
        );
        let root_state = state.clone();
        let root_mcp_service = StreamableHttpService::new(
            move || Ok(PcMcp::new(root_state.clone())),
            LocalSessionManager::default().into(),
            mcp_http_config(None).expect("root MCP HTTP config"),
        );

        let app = Router::new()
            .merge(build_mcp_router(
                root_mcp_service,
                mcp_service,
                oauth_state,
            ))
            .layer(DefaultBodyLimit::max(1024 * 1024))
            .layer(RequestBodyLimitLayer::new(1024 * 1024))
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        // Send truncated body with Content-Length: 100 and Mcp-Method: tools/list without auth.
        // If body rewrite ran before auth, it would return 400 Bad Request; auth first returns 401.
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect test server");
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nMcp-Method: tools/list\r\nConnection: close\r\nContent-Length: 100\r\n\r\nhello"
        );
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write truncated request");
        stream.shutdown().await.expect("half-close write");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read response");
        let response = String::from_utf8(response).expect("UTF-8 response");
        assert!(
            response.starts_with("HTTP/1.1 401"),
            "expected 401 before body read/rewrite, got: {response}"
        );

        server.abort();
        let _ = tokio::fs::remove_dir_all(root).await;
    }

    #[tokio::test]
    async fn request_body_limit_rejects_oversized_payload_with_413() {
        let workspace =
            std::env::temp_dir().join(format!("pc-body-limit-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&workspace).await.unwrap();

        let state = Arc::new(AppState {
            public_url: None,
            oauth_password: None,
            home: workspace.join(".pc-home"),
            workspace: workspace.clone(),
            security: crate::config::SecurityConfig::default(),
            sandbox: None,
            allowed_redirect_hosts: Vec::new(),
            production: false,
            task_log_retention: Duration::from_secs(3600),
            processes: ProcessRegistry::default(),
        });
        let service_state = state.clone();
        let service = StreamableHttpService::new(
            move || Ok(PcMcp::new(service_state.clone())),
            LocalSessionManager::default().into(),
            mcp_http_config(None).expect("MCP HTTP config"),
        );

        let app = Router::new()
            .route_service("/mcp", service)
            .layer(DefaultBodyLimit::max(1024 * 1024))
            .layer(RequestBodyLimitLayer::new(1024 * 1024))
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect test server");
        let oversized_len = 1024 * 1024 + 1;
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {oversized_len}\r\n\r\n"
        );
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write oversized headers");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read response");
        let response = String::from_utf8(response).expect("UTF-8 response");
        assert!(
            response.starts_with("HTTP/1.1 413"),
            "expected 413 Payload Too Large, got: {response}"
        );

        server.abort();
        let _ = tokio::fs::remove_dir_all(workspace).await;
    }
}
