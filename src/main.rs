// hivec2-server — HiveC2 Teamserver in Rust. FOR AUTHORIZED TESTING ONLY.
// Implements the same REST API + JWT + OTP + WebSocket as the Go original.

mod auth;
mod handlers;
mod listeners;
mod state;
mod tunnels;

use anyhow::Result;
use axum::{
    middleware,
    routing::{get, post},
    Router,
};
use clap::Parser;
use rand::RngCore;
use state::{AppState, Operator, PersistedState, SharedState};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Parser, Debug)]
#[command(name = "hivec2-server", version = "1.2", about = "HiveC2 teamserver in Rust (authorized testing only)")]
struct Args {
    #[arg(long, default_value = "0.0.0.0")] interface: String,
    #[arg(long, default_value_t = 4321)] port: u16,
    #[arg(long, default_value = "/endpoint")] endpoint: String,
    #[arg(short, long, default_value = "pass")] password: String,
    #[arg(long, default_value = "admin")] user: String,
    /// operator user:password pairs (repeatable), e.g. --operator op1:pass1
    #[arg(long)] operator: Vec<String>,
    #[arg(long, default_value_t = 12)] access_hours: i64,
    #[arg(long, default_value_t = 168)] refresh_hours: i64,
    /// Lock an operator after this many failed logins (0 disables)
    #[arg(long = "max-login-attempts", default_value_t = 5)]
    max_login_attempts: u32,
    /// Lockout duration in seconds
    #[arg(long = "lockout-seconds", default_value_t = 300)]
    lockout_seconds: u64,
    /// TLS certificate PEM (if omitted, a self-signed cert is generated)
    #[arg(long)] cert: Option<String>,
    #[arg(long)] key: Option<String>,
    /// Serve plain HTTP instead of HTTPS
    #[arg(long)] http: bool,
    /// profile.yaml (Go format) — read Teamserver section
    #[arg(long)] profile: Option<String>,
    /// JSON file for state persistence (empty = in-memory only)
    #[arg(long, default_value = "")] db: String,
}

fn random_key() -> Vec<u8> {
    let mut b = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

fn build_router(st: SharedState) -> Router<()> {
    // public routes
    let public = Router::new()
        .route("/login", post(handlers::login))
        .route("/refresh", post(handlers::refresh));

    // OTP-protected routes (original otp_group: validateOTPMiddleware)
    let otp = Router::new()
        .route("/otp/validate", get(handlers::otp_validate))
        .route("/otp/upload/temp", post(handlers::otp_upload_temp))
        .route("/otp/download/sync", get(handlers::otp_download_sync))
        .route("/connect", get(handlers::ws_connect))
        .route("/channel", get(handlers::ws_channel));

    // protected API routes (same paths as connector.go api_group)
    let st_api = st.clone();
    let api = Router::new()
        .route("/sync", post(handlers::sync))
        .route("/me", get(handlers::me))
        .route("/subscribe", post(handlers::subscribe))
        .route("/otp/generate", post(handlers::otp_generate))
        .route("/listener/list", get(handlers::listener_list))
        .route("/listener/create", post(handlers::listener_create))
        .route("/listener/edit", post(handlers::listener_edit))
        .route("/listener/stop", post(handlers::listener_stop))
        .route("/listener/pause", post(handlers::listener_pause))
        .route("/listener/resume", post(handlers::listener_resume))
        .route("/agent/list", get(handlers::agent_list))
        .route("/agent/generate", post(handlers::agent_generate))
        .route("/agent/remove", post(handlers::agent_remove))
        .route("/agent/command/file", post(handlers::agent_command_file))
        .route("/agent/command/execute", post(handlers::agent_command_execute))
        .route("/agent/command/raw", post(handlers::agent_command_raw))
        .route("/agent/console/remove", post(handlers::agent_console_remove))
        .route("/agent/set/tag", post(handlers::agent_set_tag))
        .route("/agent/set/mark", post(handlers::agent_set_mark))
        .route("/agent/set/color", post(handlers::agent_set_color))
        .route("/agent/update/data", post(handlers::agent_update_data))
        .route("/agent/task/list", get(handlers::task_list))
        .route("/agent/task/cancel", post(handlers::task_cancel))
        .route("/agent/task/delete", post(handlers::task_delete))
        .route("/agent/task/hook", post(handlers::task_hook))
        .route("/agent/task/save", post(handlers::task_save))
        .route("/chat/send", post(handlers::chat_send))
        .route("/download/list", get(handlers::download_list))
        .route("/download/sync", post(handlers::download_sync))
        .route("/download/delete", post(handlers::download_delete))
        .route("/screen/list", get(handlers::screen_list))
        .route("/screen/image", get(handlers::screen_image))
        .route("/screen/setnote", post(handlers::screen_setnote))
        .route("/screen/remove", post(handlers::screen_remove))
        .route("/creds/list", get(handlers::creds_list))
        .route("/creds/add", post(handlers::creds_add))
        .route("/creds/edit", post(handlers::creds_edit))
        .route("/creds/remove", post(handlers::creds_remove))
        .route("/creds/set/tag", post(handlers::creds_set_tag))
        .route("/targets/list", get(handlers::targets_list))
        .route("/targets/add", post(handlers::targets_add))
        .route("/targets/edit", post(handlers::targets_edit))
        .route("/targets/remove", post(handlers::targets_remove))
        .route("/targets/set/tag", post(handlers::targets_set_tag))
        .route("/tunnel/list", get(handlers::tunnel_list))
        .route("/tunnel/start/socks5", post(handlers::tunnel_socks5))
        .route("/tunnel/start/socks4", post(handlers::tunnel_socks4))
        .route("/tunnel/start/lportfwd", post(handlers::tunnel_lportfwd))
        .route("/tunnel/start/rportfwd", post(handlers::tunnel_rportfwd))
        .route("/tunnel/stop", post(handlers::tunnel_stop))
        .route("/tunnel/set/info", post(handlers::tunnel_set_info))
        .route("/service/list", get(handlers::service_list))
        .route("/service/call", post(handlers::service_call))
        .route("/connect_jwt", get(handlers::ws_handler)) // legacy JWT WS (non-standard)
        .layer(middleware::from_fn(move |req, next| {
            let s = st_api.clone();
            auth::auth_middleware(s, req, next)
        }));

    let ep = public.merge(otp).merge(api);
    let app = Router::new()
        .nest("/endpoint", ep.clone())
        // also allow root for convenience (client can use --endpoint /)
        .merge(ep);
    app.with_state(st)
}

/// Periodic OTP cleanup (like OTPManager.cleanupLoop) + state persistence.
fn spawn_maintenance(st: SharedState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            ticker.tick().await;
            let now = chrono::Utc::now();
            let mut s = st.write().await;
            s.otps.retain(|_, e| e.expires > now);
            // persist if configured
            if !s.persist_path.is_empty() {
                let snap = s.snapshot();
                let path = s.persist_path.clone();
                drop(s);
                if let Ok(txt) = serde_json::to_string(&snap) {
                    let _ = std::fs::write(&path, txt);
                }
            }
        }
    });
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let args = Args::parse();
    let (mut iface, mut port, mut endpoint) = (args.interface.clone(), args.port, args.endpoint.clone());
    let mut password = args.password.clone();
    if let Some(ref p) = args.profile {
        if let Ok(txt) = std::fs::read_to_string(p) {
            let mut in_ts = false;
            for line in txt.lines() {
                let t = line.trim();
                if t.starts_with("Teamserver:") { in_ts = true; continue; }
                if t.ends_with(':') && !t.starts_with('-') && !t.starts_with('#') && t != "Teamserver:" { in_ts = false; }
                if in_ts {
                    if let Some(v) = t.strip_prefix("interface:") { iface = v.trim().trim_matches('"').into(); }
                    if let Some(v) = t.strip_prefix("port:") { port = v.trim().parse().unwrap_or(port); }
                    if let Some(v) = t.strip_prefix("endpoint:") { endpoint = v.trim().trim_matches('"').into(); }
                    if let Some(v) = t.strip_prefix("password:") { password = v.trim().trim_matches('"').into(); }
                }
            }
        }
    }

    let (tx, _) = tokio::sync::broadcast::channel(1024);
    let mut operators = HashMap::new();
    operators.insert(args.user.clone(), Operator { password: auth::hex_sha256(&password) });
    for op in &args.operator {
        if let Some((u, p)) = op.split_once(':') {
            operators.insert(u.to_string(), Operator { password: auth::hex_sha256(p) });
        }
    }

    // Load persisted state if --db given
    let mut persisted: Option<PersistedState> = None;
    if !args.db.is_empty() {
        if let Ok(txt) = std::fs::read_to_string(&args.db) {
            match serde_json::from_str::<PersistedState>(&txt) {
                Ok(p) => { persisted = Some(p); println!("[+] Loaded state from {}", args.db); }
                Err(e) => eprintln!("[-] Failed to load {}: {}", args.db, e),
            }
        }
    }

    let mut st_inner = AppState {
        operators,
        agents: Default::default(),
        listeners: Default::default(),
        listener_runtime: Default::default(),
        tunnel_runtime: Default::default(),
        tasks: Default::default(),
        creds: Default::default(),
        targets: Default::default(),
        tunnels: Default::default(),
        screenshots: Default::default(),
        downloads: Default::default(),
        chat: Default::default(),
        otps: Default::default(),
        clients: Default::default(),
        files: Default::default(),
        file_names: Default::default(),
        access_key: random_key(),
        refresh_key: random_key(),
        access_hours: args.access_hours,
        refresh_hours: args.refresh_hours,
        endpoint: endpoint.clone(),
        events: tx,
        persist_path: args.db.clone(),
        login_failures: Default::default(),
        max_login_attempts: args.max_login_attempts,
        lockout_seconds: args.lockout_seconds,
    };
    if let Some(p) = persisted { st_inner.restore(p); }
    let st = Arc::new(RwLock::new(st_inner));

    spawn_maintenance(st.clone());

    // Restart listeners that were running when the state was saved.
    {
        let running: Vec<String> = {
            let s = st.read().await;
            s.listeners
                .values()
                .filter(|l| l.status == "running")
                .map(|l| l.id.clone())
                .collect()
        };
        for id in running {
            match listeners::start_listener(st.clone(), &id).await {
                Ok(p) => println!("[+] Restarted listener {} on port {}", id, p),
                Err(e) => eprintln!("[-] Listener {} not restarted: {}", id, e),
            }
        }
    }

    let app = build_router(st);
    let addr: SocketAddr = format!("{}:{}", iface, port).parse()?;
    println!("[===== HiveC2 Server (Rust) v1.2 =====]");
    println!("[+] Listening on https://{}{} (endpoint prefix)", addr, endpoint);
    if !args.db.is_empty() { println!("[+] Persistence: {}", args.db); }

    if args.http {
        axum::serve(tokio::net::TcpListener::bind(addr).await?, app).await?;
    } else {
        let (cert, key) = if let (Some(c), Some(k)) = (&args.cert, &args.key) {
            (std::fs::read(c)?, std::fs::read(k)?)
        } else {
            // Generate a self-signed certificate on the fly
            let rcgen::CertifiedKey { cert, key_pair } =
                rcgen::generate_simple_self_signed(vec!["localhost".into(), iface.clone()])?;
            (cert.pem().into_bytes(), key_pair.serialize_pem().into_bytes())
        };
        let config = axum_server::tls_rustls::RustlsConfig::from_pem(
            cert.into(), key.into()
        ).await?;
        axum_server::bind_rustls(addr, config).serve(app.into_make_service()).await?;
    }
    Ok(())
}
