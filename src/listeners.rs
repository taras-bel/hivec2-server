// listeners.rs — real agent-facing listeners.
//
// Every HiveC2 listener (HTTP) now binds an actual socket and serves the
// agent channel: register, task poll, result submit, file transfer. Agents
// are therefore live: they appear in /agent/list, receive tasks from the
// operator API and push their output back.
//
// The agent protocol is our own JSON-over-HTTP (the original uses a packed
// binary protocol with per-agent keys). It is documented in
// README.md.

use crate::state::*;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub struct ListenerCtx {
    pub st: SharedState,
    pub listener_id: String,
    pub listener_name: String,
    pub key: String,
    pub paused: Arc<AtomicBool>,
}

fn json_resp(v: Value) -> Response {
    (StatusCode::OK, Json(v)).into_response()
}

fn err_resp(msg: &str) -> Response {
    (StatusCode::OK, Json(json!({"message": msg, "ok": false}))).into_response()
}

// ===================== config parsing =====================

fn cfg_get(cfg: &str, needles: &[&str]) -> Option<String> {
    // JSON object first.
    if let Ok(v) = serde_json::from_str::<Value>(cfg) {
        if let Some(obj) = v.as_object() {
            for (k, val) in obj {
                let kl = k.to_lowercase();
                if needles.iter().any(|n| kl.contains(n)) {
                    if let Some(s) = val.as_str() {
                        return Some(s.to_string());
                    }
                    if val.is_number() {
                        return Some(val.to_string());
                    }
                }
            }
        }
        return None;
    }
    // "Key: value" lines (HiveC2 YAML-ish listener config).
    for line in cfg.lines() {
        let (k, v) = match line.split_once(':') {
            Some(kv) => kv,
            None => continue,
        };
        let kl = k.trim().to_lowercase();
        if needles.iter().any(|n| kl.contains(n)) {
            return Some(v.trim().trim_matches('"').to_string());
        }
    }
    None
}

pub fn parse_host_port(cfg: &str) -> Result<(String, u16), String> {
    let host = cfg_get(cfg, &["host", "interface", "bind"])
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "0.0.0.0".to_string());
    let port_s = cfg_get(cfg, &["port"]).ok_or_else(|| "listener config has no port".to_string())?;
    let port: u16 = port_s.parse().map_err(|_| format!("invalid port '{}'", port_s))?;
    Ok((host, port))
}

/// Host agents should use to reach this listener (config AgentHost or the
/// bound host, with 0.0.0.0 replaced by 127.0.0.1).
pub fn agent_host(cfg: &str, bound_host: &str) -> String {
    if let Some(h) = cfg_get(cfg, &["agenthost", "agent_host", "external", "callback"]) {
        if !h.is_empty() {
            return h;
        }
    }
    if bound_host == "0.0.0.0" || bound_host == "::" {
        "127.0.0.1".to_string()
    } else {
        bound_host.to_string()
    }
}

fn hex_key() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

// ===================== lifecycle =====================

/// Bind and serve a listener. Returns the bound port.
pub async fn start_listener(st: SharedState, listener_id: &str) -> Result<u16, String> {
    let (name, cfg, existing_key, status) = {
        let s = st.read().await;
        let l = s.listeners.get(listener_id).ok_or("listener not found")?;
        (
            l.name.clone(),
            l.extra.get("config").and_then(|c| c.as_str()).unwrap_or("").to_string(),
            l.extra.get("agent_key").and_then(|k| k.as_str()).map(|s| s.to_string()),
            l.status.clone(),
        )
    };
    if status == "running" {
        if let Some(rt) = st.read().await.listener_runtime.get(listener_id) {
            return Ok(rt.port);
        }
    }
    let (host, port) = parse_host_port(&cfg)?;
    let key = existing_key.unwrap_or_else(hex_key);
    {
        let mut s = st.write().await;
        if let Some(l) = s.listeners.get_mut(listener_id) {
            l.host = host.clone();
            l.port = port;
            l.status = "running".into();
            l.extra["agent_key"] = json!(key);
        }
    }

    let addr = format!("{}:{}", host, port);
    let tcp = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("cannot bind {}: {}", addr, e))?;
    let bound_port = tcp.local_addr().map(|a| a.port()).unwrap_or(port);

    let paused = Arc::new(AtomicBool::new(false));
    let ctx = ListenerCtx {
        st: st.clone(),
        listener_id: listener_id.to_string(),
        listener_name: name.clone(),
        key,
        paused: paused.clone(),
    };
    let app = Router::new()
        .route("/register", post(agent_register))
        .route("/tasks", get(agent_tasks))
        .route("/result", post(agent_result))
        .route("/tunnel", post(crate::tunnels::agent_tunnel_event))
        .route("/file/:id", get(agent_get_file))
        .with_state(ctx);

    let handle = tokio::spawn(async move {
        if let Err(e) = axum::serve(tcp, app).await {
            eprintln!("[-] listener {} stopped: {}", name, e);
        }
    });
    st.write().await.listener_runtime.insert(
        listener_id.to_string(),
        ListenerRuntime {
            abort: handle.abort_handle(),
            paused,
            host,
            port: bound_port,
        },
    );
    Ok(bound_port)
}

pub async fn stop_listener(st: &SharedState, listener_id: &str) {
    if let Some(rt) = st.write().await.listener_runtime.remove(listener_id) {
        rt.abort.abort();
    }
}

pub async fn set_paused(st: &SharedState, listener_id: &str, paused: bool) -> bool {
    if let Some(rt) = st.read().await.listener_runtime.get(listener_id) {
        rt.paused.store(paused, Ordering::SeqCst);
        true
    } else {
        false
    }
}

// ===================== agent protocol =====================

pub fn check_key(ctx: &ListenerCtx, headers: &HeaderMap) -> bool {
    headers
        .get("x-agent-key")
        .and_then(|v| v.to_str().ok())
        .map(|k| k == ctx.key)
        .unwrap_or(false)
}

fn paused_response(ctx: &ListenerCtx) -> Option<Response> {
    if ctx.paused.load(Ordering::SeqCst) {
        Some((StatusCode::SERVICE_UNAVAILABLE, "listener paused").into_response())
    } else {
        None
    }
}

#[derive(Debug, Deserialize)]
pub struct RegisterReq {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub computer: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub internal_ip: String,
    #[serde(default)]
    pub agent_type: String,
}

async fn agent_register(
    State(ctx): State<ListenerCtx>,
    headers: HeaderMap,
    Json(b): Json<RegisterReq>,
) -> Response {
    if let Some(r) = paused_response(&ctx) {
        return r;
    }
    if !check_key(&ctx, &headers) {
        return err_resp("bad agent key");
    }
    let id = Uuid::new_v4().to_string();
    let ext_ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(&b.internal_ip)
        .to_string();
    let agent = Agent {
        id: id.clone(),
        name: if b.name.is_empty() { b.computer.clone() } else { b.name.clone() },
        agent_type: if b.agent_type.is_empty() { "HiveAgent".into() } else { b.agent_type },
        username: b.username.clone(),
        computer: b.computer.clone(),
        os: b.os.clone(),
        arch: b.arch.clone(),
        status: "Online".into(),
        mark: "Active".into(),
        ip: ext_ip,
        listener: ctx.listener_name.clone(),
        last_seen: Utc::now(),
        extra: json!({
            "domain": b.domain, "pid": b.pid, "process": b.process,
            "internal_ip": b.internal_ip, "listener_id": ctx.listener_id,
            "sleep": 0, "jitter": 0,
        }),
    };
    {
        let mut s = ctx.st.write().await;
        s.agents.insert(id.clone(), agent);
        let _ = s.events.send(json!({"type":"agent","action":"create","id":id}).to_string());
    }
    json_resp(json!({"agent_id": id, "sleep": 2, "jitter": 10}))
}

#[derive(Debug, Deserialize)]
pub struct AgentQuery {
    pub agent_id: String,
}

async fn agent_tasks(
    State(ctx): State<ListenerCtx>,
    headers: HeaderMap,
    Query(q): Query<AgentQuery>,
) -> Response {
    if let Some(r) = paused_response(&ctx) {
        return r;
    }
    if !check_key(&ctx, &headers) {
        return err_resp("bad agent key");
    }
    let mut s = ctx.st.write().await;
    if let Some(a) = s.agents.get_mut(&q.agent_id) {
        a.last_seen = Utc::now();
        a.status = "Online".into();
    } else {
        return err_resp("unknown agent");
    }
    let mut out = Vec::new();
    for t in s.tasks.values_mut() {
        if t.agent_id == q.agent_id && t.status == "tasked" {
            t.status = "sent".into();
            out.push(json!({
                "task_id": t.id,
                "cmdline": t.command,
                "data": t.extra.get("args").cloned().unwrap_or(json!({})),
            }));
        }
    }
    json_resp(json!({"tasks": out}))
}

#[derive(Debug, Deserialize)]
pub struct ResultReq {
    pub agent_id: String,
    pub task_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub output: String,
    #[serde(default)]
    pub download: Option<DownloadBlob>,
    #[serde(default)]
    pub screenshot: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub struct DownloadBlob {
    pub name: String,
    pub data_b64: String,
}

async fn agent_result(
    State(ctx): State<ListenerCtx>,
    headers: HeaderMap,
    Json(b): Json<ResultReq>,
) -> Response {
    if let Some(r) = paused_response(&ctx) {
        return r;
    }
    if !check_key(&ctx, &headers) {
        return err_resp("bad agent key");
    }
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let mut s = ctx.st.write().await;
    if let Some(a) = s.agents.get_mut(&b.agent_id) {
        a.last_seen = Utc::now();
    } else {
        return err_resp("unknown agent");
    }
    let mut task_found = false;
    if let Some(t) = s.tasks.get_mut(&b.task_id) {
        if t.agent_id == b.agent_id {
            task_found = true;
            t.status = if b.status == "error" { "error".into() } else { "completed".into() };
            t.result = b.output.clone();
        }
    }
    if !task_found {
        return err_resp("unknown task");
    }
    // Operator-visible download object for file transfers.
    if let Some(d) = &b.download {
        let bytes = match B64.decode(d.data_b64.as_bytes()) {
            Ok(v) => v,
            Err(_) => return err_resp("invalid base64 download"),
        };
        let file_id = Uuid::new_v4().to_string();
        let name = d.name.clone();
        let size = bytes.len() as u64;
        s.files.insert(file_id.clone(), bytes);
        s.file_names.insert(file_id.clone(), name.clone());
        s.downloads.insert(
            file_id.clone(),
            Download {
                id: file_id.clone(),
                agent_id: b.agent_id.clone(),
                name: name.clone(),
                size,
                path: String::new(),
                state: 0,
                date: Utc::now(),
            },
        );
        let _ = s
            .events
            .send(json!({"type":"download","action":"create","id":file_id,"name":name}).to_string());
    }
    if let Some(shot) = &b.screenshot {
        let id = Uuid::new_v4().to_string();
        s.screenshots.insert(
            id.clone(),
            Screenshot {
                id: id.clone(),
                agent_id: b.agent_id.clone(),
                note: String::new(),
                path: String::new(),
                data_b64: shot.get("data_b64").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            },
        );
    }
    let _ = s
        .events
        .send(json!({"type":"task","action":"update","id":b.task_id,"status":b.status}).to_string());
    json_resp(json!({"ok": true}))
}

#[derive(Debug, Deserialize)]
pub struct FileQuery {
    #[serde(default)]
    pub agent_id: String,
}

async fn agent_get_file(
    State(ctx): State<ListenerCtx>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(_q): Query<FileQuery>,
) -> Response {
    if let Some(r) = paused_response(&ctx) {
        return r;
    }
    if !check_key(&ctx, &headers) {
        return err_resp("bad agent key");
    }
    let s = ctx.st.read().await;
    match s.files.get(&id) {
        Some(data) => (StatusCode::OK, data.clone()).into_response(),
        None => (StatusCode::NOT_FOUND, "file not found").into_response(),
    }
}

/// Convenience used by handlers when the listener config changes.
pub async fn listener_key(st: &SharedState, listener_id: &str) -> Option<String> {
    let s = st.read().await;
    s.listeners
        .get(listener_id)
        .and_then(|l| l.extra.get("agent_key").and_then(|k| k.as_str()).map(|s| s.to_string()))
}

/// Runtime map helper for the API layer.
pub async fn runtime_info(st: &SharedState) -> HashMap<String, (String, u16, bool)> {
    let s = st.read().await;
    s.listener_runtime
        .iter()
        .map(|(k, v)| (k.clone(), (v.host.clone(), v.port, v.paused.load(Ordering::SeqCst))))
        .collect()
}
