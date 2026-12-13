// tunnels.rs — real data-plane for HiveC2 tunnels.
//
// Forward tunnels (socks5 / socks4 / lportfwd): the teamserver binds the
// requested port, speaks the SOCKS handshake itself, then relays bytes through
// the agent: server->agent as `tunnel_data` tasks, agent->server as
// POST /tunnel events on the agent channel.
//
// Reverse port forward (rportfwd): the agent listens on its side; on an
// incoming connection it posts an `incoming` event, the teamserver connects to
// the configured target and relays the same way.
//
// Chunking is 8 KiB. The agent polls faster (100 ms) while streams are open,
// so interactive use is slow but functional.

use crate::state::*;
use axum::{
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

pub type StreamMap = Arc<Mutex<HashMap<String, mpsc::Sender<Vec<u8>>>>>;

async fn enqueue(st: &SharedState, agent_id: &str, cmdline: &str) {
    let id = Uuid::new_v4().to_string();
    let task = Task {
        id: id.clone(),
        agent_id: agent_id.to_string(),
        command: cmdline.to_string(),
        status: "tasked".into(),
        result: String::new(),
        created: Utc::now(),
        extra: json!({"kind": "tunnel"}),
    };
    let mut s = st.write().await;
    s.tasks.insert(id.clone(), task);
    let _ = s
        .events
        .send(json!({"type":"task","action":"create","id":id,"agent_id":agent_id}).to_string());
}

// ===================== SOCKS handshakes (server side) =====================

async fn socks5_handshake(c: &mut TcpStream) -> Option<(String, u16)> {
    let mut h = [0u8; 2];
    c.read_exact(&mut h).await.ok()?;
    if h[0] != 5 {
        return None;
    }
    let mut methods = vec![0u8; h[1] as usize];
    c.read_exact(&mut methods).await.ok()?;
    c.write_all(&[5, 0]).await.ok()?; // no auth
    let mut req = [0u8; 4];
    c.read_exact(&mut req).await.ok()?;
    if req[0] != 5 || req[1] != 1 {
        return None;
    }
    let host = match req[3] {
        1 => {
            let mut ip = [0u8; 4];
            c.read_exact(&mut ip).await.ok()?;
            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        }
        3 => {
            let mut l = [0u8; 1];
            c.read_exact(&mut l).await.ok()?;
            let mut d = vec![0u8; l[0] as usize];
            c.read_exact(&mut d).await.ok()?;
            String::from_utf8_lossy(&d).to_string()
        }
        4 => {
            let mut ip = [0u8; 16];
            c.read_exact(&mut ip).await.ok()?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        _ => return None,
    };
    let mut pb = [0u8; 2];
    c.read_exact(&mut pb).await.ok()?;
    let port = u16::from_be_bytes(pb);
    // Success reply (BND.ADDR 0.0.0.0:0; the client does not use it).
    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
    Some((host, port))
}

async fn socks4_handshake(c: &mut TcpStream) -> Option<(String, u16)> {
    let mut h = [0u8; 8];
    c.read_exact(&mut h).await.ok()?;
    if h[0] != 4 || h[1] != 1 {
        return None;
    }
    let port = u16::from_be_bytes([h[2], h[3]]);
    let mut ip = [h[4], h[5], h[6], h[7]];
    // Read the user id.
    let mut b = [0u8; 1];
    loop {
        c.read_exact(&mut b).await.ok()?;
        if b[0] == 0 {
            break;
        }
    }
    // SOCKS4a: 0.0.0.x means a hostname follows.
    let host = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
        let mut name = Vec::new();
        loop {
            c.read_exact(&mut b).await.ok()?;
            if b[0] == 0 {
                break;
            }
            name.push(b[0]);
        }
        String::from_utf8_lossy(&name).to_string()
    } else {
        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    };
    let mut reply = vec![0u8, 0x5a];
    reply.extend_from_slice(&port.to_be_bytes());
    reply.extend_from_slice(&ip);
    c.write_all(&reply).await.ok()?;
    ip = [0; 4];
    let _ = ip;
    Some((host, port))
}

// ===================== relay =====================

async fn relay_core(
    st: SharedState,
    agent_id: String,
    stream_id: String,
    client: TcpStream,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let (mut rd, mut wr) = client.into_split();
    let writer = tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });
    let mut buf = vec![0u8; 8192];
    loop {
        match rd.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let cmd = format!("tunnel_data {} {}", stream_id, B64.encode(&buf[..n]));
                enqueue(&st, &agent_id, &cmd).await;
            }
        }
    }
    enqueue(&st, &agent_id, &format!("tunnel_close {}", stream_id)).await;
    writer.abort();
}

async fn relay(
    st: SharedState,
    agent_id: String,
    stream_id: String,
    client: TcpStream,
    streams: StreamMap,
) {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
    streams.lock().await.insert(stream_id.clone(), tx);
    relay_core(st, agent_id, stream_id.clone(), client, rx).await;
    streams.lock().await.remove(&stream_id);
}

async fn handle_client(
    st: SharedState,
    agent_id: String,
    kind: String,
    target: (String, u16),
    mut client: TcpStream,
    streams: StreamMap,
) {
    let target = match kind.as_str() {
        "socks5" => match socks5_handshake(&mut client).await {
            Some(t) => t,
            None => return,
        },
        "socks4" => match socks4_handshake(&mut client).await {
            Some(t) => t,
            None => return,
        },
        _ => target,
    };
    let stream_id = Uuid::new_v4().to_string();
    enqueue(
        &st,
        &agent_id,
        &format!("tunnel_open {} {} {}", stream_id, target.0, target.1),
    )
    .await;
    relay(st, agent_id, stream_id, client, streams).await;
}

// ===================== lifecycle =====================

pub async fn start_tunnel(st: SharedState, tunnel_id: &str) -> Result<u16, String> {
    let (kind, host, port, agent_id, t_host, t_port) = {
        let s = st.read().await;
        let t = s.tunnels.get(tunnel_id).ok_or("tunnel not found")?;
        let t_host = t.extra.get("t_host").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let t_port = t.extra.get("t_port").and_then(|v| v.as_i64()).unwrap_or(0) as u16;
        (t.tunnel_type.clone(), t.host.clone(), t.port, t.agent_id.clone(), t_host, t_port)
    };
    let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
    if kind == "rportfwd" {
        // The agent listens; the server only relays incoming streams.
        let cmd = format!("tunnel_listen {} {}", tunnel_id, port);
        enqueue(&st, &agent_id, &cmd).await;
        st.write().await.tunnel_runtime.insert(
            tunnel_id.to_string(),
            TunnelRuntime { abort: None, streams },
        );
        return Ok(port);
    }
    let listener = TcpListener::bind(format!("{}:{}", host, port))
        .await
        .map_err(|e| format!("cannot bind {}:{}: {}", host, port, e))?;
    let bound = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let streams2 = streams.clone();
    let st2 = st.clone();
    let handle = tokio::spawn(async move {
        loop {
            let (client, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => continue,
            };
            let st = st2.clone();
            let agent_id = agent_id.clone();
            let kind = kind.clone();
            let target = (t_host.clone(), t_port);
            let streams = streams2.clone();
            tokio::spawn(handle_client(st, agent_id, kind, target, client, streams));
        }
    });
    st.write().await.tunnel_runtime.insert(
        tunnel_id.to_string(),
        TunnelRuntime { abort: Some(handle.abort_handle()), streams },
    );
    Ok(bound)
}

pub async fn stop_tunnel(st: &SharedState, tunnel_id: &str) {
    if let Some(rt) = st.write().await.tunnel_runtime.remove(tunnel_id) {
        if let Some(a) = rt.abort {
            a.abort();
        }
        rt.streams.lock().await.clear();
    }
}

// ===================== agent event endpoint =====================

#[derive(Debug, Deserialize)]
pub struct TunnelEventReq {
    pub agent_id: String,
    pub stream_id: String,
    pub event: String,
    #[serde(default)]
    pub tunnel_id: String,
    #[serde(default)]
    pub data_b64: String,
}

/// POST /tunnel on the agent channel: data / close / incoming.
pub async fn agent_tunnel_event(
    State(ctx): State<crate::listeners::ListenerCtx>,
    headers: HeaderMap,
    Json(b): Json<TunnelEventReq>,
) -> Response {
    if !crate::listeners::check_key(&ctx, &headers) {
        return (axum::http::StatusCode::OK, Json(json!({"ok": false, "message": "bad agent key"})))
            .into_response();
    }
    match b.event.as_str() {
        "data" => {
            let bytes = match B64.decode(b.data_b64.as_bytes()) {
                Ok(v) => v,
                Err(_) => return Json(json!({"ok": false, "message": "bad base64"})).into_response(),
            };
            let maps: Vec<StreamMap> = {
                let s = ctx.st.read().await;
                s.tunnel_runtime.values().map(|r| r.streams.clone()).collect()
            };
            for m in maps {
                let mut g = m.lock().await;
                if let Some(tx) = g.get_mut(&b.stream_id) {
                    let _ = tx.send(bytes).await;
                    return Json(json!({"ok": true})).into_response();
                }
            }
            Json(json!({"ok": false, "message": "unknown stream"})).into_response()
        }
        "close" => {
            let maps: Vec<StreamMap> = {
                let s = ctx.st.read().await;
                s.tunnel_runtime.values().map(|r| r.streams.clone()).collect()
            };
            for m in maps {
                m.lock().await.remove(&b.stream_id);
            }
            Json(json!({"ok": true})).into_response()
        }
        "incoming" => {
            // Reverse port forward: the agent accepted a connection; connect
            // to the tunnel's target and relay the accepted stream.
            let target = {
                let s = ctx.st.read().await;
                s.tunnels.get(&b.tunnel_id).map(|t| {
                    (
                        t.extra.get("t_host").and_then(|v| v.as_str()).unwrap_or("127.0.0.1").to_string(),
                        t.extra.get("t_port").and_then(|v| v.as_i64()).unwrap_or(0) as u16,
                    )
                })
            };
            let streams = {
                let s = ctx.st.read().await;
                s.tunnel_runtime.get(&b.tunnel_id).map(|r| r.streams.clone())
            };
            let (t_host, t_port) = match target {
                Some(t) if !t_host_empty(&t.0) && t.1 != 0 => t,
                _ => return Json(json!({"ok": false, "message": "rportfwd target not configured"})).into_response(),
            };
            match TcpStream::connect((t_host.as_str(), t_port)).await {
                Ok(sock) => {
                    if let Some(streams) = streams {
                        let st = ctx.st.clone();
                        let agent_id = b.agent_id.clone();
                        let stream_id = b.stream_id.clone();
                        // Register the stream BEFORE spawning so the first
                        // data event cannot race ahead of the relay.
                        let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
                        streams.lock().await.insert(stream_id.clone(), tx);
                        tokio::spawn(relay_core(st, agent_id, stream_id, sock, rx));
                        Json(json!({"ok": true})).into_response()
                    } else {
                        Json(json!({"ok": false, "message": "tunnel not running"})).into_response()
                    }
                }
                Err(e) => Json(json!({"ok": false, "message": format!("connect {}:{}: {}", t_host, t_port, e)}))
                    .into_response(),
            }
        }
        _ => Json(json!({"ok": false, "message": "unknown event"})).into_response(),
    }
}

fn t_host_empty(h: &str) -> bool {
    h.is_empty()
}
