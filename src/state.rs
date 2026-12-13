// state.rs — in-memory teamserver state (all managed objects).
// Extended with: WS client registry, typed OTP data, file storage, JSON persistence.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc, RwLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Operator { pub password: String }

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Agent {
    pub id: String,
    pub name: String,
    pub agent_type: String,
    pub username: String,
    pub computer: String,
    pub os: String,
    pub arch: String,
    pub status: String,
    pub mark: String,
    pub ip: String,
    pub listener: String,
    pub last_seen: DateTime<Utc>,
    pub extra: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Listener {
    pub id: String,
    pub name: String,
    pub listener_type: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub status: String,
    pub extra: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Task {
    pub id: String,
    pub agent_id: String,
    pub command: String,
    pub status: String,
    pub result: String,
    pub created: DateTime<Utc>,
    pub extra: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Credential {
    pub id: String,
    pub username: String,
    pub password: String,
    pub realm: String,
    pub cred_type: String,
    pub tag: String,
    pub storage: String,
    pub host: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Target {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub computer: String,
    pub domain: String,
    pub os: i64,
    pub os_desk: String,
    pub tag: String,
    pub info: String,
    pub alive: bool,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Tunnel {
    pub id: String,
    pub tunnel_type: String,
    pub agent_id: String,
    pub client: String,
    pub host: String,
    pub port: u16,
    pub status: String,
    pub info: String,
    pub extra: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Screenshot {
    pub id: String,
    pub agent_id: String,
    pub note: String,
    pub path: String,
    pub data_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Download {
    pub id: String,
    pub agent_id: String,
    pub name: String,
    pub size: u64,
    pub path: String,
    pub state: i64,
    pub date: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMsg {
    pub from: String,
    pub message: String,
    pub time: DateTime<Utc>,
}

// ---- OTP (one-time password) data, mirrors connector.ConnectOTPData / ChannelOTPData ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectOtpData {
    pub username: String,
    pub version: String,
    #[serde(default)] pub client_type: u8,
    #[serde(default)] pub console_team_mode: bool,
    #[serde(default)] pub subscriptions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelOtpData {
    pub username: String,
    pub channel_data: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OtpPayload {
    Connect(ConnectOtpData),
    Channel(ChannelOtpData),
    FileId(String), // "download" / "tmp_upload"
}

#[derive(Debug, Clone)]
pub struct OtpEntry {
    pub otp_type: String,
    pub payload: OtpPayload,
    pub expires: DateTime<Utc>,
}

// ---- Connected WebSocket client (operator console) ----

#[derive(Debug)]
pub struct ClientConn {
    pub username: String,
    pub version: String,
    pub client_type: u8,
    pub console_team_mode: bool,
    pub subscriptions: HashSet<String>,
    pub synced: bool,
    /// Outbound queue: the WS writer task forwards these to the socket.
    pub tx: mpsc::UnboundedSender<String>,
}

impl ClientConn {
    pub fn send(&self, packet: &str) {
        let _ = self.tx.send(packet.to_string());
    }
    pub fn is_subscribed(&self, cat: &str) -> bool {
        self.subscriptions.contains(cat)
    }
    pub fn subscribe(&mut self, cat: &str) {
        self.subscriptions.insert(cat.to_string());
    }
}

// ---- Sync categories (JSON variant of the original gob sync protocol) ----
pub const SYNC_EXTENDERS: &str = "extenders";
pub const SYNC_SCRIPTS: &str = "scripts";
pub const SYNC_LISTENERS: &str = "listeners";
pub const SYNC_AGENTS: &str = "agents";
pub const SYNC_AGENTS_ONLY_ACTIVE: &str = "agents_only_active";
pub const SYNC_AGENTS_INACTIVE: &str = "agents_inactive";
pub const SYNC_PIVOTS: &str = "pivots";
pub const SYNC_TASKS_HISTORY: &str = "tasks_history";
pub const SYNC_TASKS_MANAGER: &str = "tasks_manager";
pub const SYNC_TASKS_ONLY_JOBS: &str = "tasks_only_jobs";
pub const SYNC_CONSOLE_HISTORY: &str = "console_history";
pub const SYNC_CHAT_HISTORY: &str = "chat_history";
pub const SYNC_CHAT_REALTIME: &str = "chat_realtime";
pub const SYNC_DOWNLOADS_HISTORY: &str = "downloads_history";
pub const SYNC_DOWNLOADS_REALTIME: &str = "downloads_realtime";
pub const SYNC_SCREENSHOT_HISTORY: &str = "screenshot_history";
pub const SYNC_SCREENSHOT_REALTIME: &str = "screenshot_realtime";
pub const SYNC_CREDENTIALS_HISTORY: &str = "credentials_history";
pub const SYNC_CREDENTIALS_REALTIME: &str = "credentials_realtime";
pub const SYNC_TARGETS_HISTORY: &str = "targets_history";
pub const SYNC_TARGETS_REALTIME: &str = "targets_realtime";
pub const SYNC_TUNNELS: &str = "tunnels";
pub const SYNC_NOTIFICATIONS: &str = "notifications";

/// Runtime handle of a bound listener socket (not persisted).
#[derive(Debug, Clone)]
pub struct ListenerRuntime {
    /// Aborts the axum server task when the listener is stopped.
    pub abort: tokio::task::AbortHandle,
    /// When set, agent endpoints answer 503 (listener paused).
    pub paused: Arc<AtomicBool>,
    pub host: String,
    pub port: u16,
}

/// Runtime handle of a started tunnel (not persisted).
#[derive(Debug, Clone)]
pub struct TunnelRuntime {
    pub abort: Option<tokio::task::AbortHandle>,
    /// stream_id -> sender feeding the server-side socket writer.
    pub streams: Arc<tokio::sync::Mutex<HashMap<String, mpsc::Sender<Vec<u8>>>>>,
}

#[derive(Debug)]
pub struct AppState {
    pub operators: HashMap<String, Operator>,
    pub agents: HashMap<String, Agent>,
    pub listeners: HashMap<String, Listener>,
    /// Live listener sockets keyed by listener id.
    pub listener_runtime: HashMap<String, ListenerRuntime>,
    /// Live tunnel relays keyed by tunnel id.
    pub tunnel_runtime: HashMap<String, TunnelRuntime>,
    pub tasks: HashMap<String, Task>,
    pub creds: HashMap<String, Credential>,
    pub targets: HashMap<String, Target>,
    pub tunnels: HashMap<String, Tunnel>,
    pub screenshots: HashMap<String, Screenshot>,
    pub downloads: HashMap<String, Download>,
    pub chat: Vec<ChatMsg>,
    pub otps: HashMap<String, OtpEntry>,
    pub clients: HashMap<String, ClientConn>, // keyed by username
    /// file_id -> raw bytes (tmp uploads + agent downloads content)
    pub files: HashMap<String, Vec<u8>>,
    /// file_id -> original filename
    pub file_names: HashMap<String, String>,
    pub access_key: Vec<u8>,
    pub refresh_key: Vec<u8>,
    pub access_hours: i64,
    pub refresh_hours: i64,
    pub endpoint: String,
    pub events: broadcast::Sender<String>,
    /// path to JSON persistence file (empty = disabled)
    pub persist_path: String,
    /// failed login counters and lock deadlines (username -> (fails, until))
    pub login_failures: HashMap<String, (u32, std::time::Instant)>,
    pub max_login_attempts: u32,
    pub lockout_seconds: u64,
}

/// Serializable snapshot of persistent state (no keys, sockets, OTPs).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistedState {
    pub operators: HashMap<String, Operator>,
    pub agents: HashMap<String, Agent>,
    pub listeners: HashMap<String, Listener>,
    pub tasks: HashMap<String, Task>,
    pub creds: HashMap<String, Credential>,
    pub targets: HashMap<String, Target>,
    pub tunnels: HashMap<String, Tunnel>,
    pub screenshots: HashMap<String, Screenshot>,
    pub downloads: HashMap<String, Download>,
    pub chat: Vec<ChatMsg>,
    #[serde(default)]
    pub files: HashMap<String, Vec<u8>>,
    #[serde(default)]
    pub file_names: HashMap<String, String>,
}

impl AppState {
    pub fn snapshot(&self) -> PersistedState {
        PersistedState {
            operators: self.operators.clone(),
            agents: self.agents.clone(),
            listeners: self.listeners.clone(),
            tasks: self.tasks.clone(),
            creds: self.creds.clone(),
            targets: self.targets.clone(),
            tunnels: self.tunnels.clone(),
            screenshots: self.screenshots.clone(),
            downloads: self.downloads.clone(),
            chat: self.chat.clone(),
            files: self.files.clone(),
            file_names: self.file_names.clone(),
        }
    }

    pub fn restore(&mut self, p: PersistedState) {
        // Operators from --db must not wipe the CLI-configured ones: merge,
        // keeping the CLI entries (they are the ones just hashed from flags).
        for (u, o) in p.operators {
            self.operators.entry(u).or_insert(o);
        }
        self.agents = p.agents;
        self.listeners = p.listeners;
        self.tasks = p.tasks;
        self.creds = p.creds;
        self.targets = p.targets;
        self.tunnels = p.tunnels;
        self.screenshots = p.screenshots;
        self.downloads = p.downloads;
        self.chat = p.chat;
        self.files = p.files;
        self.file_names = p.file_names;
    }
}

pub type SharedState = Arc<RwLock<AppState>>;
