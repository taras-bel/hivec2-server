// auth.rs — JWT HS256 compatible with Go HiveC2 server (jwt/v5).

use crate::state::SharedState;
use axum::{
    extract::Request,
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub username: String,
    pub version: String,
    pub exp: i64,
}

pub fn hex_sha256(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    let mut out = String::with_capacity(64);
    for b in h.finalize() { out.push_str(&format!("{:02x}", b)); }
    out
}

/// Create HS256 token with the given key (no state locks — safe in async context).
pub fn make_token(key: &[u8], username: &str, version: &str, hours: i64) -> String {
    let exp = chrono::Utc::now().timestamp() + hours * 3600;
    encode(
        &Header::new(Algorithm::HS256),
        &Claims { username: username.to_string(), version: version.to_string(), exp },
        &EncodingKey::from_secret(key),
    ).unwrap_or_default()
}

pub fn validate_token(key: &[u8], token: &str) -> Option<Claims> {
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(key),
        &Validation::new(Algorithm::HS256),
    ).ok().map(|d| d.claims)
}

/// Middleware: require `Authorization: Bearer <access token>`.
pub async fn auth_middleware(state: SharedState, req: Request, next: Next) -> Response {
    let token = req.headers().get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    let valid = if token.is_empty() { false } else {
        let st = state.read().await;
        validate_token(&st.access_key, token).is_some()
    };
    if !valid {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"message":"authorization token required","ok":false}))).into_response();
    }
    next.run(req).await
}

pub async fn username_from_headers(state: &SharedState, headers: &HeaderMap) -> Option<String> {
    let token = headers.get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))?;
    let st = state.read().await;
    validate_token(&st.access_key, token).map(|c| c.username)
}
