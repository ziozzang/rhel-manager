//! Optional operator web session login backed by HttpOnly SameSite=Strict cookies.
//! Disabled unless `RHEL_WEB_PASSWORD` (or `--web-password`) is explicitly configured.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::sha256::sha256_hex;

pub(super) const COOKIE_NAME: &str = "rhelmgr_session";
const SESSION_TTL_SECS: u64 = 12 * 3600;
const MAX_SESSIONS: usize = 128;

#[derive(Clone)]
pub(super) struct SessionInfo {
    pub username: String,
    pub expires_at: u64,
}

pub(super) struct WebAuth {
    username: String,
    password_hash: Option<String>,
    sessions: Mutex<HashMap<String, SessionInfo>>,
}

impl WebAuth {
    pub(super) fn new(username: &str, password: &str) -> Self {
        let trimmed_pass = password.trim();
        let trimmed_user = username.trim();
        let user = if trimmed_user.is_empty() {
            "admin".to_string()
        } else {
            trimmed_user.to_string()
        };
        let password_hash = (!trimmed_pass.is_empty()).then(|| sha256_hex(trimmed_pass.as_bytes()));
        Self {
            username: user,
            password_hash,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.password_hash.is_some()
    }

    pub(super) fn configured_username(&self) -> Option<&str> {
        self.enabled().then_some(self.username.as_str())
    }

    pub(super) fn login(
        &self,
        username: &str,
        password: &str,
    ) -> Result<(String, SessionInfo), &'static str> {
        let Some(expected) = self.password_hash.as_ref() else {
            return Err("web password login is not configured");
        };
        let user = username.trim();
        if !user.is_empty() && user != self.username {
            return Err("invalid credentials");
        }
        let supplied = sha256_hex(password.as_bytes());
        if !constant_time_eq(expected, &supplied) {
            return Err("invalid credentials");
        }
        let mut raw = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut raw))
            .map_err(|_| "session generator unavailable")?;
        let raw_token = raw.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let token_hash = sha256_hex(raw_token.as_bytes());
        let now = unix_now();
        let info = SessionInfo {
            username: self.username.clone(),
            expires_at: now.saturating_add(SESSION_TTL_SECS),
        };
        let mut guard = self.sessions.lock().unwrap();
        guard.retain(|_, s| s.expires_at > now);
        if guard.len() >= MAX_SESSIONS {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, s)| s.expires_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(token_hash, info.clone());
        Ok((raw_token, info))
    }

    pub(super) fn authenticate_cookie(&self, cookie_header: &str) -> Option<SessionInfo> {
        if !self.enabled() {
            return None;
        }
        let raw = extract_cookie(cookie_header, COOKIE_NAME)?;
        if raw.is_empty() {
            return None;
        }
        let token_hash = sha256_hex(raw.as_bytes());
        let now = unix_now();
        let mut guard = self.sessions.lock().unwrap();
        let valid = guard
            .get(&token_hash)
            .filter(|s| s.expires_at > now)
            .cloned();
        if valid.is_none() {
            guard.remove(&token_hash);
        }
        valid
    }

    pub(super) fn logout(&self, cookie_header: &str) {
        let Some(raw) = extract_cookie(cookie_header, COOKIE_NAME) else {
            return;
        };
        if raw.is_empty() {
            return;
        }
        let token_hash = sha256_hex(raw.as_bytes());
        self.sessions.lock().unwrap().remove(&token_hash);
    }
}

pub(super) fn session_cookie_header(token: &str, secure: bool) -> String {
    if secure {
        format!("{COOKIE_NAME}={token}; HttpOnly; Secure; SameSite=Strict; Path=/")
    } else {
        format!("{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/")
    }
}

pub(super) fn clear_cookie_header(secure: bool) -> String {
    if secure {
        format!("{COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0")
    } else {
        format!("{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    }
}

fn extract_cookie<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    for part in header.split(';') {
        let (k, v) = part.trim().split_once('=')?;
        if k.trim() == name {
            return Some(v.trim());
        }
    }
    None
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |diff, (x, y)| diff | std::hint::black_box(x ^ y))
        == 0
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
