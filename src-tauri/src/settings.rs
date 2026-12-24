//! User settings, persisted as `settings.json` in the app data directory.
//!
//! The whole point of this module is the network contract: PD-EZ is offline
//! by default and the ONLY feature that may ever touch the network is the flag
//! below — off until the user turns it on. Every online action must pass
//! [`require`] first, so a feature can never quietly dial out.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// DigiCert's public RFC 3161 responder — free, unauthenticated, on both the
/// Adobe AATL and Windows trusted-root lists. Editable in Settings so the
/// user always knows (and can change) exactly what "Add trusted time" talks to.
pub const DEFAULT_TSA_URL: &str = "http://timestamp.digicert.com";

fn default_tsa_url() -> String {
    DEFAULT_TSA_URL.to_string()
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Settings {
    /// Allow ONE outbound call to an RFC 3161 timestamp authority when signing
    /// (upgrades a signature from B-B to B-T). Off by default.
    #[serde(default)]
    pub allow_trusted_timestamp: bool,
    /// Which timestamp authority "Add trusted time" contacts. User-editable —
    /// the network policy is every online action is named, never silent.
    #[serde(default = "default_tsa_url")]
    pub tsa_url: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            allow_trusted_timestamp: false,
            tsa_url: default_tsa_url(),
        }
    }
}

/// The features permitted to go online: one.
pub enum OnlineFeature {
    TrustedTimestamp,
}

impl OnlineFeature {
    fn label(&self) -> &'static str {
        match self {
            OnlineFeature::TrustedTimestamp => "Trusted timestamp",
        }
    }
}

fn file(dir: &Path) -> PathBuf {
    dir.join("settings.json")
}

pub fn load(dir: &Path) -> Settings {
    std::fs::read(file(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn save(dir: &Path, settings: &Settings) -> Result<Settings, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_vec_pretty(settings).map_err(|e| e.to_string())?;
    std::fs::write(file(dir), json).map_err(|e| e.to_string())?;
    Ok(settings.clone())
}

/// The gate every online action must pass. Returns `Err` — blocking the call —
/// unless the user has switched that feature on.
pub fn require(dir: &Path, feature: OnlineFeature) -> Result<(), String> {
    let s = load(dir);
    let allowed = match feature {
        OnlineFeature::TrustedTimestamp => s.allow_trusted_timestamp,
    };
    if allowed {
        Ok(())
    } else {
        Err(format!("{} is turned off — enable it in Settings to allow this one online step.", feature.label()))
    }
}
