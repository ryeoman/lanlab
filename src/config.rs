use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{LanlabError, Result};

/// Top-level LANLAB TOML configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Config {
    pub general: GeneralConfig,
    pub discovery: DiscoveryConfig,
    pub analyzer: AnalyzerConfig,
    pub shaping: ShapingConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct GeneralConfig {
    pub refresh_interval_seconds: u64,
    pub database_path: String,
    pub log_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DiscoveryConfig {
    pub enable_hostname_resolution: bool,
    pub enable_vendor_lookup: bool,
    pub stale_after_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AnalyzerConfig {
    pub default_capture_duration_seconds: u64,
    /// Payload capture is disabled by default for privacy and safety.
    pub capture_payloads: bool,
    pub max_buffered_packets: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ShapingConfig {
    pub default_mode: String,
    pub require_confirmation: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            refresh_interval_seconds: 5,
            database_path: "~/.config/lanlab/lanlab.db".to_string(),
            log_path: "~/.config/lanlab/lanlab.log".to_string(),
        }
    }
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            enable_hostname_resolution: true,
            enable_vendor_lookup: true,
            stale_after_seconds: 300,
        }
    }
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self {
            default_capture_duration_seconds: 30,
            capture_payloads: false,
            max_buffered_packets: 500,
        }
    }
}

impl Default for ShapingConfig {
    fn default() -> Self {
        Self {
            default_mode: "lab".to_string(),
            require_confirmation: true,
        }
    }
}

impl Config {
    /// Default configuration file path (`~/.config/lanlab/config.toml`).
    pub fn default_config_path() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config")
            .join("lanlab")
            .join("config.toml")
    }

    /// Expand a leading `~/` against the user's home directory.
    pub fn expand_tilde(raw: &str) -> PathBuf {
        if let Some(rest) = raw.strip_prefix("~/") {
            if let Some(home) = dirs::home_dir() {
                return home.join(rest);
            }
        } else if raw == "~" {
            if let Some(home) = dirs::home_dir() {
                return home;
            }
        }
        PathBuf::from(raw)
    }

    pub fn resolved_database_path(&self) -> PathBuf {
        Self::expand_tilde(&self.general.database_path)
    }

    pub fn resolved_log_path(&self) -> PathBuf {
        Self::expand_tilde(&self.general.log_path)
    }

    /// Parse and validate configuration from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(input)
            .map_err(|e| LanlabError::Config(format!("invalid TOML config: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load configuration from disk, returning defaults if the file does not exist.
    pub fn load_or_default(path: Option<&Path>) -> Result<Self> {
        let target = path
            .map(PathBuf::from)
            .unwrap_or_else(Self::default_config_path);
        if !target.exists() {
            let cfg = Self::default();
            cfg.validate()?;
            return Ok(cfg);
        }
        let raw = fs::read_to_string(&target)?;
        Self::from_toml_str(&raw)
    }

    /// Save configuration to disk as TOML, creating parent directories if needed.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let encoded = toml::to_string_pretty(self)
            .map_err(|e| LanlabError::Serialization(format!("TOML serialize error: {e}")))?;
        fs::write(path, encoded)?;
        Ok(())
    }

    /// Validate configuration invariants.
    pub fn validate(&self) -> Result<()> {
        if self.general.refresh_interval_seconds == 0 {
            return Err(LanlabError::Config(
                "general.refresh_interval_seconds must be >= 1".to_string(),
            ));
        }
        if self.analyzer.default_capture_duration_seconds == 0 {
            return Err(LanlabError::Config(
                "analyzer.default_capture_duration_seconds must be >= 1".to_string(),
            ));
        }
        if self.analyzer.max_buffered_packets == 0 {
            return Err(LanlabError::Config(
                "analyzer.max_buffered_packets must be >= 1".to_string(),
            ));
        }
        match self.shaping.default_mode.as_str() {
            "lab" | "gateway" | "router" => Ok(()),
            other => Err(LanlabError::Config(format!(
                "shaping.default_mode '{other}' must be one of: lab, gateway, router"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_toml() {
        let raw = r#"
[general]
refresh_interval_seconds = 5
database_path = "~/.config/lanlab/lanlab.db"

[discovery]
enable_hostname_resolution = true
enable_vendor_lookup = true

[analyzer]
default_capture_duration_seconds = 30
capture_payloads = false

[shaping]
default_mode = "lab"
require_confirmation = true
"#;
        let cfg = Config::from_toml_str(raw).expect("valid config");
        assert_eq!(cfg.general.refresh_interval_seconds, 5);
        assert!(!cfg.analyzer.capture_payloads);
        assert_eq!(cfg.shaping.default_mode, "lab");
    }

    #[test]
    fn rejects_invalid_mode_and_zero_interval() {
        let bad_mode = "[shaping]\ndefault_mode = \"magic\"\n";
        assert!(Config::from_toml_str(bad_mode).is_err());

        let zero_interval = "[general]\nrefresh_interval_seconds = 0\n";
        assert!(Config::from_toml_str(zero_interval).is_err());
    }
}
