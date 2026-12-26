use thiserror::Error;

/// Unified error type for LANLAB.
#[derive(Debug, Error)]
pub enum LanlabError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("network error: {0}")]
    Network(String),

    #[error("packet capture error: {0}")]
    Capture(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("policy error: {0}")]
    Policy(String),

    #[error("unsupported operation: {0}")]
    Unsupported(String),

    #[error("serialization error: {0}")]
    Serialization(String),
}

pub type Result<T> = std::result::Result<T, LanlabError>;
