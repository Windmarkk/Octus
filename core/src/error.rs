//! Ortak hata tipi ve sabit süreç çıkış kodları (Python orkestratörü ile sözleşme).

use thiserror::Error;

use crate::banner::BannerError;
use crate::discovery::DiscoveryError;
use crate::events::EventError;
use crate::passive::PassiveError;
use crate::portscan::PortScanError;
use crate::ratelimit::LimitError;
use crate::scope::ScopeError;
use crate::tls::TlsError;

/// Süreç çıkış kodları. `2` clap'in kullanım hatası kodudur ve ayrılmıştır.
pub mod exit {
    pub const OK: u8 = 0;
    pub const INTERNAL: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const SCOPE_VIOLATION: u8 = 3;
    pub const PERMISSION_DENIED: u8 = 4;
    pub const INTERRUPTED: u8 = 5;
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    Scope(#[from] ScopeError),
    #[error(transparent)]
    Limits(#[from] LimitError),
    #[error(transparent)]
    Events(#[from] EventError),
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    #[error(transparent)]
    PortScan(#[from] PortScanError),
    #[error(transparent)]
    Banner(#[from] BannerError),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error(transparent)]
    Passive(#[from] PassiveError),
    #[error("yetki yetersiz (CAP_NET_RAW veya root gerekli): {0}")]
    PermissionDenied(String),
    #[error("tarama kullanıcı tarafından kesildi")]
    Interrupted,
    #[error("G/Ç hatası: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON hatası: {0}")]
    Json(#[from] serde_json::Error),
    #[error("görev hatası: {0}")]
    Task(String),
}

impl CoreError {
    /// Olay akışındaki `error` olayında kullanılan makine-okunur kod.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Scope(_) => "scope_violation",
            Self::Limits(_) => "invalid_limits",
            Self::Events(_) => "event_output_failed",
            Self::Discovery(_) => "discovery_error",
            Self::PortScan(_) => "portscan_error",
            Self::Banner(_) => "banner_error",
            Self::Tls(_) => "tls_error",
            Self::Passive(_) => "passive_error",
            Self::PermissionDenied(_) => "permission_denied",
            Self::Interrupted => "interrupted",
            Self::Io(_) => "io_error",
            Self::Json(_) => "json_error",
            Self::Task(_) => "task_failed",
        }
    }

    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Scope(_) => exit::SCOPE_VIOLATION,
            Self::Limits(_)
            | Self::Discovery(_)
            | Self::PortScan(_)
            | Self::Banner(_)
            | Self::Tls(_)
            | Self::Passive(_) => exit::USAGE,
            Self::PermissionDenied(_) => exit::PERMISSION_DENIED,
            Self::Interrupted => exit::INTERRUPTED,
            Self::Events(_) | Self::Io(_) | Self::Json(_) | Self::Task(_) => exit::INTERNAL,
        }
    }
}
