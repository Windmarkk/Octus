//! Octus çekirdek ağ motoru.
//!
//! Katmanlar:
//! - [`scope`]: tip düzeyinde RFC 1918 kapsam kilidi (`ScopedIp`, `ScopedNet`)
//! - [`events`]: Python ile paylaşılan NDJSON olay sözleşmesi
//! - [`ratelimit`]: eşzamanlılık + paket/saniye sınırı
//! - [`error`]: ortak hata tipi ve sabit çıkış kodları
//! - [`discovery`]: M1 canlı host keşfi (ARP, ICMP, TCP-connect)
//! - [`portscan`]: M2 TCP-connect port taraması
//! - [`banner`]: M3 banner toplama ve servis tespiti
//! - [`tls`]: M4 TLS el sıkışması, sertifika ve eski protokol denetimi
//! - [`passive`]: M5 pasif ARP/DHCP izleme (ağa paket göndermez)

pub mod banner;
pub mod discovery;
pub mod error;
pub mod events;
pub mod passive;
pub mod portscan;
pub mod ratelimit;
pub mod scope;
pub mod tls;

pub use discovery::{DiscoveryError, Host};
pub use error::{exit, CoreError};
pub use events::{
    DiscoveryMethod, Event, EventSink, FinishStatus, Module, PassiveAlertKind, PortState,
    ProbeKind, Proto,
};
pub use ratelimit::{Limits, Throttle};
pub use scope::{ScopeError, ScopedIp, ScopedNet, ScopedTarget};
