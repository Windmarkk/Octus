//! Zararsız, standart problar. Zafiyet denemesi, kimlik doğrulama veya istismar yoktur.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::error::CoreError;
use crate::events::ProbeKind;
use crate::ratelimit::Throttle;

/// Bir uç noktadan okunacak en fazla bayt.
pub const MAX_READ: usize = 4096;
/// İlk veriden sonra eklenen parçalar için bekleme.
const FOLLOW_UP: Duration = Duration::from_millis(100);

/// TLS beklenen portlar: önce TLS probu denenir.
pub const TLS_PORTS: &[u16] = &[443, 465, 636, 989, 990, 993, 995, 5986, 8443, 9443];
/// HTTP beklenen portlar: önce HTTP probu denenir.
pub const HTTP_PORTS: &[u16] = &[80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000];

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Data(Vec<u8>),
    /// Bağlandı ama sunucu bir şey göndermedi.
    Silent,
    /// Bağlanılamadı.
    Unreachable,
}

/// Uç nokta için en fazla iki probluk sıra.
pub fn plan(port: u16) -> [ProbeKind; 2] {
    if TLS_PORTS.contains(&port) {
        [ProbeKind::Tls, ProbeKind::Passive]
    } else if HTTP_PORTS.contains(&port) {
        [ProbeKind::Http, ProbeKind::Passive]
    } else if port == 6379 {
        [ProbeKind::Redis, ProbeKind::Passive]
    } else {
        [ProbeKind::Passive, ProbeKind::Generic]
    }
}

/// Minimal TLS 1.2 ClientHello (uzantısız). Yalnızca sunucunun TLS konuşup konuşmadığını
/// anlamak içindir; ayrıntılı denetim M4'ün işidir.
pub fn client_hello() -> Vec<u8> {
    let mut body = vec![0x03, 0x03]; // client_version TLS 1.2
    body.extend((0u8..32).map(|i| i.wrapping_mul(7).wrapping_add(1))); // random
    body.push(0); // session_id uzunluğu
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2f, 0x00, 0x2f]); // 2 şifre takımı
    body.extend_from_slice(&[0x01, 0x00]); // sıkıştırma: yok

    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

/// Yanıt bir TLS kaydı (handshake veya alert) gibi mi başlıyor?
pub fn looks_like_tls(data: &[u8]) -> bool {
    data.len() >= 3 && matches!(data[0], 0x16 | 0x15) && data[1] == 0x03 && data[2] <= 0x04
}

fn payload(kind: ProbeKind, addr: SocketAddr) -> Option<Vec<u8>> {
    match kind {
        ProbeKind::Http => Some(
            format!(
                "HEAD / HTTP/1.0\r\nHost: {}\r\nUser-Agent: octus\r\nConnection: close\r\n\r\n",
                addr.ip()
            )
            .into_bytes(),
        ),
        ProbeKind::Redis => Some(b"PING\r\n".to_vec()),
        ProbeKind::Generic => Some(b"\r\n".to_vec()),
        ProbeKind::Tls => Some(client_hello()),
        ProbeKind::Passive | ProbeKind::PortHint => None,
    }
}

async fn read_some(stream: &mut TcpStream, first_wait: Duration) -> Vec<u8> {
    let mut buf = vec![0u8; MAX_READ];
    let mut out = Vec::new();
    match timeout(first_wait, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => out.extend_from_slice(&buf[..n]),
        _ => return out,
    }
    while out.len() < MAX_READ {
        let room = MAX_READ - out.len();
        match timeout(FOLLOW_UP, stream.read(&mut buf[..room])).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    out
}

/// Tek prob: izin al, bağlan, (varsa) gönder, oku.
pub async fn run(
    kind: ProbeKind,
    addr: SocketAddr,
    throttle: &Throttle,
    passive_wait: Duration,
) -> Result<Reply, CoreError> {
    let _permit = throttle.acquire().await?;
    let limit = throttle.timeout();
    let Ok(Ok(mut stream)) = timeout(limit, TcpStream::connect(addr)).await else {
        return Ok(Reply::Unreachable);
    };
    let wait = match payload(kind, addr) {
        Some(bytes) => {
            // Yazma hatası (karşı taraf kapattı) okumayı engellemez: banner yine gelmiş olabilir.
            let _ = timeout(limit, stream.write_all(&bytes)).await;
            limit
        }
        None => passive_wait.min(limit),
    };
    let data = read_some(&mut stream, wait).await;
    Ok(if data.is_empty() { Reply::Silent } else { Reply::Data(data) })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn plans_by_port() {
        assert_eq!(plan(443), [ProbeKind::Tls, ProbeKind::Passive]);
        assert_eq!(plan(8080), [ProbeKind::Http, ProbeKind::Passive]);
        assert_eq!(plan(6379), [ProbeKind::Redis, ProbeKind::Passive]);
        assert_eq!(plan(22), [ProbeKind::Passive, ProbeKind::Generic]);
    }

    #[test]
    fn client_hello_is_well_formed() {
        let h = client_hello();
        assert_eq!(&h[..3], &[0x16, 0x03, 0x01]);
        let rec_len = u16::from_be_bytes([h[3], h[4]]) as usize;
        assert_eq!(h.len(), 5 + rec_len);
        assert_eq!(h[5], 0x01); // ClientHello
        let hs_len = u32::from_be_bytes([0, h[6], h[7], h[8]]) as usize;
        assert_eq!(rec_len, 4 + hs_len);
    }

    #[test]
    fn tls_detection() {
        assert!(looks_like_tls(&[0x16, 0x03, 0x03, 0, 5]));
        assert!(looks_like_tls(&[0x15, 0x03, 0x01, 0, 2]));
        assert!(!looks_like_tls(&[0x16, 0x04, 0x03]));
        assert!(!looks_like_tls(b"SSH-2.0"));
        assert!(!looks_like_tls(&[0x16]));
    }

    #[test]
    fn http_probe_is_a_head_request() {
        let p = payload(ProbeKind::Http, "10.0.0.5:80".parse().unwrap()).unwrap();
        let s = String::from_utf8(p).unwrap();
        assert!(s.starts_with("HEAD / HTTP/1.0\r\nHost: 10.0.0.5\r\n"));
        assert!(s.ends_with("\r\n\r\n"));
        assert!(payload(ProbeKind::Passive, "10.0.0.5:80".parse().unwrap()).is_none());
    }
}
