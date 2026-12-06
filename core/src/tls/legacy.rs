//! Eski TLS sürümleri (TLS 1.0 ve TLS 1.1) için hafif ham ClientHello / ServerHello probu.
//!
//! `rustls` bilinçli olarak TLS 1.0/1.1 konuşmadığı için bu modül, OpenSSL C bağımlılığına
//! girmeden sunucunun kullanımdan kalkmış sürümleri kabul edip etmediğini tespit eder.

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::error::CoreError;
use crate::ratelimit::Throttle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyVersion {
    Tls10,
    Tls11,
}

impl LegacyVersion {
    pub fn wire(self) -> [u8; 2] {
        match self {
            Self::Tls10 => [0x03, 0x01],
            Self::Tls11 => [0x03, 0x02],
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tls10 => "TLSv1.0",
            Self::Tls11 => "TLSv1.1",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyHit {
    pub version: LegacyVersion,
    pub cipher: String,
}

/// Yaygın eski TLS 1.0/1.1 şifre takımlarını sunan minimal ClientHello (TLS 1.3 uzantısız).
pub fn client_hello(ver: LegacyVersion) -> Vec<u8> {
    let wire = ver.wire();
    let mut body = vec![wire[0], wire[1]];
    body.extend((0u8..32).map(|i| i.wrapping_mul(11).wrapping_add(3))); // client_random
    body.push(0); // session_id len = 0

    // Eski sunucuların yaygın desteklediği şifre takımları:
    let ciphers: &[u16] = &[
        0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
        0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
        0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
        0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
        0x000a, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
        0x0005, // TLS_RSA_WITH_RC4_128_SHA
    ];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression: null

    let mut hs = vec![0x01]; // HandshakeType::ClientHello
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);

    let mut rec = vec![0x16, 0x03, 0x01]; // ContentType::Handshake, TLS 1.0 record layer
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

pub fn cipher_name(id: u16) -> String {
    match id {
        0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".into(),
        0xc014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA".into(),
        0xc009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA".into(),
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA".into(),
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA".into(),
        0x000a => "TLS_RSA_WITH_3DES_EDE_CBC_SHA".into(),
        0x0005 => "TLS_RSA_WITH_RC4_128_SHA".into(),
        other => format!("0x{other:04x}"),
    }
}

/// TLS kayıt akışından `ServerHello` sürümünü ve seçilen şifre takımını ayrıştırır.
/// TLS Alert (`0x15`) veya geçersiz kayıtlar `None` döner.
pub fn parse_server_hello(data: &[u8]) -> Option<([u8; 2], u16)> {
    // Record header (5) + Handshake header (4) + version (2) + random (32) + sid_len (1) + cipher (2)
    if data.len() < 46 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if data.len() < 5 + rec_len || rec_len < 41 {
        return None;
    }
    let hs = &data[5..5 + rec_len];
    if hs[0] != 0x02 {
        return None; // ServerHello değil
    }
    let ver = [hs[4], hs[5]];
    let sid_len = usize::from(hs[38]);
    let cipher_off = 39 + sid_len;
    if hs.len() < cipher_off + 2 {
        return None;
    }
    let cipher_id = u16::from_be_bytes([hs[cipher_off], hs[cipher_off + 1]]);
    Some((ver, cipher_id))
}

async fn probe_one(
    addr: SocketAddr,
    ver: LegacyVersion,
    throttle: &Throttle,
) -> Result<Option<LegacyHit>, CoreError> {
    let _permit = throttle.acquire().await?;
    let limit = throttle.timeout();
    let Ok(Ok(mut stream)) = timeout(limit, TcpStream::connect(addr)).await else {
        return Ok(None);
    };
    let hello = client_hello(ver);
    if timeout(limit, stream.write_all(&hello)).await.is_err() {
        return Ok(None);
    }
    let mut buf = [0u8; 1024];
    let Ok(Ok(n)) = timeout(limit, stream.read(&mut buf)).await else {
        return Ok(None);
    };
    if let Some((srv_ver, cipher_id)) = parse_server_hello(&buf[..n]) {
        if srv_ver == ver.wire() {
            return Ok(Some(LegacyHit {
                version: ver,
                cipher: cipher_name(cipher_id),
            }));
        }
    }
    Ok(None)
}

/// Sunucunun TLS 1.0 ve TLS 1.1 kabul edip etmediğini yoklar.
pub async fn probe_deprecated(
    addr: SocketAddr,
    throttle: &Throttle,
) -> Result<Vec<LegacyHit>, CoreError> {
    let mut hits = Vec::new();
    for ver in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
        if let Some(hit) = probe_one(addr, ver, throttle).await? {
            hits.push(hit);
        }
    }
    Ok(hits)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn fake_server_hello(ver: [u8; 2], cipher: u16) -> Vec<u8> {
        let mut body = vec![ver[0], ver[1]];
        body.extend([0xaa; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0); // compression

        let mut hs = vec![0x02];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(body);

        let mut rec = vec![0x16, ver[0], ver[1]];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn client_hello_framing_is_valid() {
        for ver in [LegacyVersion::Tls10, LegacyVersion::Tls11] {
            let h = client_hello(ver);
            assert_eq!(&h[..3], &[0x16, 0x03, 0x01]);
            let rec_len = u16::from_be_bytes([h[3], h[4]]) as usize;
            assert_eq!(h.len(), 5 + rec_len);
            assert_eq!(h[5], 0x01);
            assert_eq!(&h[9..11], &ver.wire());
        }
    }

    #[test]
    fn server_hello_parses_version_and_cipher() {
        let pkt = fake_server_hello([0x03, 0x01], 0x002f);
        let parsed = parse_server_hello(&pkt).unwrap();
        assert_eq!(parsed, ([0x03, 0x01], 0x002f));
        assert_eq!(cipher_name(0x002f), "TLS_RSA_WITH_AES_128_CBC_SHA");
    }

    #[test]
    fn tls_alert_is_not_server_hello() {
        let alert = [0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46];
        assert!(parse_server_hello(&alert).is_none());
    }
}
