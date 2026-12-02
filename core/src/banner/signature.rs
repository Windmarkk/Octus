//! İmza tablosu (`data/signatures.json`, binary'ye gömülü) ve ikili protokol tespiti.

use std::collections::BTreeMap;

use regex::Regex;
use serde::Deserialize;

use super::BannerError;
use crate::events::Confidence;

const EMBEDDED: &str = include_str!("../../data/signatures.json");

#[derive(Debug, Deserialize)]
struct RawSignature {
    service: String,
    product: Option<String>,
    pattern: String,
    #[serde(default)]
    example: String,
    confidence: String,
}

#[derive(Debug, Deserialize)]
struct RawFile {
    signatures: Vec<RawSignature>,
    port_hints: BTreeMap<String, String>,
}

struct Compiled {
    service: String,
    product: Option<String>,
    regex: Regex,
    confidence: Confidence,
    #[cfg_attr(not(test), allow(dead_code))]
    example: String,
}

/// Eşleşme sonucu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identified {
    pub service: String,
    pub product: Option<String>,
    pub version: Option<String>,
    pub confidence: Confidence,
}

pub struct Signatures {
    list: Vec<Compiled>,
    hints: BTreeMap<u16, String>,
}

fn confidence(s: &str) -> Result<Confidence, BannerError> {
    match s {
        "high" => Ok(Confidence::High),
        "medium" => Ok(Confidence::Medium),
        "low" => Ok(Confidence::Low),
        other => Err(BannerError::Signature(format!("bilinmeyen güven düzeyi '{other}'"))),
    }
}

impl Signatures {
    pub fn builtin() -> Result<Self, BannerError> {
        Self::load(EMBEDDED)
    }

    pub fn load(json: &str) -> Result<Self, BannerError> {
        let raw: RawFile =
            serde_json::from_str(json).map_err(|e| BannerError::Signature(e.to_string()))?;
        let mut list = Vec::with_capacity(raw.signatures.len());
        for s in raw.signatures {
            let regex = Regex::new(&s.pattern)
                .map_err(|e| BannerError::Signature(format!("'{}': {e}", s.pattern)))?;
            list.push(Compiled {
                service: s.service,
                product: s.product,
                regex,
                confidence: confidence(&s.confidence)?,
                example: s.example,
            });
        }
        let mut hints = BTreeMap::new();
        for (k, v) in raw.port_hints {
            let port: u16 = k
                .parse()
                .map_err(|_| BannerError::Signature(format!("geçersiz port ipucu '{k}'")))?;
            hints.insert(port, v);
        }
        Ok(Self { list, hints })
    }

    /// Port numarasından servis tahmini.
    pub fn port_hint(&self, port: u16) -> Option<&str> {
        self.hints.get(&port).map(String::as_str)
    }

    /// Ham bayt + temizlenmiş metin üzerinden servis tespiti (ikili kontroller önce).
    pub fn identify(&self, raw: &[u8], text: &str) -> Option<Identified> {
        if let Some(found) = identify_binary(raw) {
            return Some(found);
        }
        for sig in &self.list {
            if let Some(caps) = sig.regex.captures(text) {
                let version = caps
                    .get(1)
                    .map(|m| m.as_str().to_string())
                    .filter(|v| !v.is_empty());
                return Some(Identified {
                    service: sig.service.clone(),
                    product: sig.product.clone(),
                    version,
                    confidence: sig.confidence,
                });
            }
        }
        None
    }
}

/// `8.0.36-0ubuntu` ➜ `8.0.36`
fn leading_version(s: &str) -> Option<String> {
    let v: String = s.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let v = v.trim_matches('.').to_string();
    (!v.is_empty()).then_some(v)
}

/// Metin imzasıyla yakalanamayan ikili protokoller: MySQL el sıkışması, Telnet IAC.
pub fn identify_binary(raw: &[u8]) -> Option<Identified> {
    // MySQL: [uzunluk(3)] [seq=0] [protokol=0x0a] [sürüm\0] ...
    if raw.len() >= 7 && raw[3] == 0 && raw[4] == 0x0a {
        let end = raw[5..].iter().position(|&b| b == 0)?;
        let ver = String::from_utf8_lossy(&raw[5..5 + end]).into_owned();
        if ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            let maria = ver.contains("MariaDB");
            let stripped = ver.strip_prefix("5.5.5-").unwrap_or(&ver);
            return Some(Identified {
                service: "mysql".into(),
                product: Some(if maria { "MariaDB" } else { "MySQL" }.into()),
                version: leading_version(stripped),
                confidence: Confidence::High,
            });
        }
    }
    // Telnet: IAC (0xFF) + WILL/WONT/DO/DONT
    if raw.len() >= 2 && raw[0] == 0xff && (0xfb..=0xfe).contains(&raw[1]) {
        return Some(Identified {
            service: "telnet".into(),
            product: None,
            version: None,
            confidence: Confidence::Medium,
        });
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::banner::sanitize::sanitize;

    #[test]
    fn every_signature_compiles_and_matches_its_own_example() {
        let sigs = Signatures::builtin().unwrap();
        assert!(sigs.list.len() >= 20);
        for sig in &sigs.list {
            let text = sanitize(sig.example.as_bytes());
            let found = sigs
                .identify(sig.example.as_bytes(), &text)
                .unwrap_or_else(|| panic!("örnek eşleşmedi: {:?}", sig.example));
            assert_eq!(found.service, sig.service, "{:?}", sig.example);
            assert_eq!(found.product, sig.product, "{:?}", sig.example);
        }
    }

    #[test]
    fn versions_are_extracted() {
        let sigs = Signatures::builtin().unwrap();
        let id = |s: &str| sigs.identify(s.as_bytes(), s).unwrap();
        assert_eq!(id("SSH-2.0-OpenSSH_8.9p1 Ubuntu").version.as_deref(), Some("8.9p1"));
        assert_eq!(id("220 (vsFTPd 3.0.5)").version.as_deref(), Some("3.0.5"));
        assert_eq!(id("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n").version.as_deref(), Some("1.24.0"));
        assert_eq!(id("HTTP/1.1 200 OK\r\nserver: nginx\r\n\r\n").version, None);
        assert_eq!(id("SSH-2.0-weird").confidence, Confidence::Medium);
    }

    #[test]
    fn unknown_text_is_not_identified() {
        let sigs = Signatures::builtin().unwrap();
        assert!(sigs.identify(b"hello world", "hello world").is_none());
    }

    #[test]
    fn mysql_and_mariadb_handshakes() {
        let mut p = vec![0x4a, 0, 0, 0, 0x0a];
        p.extend_from_slice(b"8.0.36-0ubuntu0.22.04.1\0rest");
        let id = identify_binary(&p).unwrap();
        assert_eq!((id.service.as_str(), id.product.as_deref(), id.version.as_deref()), ("mysql", Some("MySQL"), Some("8.0.36")));

        let mut m = vec![0x4a, 0, 0, 0, 0x0a];
        m.extend_from_slice(b"5.5.5-10.6.12-MariaDB-0ubuntu\0");
        let id = identify_binary(&m).unwrap();
        assert_eq!(id.product.as_deref(), Some("MariaDB"));
        assert_eq!(id.version.as_deref(), Some("10.6.12"));
    }

    #[test]
    fn telnet_iac_and_garbage() {
        assert_eq!(identify_binary(&[0xff, 0xfd, 0x18]).unwrap().service, "telnet");
        assert!(identify_binary(&[0xff, 0x01]).is_none());
        assert!(identify_binary(&[1, 2, 3]).is_none());
    }

    #[test]
    fn port_hints() {
        let sigs = Signatures::builtin().unwrap();
        assert_eq!(sigs.port_hint(22), Some("ssh"));
        assert_eq!(sigs.port_hint(3306), Some("mysql"));
        assert_eq!(sigs.port_hint(40000), None);
    }

    #[test]
    fn invalid_signature_files_are_errors() {
        assert!(Signatures::load("not json").is_err());
        let bad = r#"{"signatures":[{"service":"x","product":null,"pattern":"(","confidence":"high"}],"port_hints":{}}"#;
        assert!(Signatures::load(bad).is_err());
        let bad = r#"{"signatures":[],"port_hints":{"abc":"x"}}"#;
        assert!(Signatures::load(bad).is_err());
    }
}
