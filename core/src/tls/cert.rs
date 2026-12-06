//! Saf Rust X.509 sertifika ayrıştırma ve güvenlik denetimi (`x509-parser`).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;
use x509_parser::public_key::PublicKey;

use super::TlsError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub san: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub expired: bool,
    pub self_signed: bool,
    pub sig_alg: String,
    pub weak_sig: bool,
    pub key_type: Option<String>,
    pub key_bits: Option<u32>,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// İmza algoritması OID'sini insan-okunur ada ve zayıflık bayrağına çevirir.
/// MD2, MD5 ve SHA-1 imzaları zayıf kabul edilir.
pub fn classify_sig_alg(oid: &str) -> (String, bool) {
    match oid {
        "1.2.840.113549.1.1.2" => ("md2WithRSAEncryption".into(), true),
        "1.2.840.113549.1.1.4" => ("md5WithRSAEncryption".into(), true),
        "1.2.840.113549.1.1.5" => ("sha1WithRSAEncryption".into(), true),
        "1.3.14.3.2.29" => ("sha1WithRSA".into(), true),
        "1.2.840.10040.4.3" => ("dsa-with-sha1".into(), true),
        "1.2.840.10045.4.1" => ("ecdsa-with-SHA1".into(), true),
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS".into(), false),
        "1.2.840.113549.1.1.11" => ("sha256WithRSAEncryption".into(), false),
        "1.2.840.113549.1.1.12" => ("sha384WithRSAEncryption".into(), false),
        "1.2.840.113549.1.1.13" => ("sha512WithRSAEncryption".into(), false),
        "1.2.840.10045.4.3.2" => ("ecdsa-with-SHA256".into(), false),
        "1.2.840.10045.4.3.3" => ("ecdsa-with-SHA384".into(), false),
        "1.2.840.10045.4.3.4" => ("ecdsa-with-SHA512".into(), false),
        "1.3.101.112" => ("Ed25519".into(), false),
        "1.3.101.113" => ("Ed448".into(), false),
        other => (other.to_string(), false),
    }
}

fn format_ip_bytes(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()),
        16 => {
            let arr: [u8; 16] = bytes.try_into().ok()?;
            Some(Ipv6Addr::from(arr).to_string())
        }
        _ => None,
    }
}

/// DER biçimindeki yaprak sertifikayı ayrıştırır.
pub fn parse_leaf(der: &[u8]) -> Result<CertInfo, TlsError> {
    parse_leaf_at(der, now_unix_secs())
}

pub(crate) fn parse_leaf_at(der: &[u8], now_secs: i64) -> Result<CertInfo, TlsError> {
    let (_, cert) = parse_x509_certificate(der)
        .map_err(|e| TlsError::CertParse(format!("X.509 ayrıştırılamadı: {e}")))?;

    let subj_str = cert.subject().to_string();
    let iss_str = cert.issuer().to_string();
    let subject = (!subj_str.is_empty()).then_some(subj_str);
    let issuer = (!iss_str.is_empty()).then_some(iss_str);
    let self_signed = cert.subject() == cert.issuer();

    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let expired = not_after < now_secs;

    let mut san = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => san.push((*dns).to_string()),
                GeneralName::IPAddress(bytes) => {
                    if let Some(ip) = format_ip_bytes(bytes) {
                        san.push(ip);
                    }
                }
                _ => {}
            }
        }
    }

    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let (sig_alg, weak_sig) = classify_sig_alg(&sig_oid);

    let spki = cert.public_key();
    let (key_type, key_bits) = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => (Some("RSA".to_string()), Some(rsa.key_size() as u32)),
        Ok(PublicKey::EC(ec)) => (Some("ECDSA".to_string()), Some(ec.key_size() as u32)),
        Ok(PublicKey::DSA(dsa)) => (Some("DSA".to_string()), Some((dsa.len() * 8) as u32)),
        _ => match spki.algorithm.algorithm.to_id_string().as_str() {
            "1.3.101.112" => (Some("Ed25519".to_string()), Some(256)),
            "1.3.101.113" => (Some("Ed448".to_string()), Some(448)),
            _ => (None, None),
        },
    };

    Ok(CertInfo {
        subject,
        issuer,
        san,
        not_before,
        not_after,
        expired,
        self_signed,
        sig_alg,
        weak_sig,
        key_type,
        key_bits,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn weak_signature_oids_are_flagged() {
        for oid in [
            "1.2.840.113549.1.1.2",
            "1.2.840.113549.1.1.4",
            "1.2.840.113549.1.1.5",
            "1.2.840.10045.4.1",
        ] {
            let (_, weak) = classify_sig_alg(oid);
            assert!(weak, "{oid} zayıf olmalı");
        }
        for oid in [
            "1.2.840.113549.1.1.11",
            "1.2.840.10045.4.3.2",
            "1.3.101.112",
        ] {
            let (_, weak) = classify_sig_alg(oid);
            assert!(!weak, "{oid} güçlü olmalı");
        }
    }

    #[test]
    fn parses_rcgen_self_signed_certificate() {
        let cert = rcgen::generate_simple_self_signed(vec![
            "octus.local".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        let info = parse_leaf(cert.cert.der()).unwrap();
        assert!(info.self_signed);
        assert!(!info.expired);
        assert!(!info.weak_sig);
        assert!(info.san.contains(&"octus.local".to_string()));
        assert!(info.san.contains(&"127.0.0.1".to_string()));
        assert_eq!(info.key_type.as_deref(), Some("ECDSA"));
        assert_eq!(info.key_bits, Some(256));
    }

    #[test]
    fn detects_expired_certificate_relative_to_timestamp() {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let info = parse_leaf_at(cert.cert.der(), i64::MAX / 2).unwrap();
        assert!(info.expired);
    }

    #[test]
    fn invalid_der_returns_error() {
        assert!(parse_leaf(b"not a cert").is_err());
    }
}
