//! M4 girdi ayrıştırma: `--endpoints ip:port` ve stdin'den `service_detected` / `port_result` NDJSON satırları.
//! Kapsam kilidi `ScopedIp` ayrıştırmasıyla otomatik uygulanır; tek ihlal tüm girdiyi reddeder.

use std::io::BufRead;
use std::str::FromStr;

use serde_json::Value;

use super::{Endpoint, TlsError};
use crate::error::CoreError;
use crate::scope::ScopedIp;

/// `192.168.1.10:443`
pub fn parse_endpoint(s: &str) -> Result<Endpoint, CoreError> {
    let (host, port) = s
        .trim()
        .rsplit_once(':')
        .ok_or_else(|| TlsError::InvalidEndpoint(s.to_string()))?;
    let port: u16 = port
        .parse()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| TlsError::InvalidEndpoint(s.to_string()))?;
    let ip = ScopedIp::from_str(host)?;
    Ok(Endpoint { ip, port })
}

/// NDJSON akışından TLS denetlenecek uç noktaları toplar:
/// - M3 `service_detected` (`service == "tls"` veya `probe == "tls"`)
/// - M2 `port_result` (`state == "open"` ve TCP)
///
/// Diğer olaylar sessizce atlanır.
pub fn read_stdin_endpoints(reader: impl BufRead) -> Result<Vec<Endpoint>, CoreError> {
    let mut out = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let n = i + 1;
        let v: Value = serde_json::from_str(&line)
            .map_err(|e| TlsError::InvalidInput(format!("satır {n}: {e}")))?;

        let take = match v["type"].as_str() {
            Some("service_detected") => v["service"] == "tls" || v["probe"] == "tls",
            Some("port_result") => {
                v["state"] == "open" && !v.get("proto").is_some_and(|p| p != "tcp")
            }
            _ => false,
        };
        if !take {
            continue;
        }

        let ip = v["ip"]
            .as_str()
            .ok_or_else(|| TlsError::InvalidInput(format!("satır {n}: ip yok")))?;
        let port = v["port"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0)
            .ok_or_else(|| TlsError::InvalidInput(format!("satır {n}: port geçersiz")))?;
        out.push(Endpoint {
            ip: ScopedIp::from_str(ip)?,
            port,
        });
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parsing() {
        let e = parse_endpoint("192.168.1.10:443").unwrap();
        assert_eq!((e.ip.to_string().as_str(), e.port), ("192.168.1.10", 443));
        for bad in ["192.168.1.10", "192.168.1.10:0", "192.168.1.10:70000", ":443"] {
            assert!(parse_endpoint(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn out_of_scope_endpoint_returns_scope_error() {
        for bad in ["8.8.8.8:443", "example.com:443"] {
            let err = parse_endpoint(bad).unwrap_err();
            assert_eq!(err.code(), "scope_violation", "{bad}");
            assert_eq!(err.exit_code(), 3);
        }
    }

    #[test]
    fn stdin_accepts_tls_service_detected_and_open_port_result() {
        let input = r#"{"type":"scan_started","module":"banner"}
{"type":"service_detected","ip":"10.0.0.1","port":443,"proto":"tcp","service":"tls","probe":"tls"}
{"type":"service_detected","ip":"10.0.0.1","port":22,"proto":"tcp","service":"ssh","probe":"passive"}
{"type":"port_result","ip":"10.0.0.2","port":8443,"proto":"tcp","state":"open"}
{"type":"port_result","ip":"10.0.0.2","port":80,"proto":"tcp","state":"closed"}
{"type":"scan_finished","module":"banner","status":"ok","duration_ms":10}
"#;
        let eps = read_stdin_endpoints(input.as_bytes()).unwrap();
        assert_eq!(eps.len(), 2);
        assert_eq!((eps[0].ip.to_string().as_str(), eps[0].port), ("10.0.0.1", 443));
        assert_eq!((eps[1].ip.to_string().as_str(), eps[1].port), ("10.0.0.2", 8443));
    }

    #[test]
    fn stdin_rejects_bad_json_and_out_of_scope() {
        assert!(read_stdin_endpoints("not json".as_bytes()).is_err());
        let out = r#"{"type":"service_detected","ip":"1.1.1.1","port":443,"service":"tls"}"#;
        assert_eq!(read_stdin_endpoints(out.as_bytes()).unwrap_err().exit_code(), 3);
    }
}
