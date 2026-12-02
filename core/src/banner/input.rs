//! Girdi ayrıştırma: `--endpoints ip:port` ve stdin'den `port_result` NDJSON satırları.
//! Kapsam kilidi `ScopedIp` ayrıştırmasıyla otomatik uygulanır; tek ihlal tüm girdiyi reddeder.

use std::io::BufRead;
use std::str::FromStr;

use serde_json::Value;

use super::{BannerError, Endpoint};
use crate::error::CoreError;
use crate::scope::ScopedIp;

/// `192.168.1.10:22`
pub fn parse_endpoint(s: &str) -> Result<Endpoint, CoreError> {
    let (host, port) = s
        .trim()
        .rsplit_once(':')
        .ok_or_else(|| BannerError::InvalidEndpoint(s.to_string()))?;
    let port: u16 = port
        .parse()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| BannerError::InvalidEndpoint(s.to_string()))?;
    let ip = ScopedIp::from_str(host)?;
    Ok(Endpoint { ip, port })
}

/// NDJSON akışından açık TCP `port_result` satırlarını toplar; diğer olaylar atlanır.
pub fn read_port_results(reader: impl BufRead) -> Result<Vec<Endpoint>, CoreError> {
    let mut out = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let n = i + 1;
        let v: Value = serde_json::from_str(&line)
            .map_err(|e| BannerError::InvalidInput(format!("satır {n}: {e}")))?;
        if v["type"] != "port_result" || v["state"] != "open" {
            continue;
        }
        if v.get("proto").is_some_and(|p| p != "tcp") {
            continue;
        }
        let ip = v["ip"]
            .as_str()
            .ok_or_else(|| BannerError::InvalidInput(format!("satır {n}: ip yok")))?;
        let port = v["port"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0)
            .ok_or_else(|| BannerError::InvalidInput(format!("satır {n}: port geçersiz")))?;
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
        let e = parse_endpoint("192.168.1.10:22").unwrap();
        assert_eq!((e.ip.to_string().as_str(), e.port), ("192.168.1.10", 22));
        for bad in ["192.168.1.10", "192.168.1.10:0", "192.168.1.10:99999", "192.168.1.10:x", ":22"] {
            assert!(parse_endpoint(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn out_of_scope_and_hostnames_are_scope_errors() {
        for bad in ["8.8.8.8:53", "example.com:80"] {
            let err = parse_endpoint(bad).unwrap_err();
            assert_eq!(err.code(), "scope_violation", "{bad}");
            assert_eq!(err.exit_code(), 3);
        }
    }

    #[test]
    fn stdin_keeps_only_open_tcp_port_results() {
        let input = r#"{"type":"scan_started","module":"port_scan"}
{"type":"port_result","ip":"10.0.0.1","port":22,"proto":"tcp","state":"open"}
{"type":"port_result","ip":"10.0.0.1","port":23,"proto":"tcp","state":"filtered"}
{"type":"port_result","ip":"10.0.0.2","port":53,"proto":"udp","state":"open"}

{"type":"port_scan_summary","probes":3}
"#;
        let eps = read_port_results(input.as_bytes()).unwrap();
        assert_eq!(eps.len(), 1);
        assert_eq!((eps[0].ip.to_string().as_str(), eps[0].port), ("10.0.0.1", 22));
    }

    #[test]
    fn stdin_errors() {
        assert!(read_port_results("not json".as_bytes()).is_err());
        let no_ip = r#"{"type":"port_result","port":22,"state":"open"}"#;
        assert!(read_port_results(no_ip.as_bytes()).is_err());
        let bad_port = r#"{"type":"port_result","ip":"10.0.0.1","port":70000,"state":"open"}"#;
        assert!(read_port_results(bad_port.as_bytes()).is_err());
        let out = r#"{"type":"port_result","ip":"8.8.8.8","port":53,"state":"open"}"#;
        assert_eq!(read_port_results(out.as_bytes()).unwrap_err().exit_code(), 3);
    }
}
