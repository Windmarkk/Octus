//! Port ifadesi ayrıştırıcı: `22,80,443`, `1-1024`, `top100` ve karışımları.

use super::PortScanError;

/// En yaygın TCP portları (yaklaşık 100 adet; sıralı ve tekrarsız).
pub const TOP_PORTS: &[u16] = &[
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
    144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101,
    5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080,
    8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
];

/// Tek taramada istenebilecek en fazla farklı port sayısı (tümü).
const MAX_PORT: u32 = 65_535;

fn bad(expr: &str, why: &str) -> PortScanError {
    PortScanError::InvalidPorts(format!("'{expr}': {why}"))
}

fn one(part: &str, whole: &str) -> Result<u16, PortScanError> {
    let n: u32 = part
        .trim()
        .parse()
        .map_err(|_| bad(whole, &format!("'{part}' sayı değil")))?;
    if (1..=MAX_PORT).contains(&n) {
        Ok(n as u16)
    } else {
        Err(bad(whole, &format!("{n} aralık dışı (1-65535)")))
    }
}

/// Sıralı, tekrarsız port listesi döner.
pub fn parse_ports(expr: &str) -> Result<Vec<u16>, PortScanError> {
    if expr.trim().is_empty() {
        return Err(bad(expr, "boş ifade"));
    }
    let mut out: Vec<u16> = Vec::new();
    for part in expr.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(bad(expr, "boş öğe"));
        }
        if part.eq_ignore_ascii_case("top100") {
            out.extend_from_slice(TOP_PORTS);
        } else if let Some((a, b)) = part.split_once('-') {
            let (lo, hi) = (one(a, expr)?, one(b, expr)?);
            if lo > hi {
                return Err(bad(expr, &format!("ters aralık {lo}-{hi}")));
            }
            out.extend(lo..=hi);
        } else {
            out.push(one(part, expr)?);
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn list_and_range_are_sorted_and_deduped() {
        assert_eq!(parse_ports("80,1-3,80, 2").unwrap(), vec![1, 2, 3, 80]);
    }

    #[test]
    fn single_and_full_range() {
        assert_eq!(parse_ports("443").unwrap(), vec![443]);
        assert_eq!(parse_ports("1-65535").unwrap().len(), 65_535);
    }

    #[test]
    fn top100_expands_and_merges() {
        let v = parse_ports("top100,9").unwrap();
        assert!(v.contains(&22) && v.contains(&443));
        assert!(v.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(parse_ports("TOP100").unwrap(), TOP_PORTS.to_vec());
    }

    #[test]
    fn top_ports_table_is_clean() {
        assert!(TOP_PORTS.windows(2).all(|w| w[0] < w[1]));
        assert!((90..=110).contains(&TOP_PORTS.len()));
    }

    #[test]
    fn rejects_bad_expressions() {
        for bad in ["", " ", "0", "65536", "a", "1-", "-5", "10-5", "80,,81", "1-2-3", "-1", "70000-70001"] {
            assert!(parse_ports(bad).is_err(), "{bad:?} reddedilmeli");
        }
    }
}
