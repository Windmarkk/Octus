//! Banner temizleme: sunucudan gelen veri güvenilmezdir.

/// Olaydaki banner için üst sınır (karakter).
pub const MAX_BANNER_CHARS: usize = 1024;

/// Yazdırılabilir ASCII ile `\r \n \t` korunur; diğer baytlar `.` olur.
pub fn sanitize(raw: &[u8]) -> String {
    raw.iter()
        .map(|&b| match b {
            0x20..=0x7e | b'\r' | b'\n' | b'\t' => b as char,
            _ => '.',
        })
        .collect()
}

/// Boşsa `None`; sondaki boşluklar atılır, `MAX_BANNER_CHARS` ile kırpılır.
pub fn banner_text(cleaned: &str) -> Option<String> {
    let t = cleaned.trim_end();
    if t.trim().is_empty() {
        return None;
    }
    Some(t.chars().take(MAX_BANNER_CHARS).collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn control_and_high_bytes_become_dots() {
        assert_eq!(sanitize(b"A\x00B\xffC\x1b[0m"), "A.B.C.[0m");
        assert_eq!(sanitize(b"x\r\ny\tz"), "x\r\ny\tz");
    }

    #[test]
    fn banner_is_trimmed_truncated_and_none_when_empty() {
        assert_eq!(banner_text("  \r\n"), None);
        assert_eq!(banner_text("SSH-2.0-x\r\n").as_deref(), Some("SSH-2.0-x"));
        let long = "a".repeat(5000);
        assert_eq!(banner_text(&long).unwrap().chars().count(), MAX_BANNER_CHARS);
    }
}
