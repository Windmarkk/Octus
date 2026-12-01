#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(dead_code)]
use std::io::Write;
use std::sync::{Arc, Mutex};

use serde_json::Value;

/// `EventSink` için bellekte biriken yazıcı.
#[derive(Clone, Default)]
pub struct Buf(pub Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("kilit").extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buf {
    pub fn events(&self) -> Vec<Value> {
        parse_ndjson(&String::from_utf8(self.0.lock().expect("kilit").clone()).expect("utf8"))
    }
}

pub fn parse_ndjson(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("NDJSON değil: {l}: {e}")))
        .collect()
}

pub fn types(events: &[Value]) -> Vec<String> {
    events
        .iter()
        .map(|e| e["type"].as_str().unwrap_or("?").to_string())
        .collect()
}
