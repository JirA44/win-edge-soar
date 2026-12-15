use std::collections::HashMap;
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ja4::sha256_hex;

pub struct AnonymizedSession {
    pub session_hash: String,
    pub request_count: usize,
    pub mean_interarrival_ms: f64,
    pub std_interarrival_ms: f64,
    pub bytes_total: u64,
}

pub struct PrivacyExporter {
    salt: String,
    output_path: String,
}

impl PrivacyExporter {
    pub fn new(output_path: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        let entropy = std::time::Instant::now().elapsed().as_nanos();
        let salt = format!("salt_{}_{}_{}", nanos, entropy, std::process::id());
        PrivacyExporter {
            salt,
            output_path: output_path.to_string(),
        }
    }

    pub fn anonymize_ip(&self, raw_ip: &str) -> String {
        let mut payload = String::with_capacity(self.salt.len() + raw_ip.len());
        payload.push_str(&self.salt);
        payload.push_str(raw_ip);
        sha256_hex(payload.as_bytes())[..16].to_string()
    }

    pub fn export(&self, record: &AnonymizedSession) {
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.output_path)
        {
            let line = format!(
                "{{\"session_hash\":\"{}\",\"request_count\":{},\"mean_interarrival_ms\":{:.3},\"std_interarrival_ms\":{:.3},\"bytes_total\":{}}}",
                record.session_hash,
                record.request_count,
                record.mean_interarrival_ms,
                record.std_interarrival_ms,
                record.bytes_total
            );
            let _ = writeln!(file, "{}", line);
        }
    }
}

struct Accumulator {
    count: usize,
    timestamps: Vec<f64>,
    bytes: u64,
}

pub fn export_log(path: &str, output_path: &str) -> Result<usize, String> {
    let file = File::open(path).map_err(|error| format!("ouverture impossible: {}", error))?;
    let reader = BufReader::new(file);
    let exporter = PrivacyExporter::new(output_path);
    let mut sessions: HashMap<String, Accumulator> = HashMap::new();

    for line in reader.lines() {
        let line = match line {
            Ok(value) => value,
            Err(_) => continue,
        };
        let mut parts = line.split_whitespace();
        let ip = match parts.next() {
            Some(value) => value.to_string(),
            None => continue,
        };
        let mut timestamp = 0.0f64;
        let mut bytes = 0u64;
        for part in parts.by_ref() {
            if let Ok(value) = part.parse::<f64>() {
                if value > 1_000_000_000.0 && timestamp == 0.0 {
                    timestamp = value;
                    continue;
                }
            }
            if let Ok(value) = part.parse::<u64>() {
                if value > 100 && bytes == 0 {
                    bytes = value;
                }
            }
        }
        let entry = sessions.entry(ip).or_insert(Accumulator {
            count: 0,
            timestamps: Vec::new(),
            bytes: 0,
        });
        entry.count += 1;
        entry.bytes += bytes;
        if timestamp > 0.0 {
            entry.timestamps.push(timestamp);
        }
    }

    let mut exported = 0usize;
    for (ip, accumulator) in sessions {
        let mut intervals: Vec<f64> = accumulator
            .timestamps
            .windows(2)
            .map(|pair| (pair[1] - pair[0]) * 1000.0)
            .collect();
        intervals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let mean = if intervals.is_empty() {
            0.0
        } else {
            intervals.iter().sum::<f64>() / intervals.len() as f64
        };
        let variance = if intervals.is_empty() {
            0.0
        } else {
            intervals
                .iter()
                .map(|value| (value - mean) * (value - mean))
                .sum::<f64>()
                / intervals.len() as f64
        };
        exporter.export(&AnonymizedSession {
            session_hash: exporter.anonymize_ip(&ip),
            request_count: accumulator.count,
            mean_interarrival_ms: mean,
            std_interarrival_ms: variance.sqrt(),
            bytes_total: accumulator.bytes,
        });
        exported += 1;
    }
    Ok(exported)
}

pub fn default_output_path() -> String {
    env::var("SOAR_ANON_OUTPUT").unwrap_or_else(|_| "anonymized_sessions.jsonl".to_string())
}
