//! Read-only Linux host inventory. Call in the namespaces to be inventoried.
//! Each named section has its own coverage, timestamped observations and gaps.
//! An observed empty set and a source that could not be read are distinct.
#![cfg(target_os = "linux")]

mod firewalld;
mod hardware;
pub mod listeners;
mod network;
mod operating_system;
mod runtime;
mod services;
mod source;

use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub use runtime::Ownership;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[derive(Debug, Serialize)]
pub struct Observation<T> {
    pub source: String,
    pub captured_at_unix_ms: i64,
    pub value: T,
}

#[derive(Debug, Serialize)]
pub struct Gap {
    pub source: String,
    pub captured_at_unix_ms: i64,
    pub reason: String,
    pub errno: Option<i32>,
}

#[derive(Debug, Serialize, Default, PartialEq, Eq)]
pub enum Coverage {
    Full,
    Partial,
    #[default]
    None,
}

#[derive(Debug, Serialize, Default)]
pub struct Section {
    pub coverage: Coverage,
    pub records: Vec<Observation<Value>>,
    pub gaps: Vec<Gap>,
    pub omitted_records: usize,
    pub omitted_diagnostics: usize,
}
impl Section {
    fn success(&mut self) {
        self.coverage = if self.gaps.is_empty() {
            Coverage::Full
        } else {
            Coverage::Partial
        };
    }
    fn record(&mut self, source: &str, value: Value) {
        self.record_at(source, value, now());
    }
    fn record_at(&mut self, source: &str, value: Value, stamp: i64) {
        self.success();
        if self.records.len() >= 32_768 {
            self.omitted_records += 1;
            if self.omitted_records == 1 {
                self.gap(source, source::invalid("section record limit reached"));
            }
            return;
        }
        self.records.push(Observation {
            source: source.into(),
            captured_at_unix_ms: stamp,
            value,
        });
    }
    fn gap(&mut self, source: &str, error: io::Error) {
        if self.coverage == Coverage::Full {
            self.coverage = Coverage::Partial;
        }
        if self.gaps.len() >= 512 {
            self.omitted_diagnostics += 1;
            return;
        }
        self.gaps.push(Gap {
            source: source.into(),
            captured_at_unix_ms: now(),
            errno: error.raw_os_error(),
            reason: error.to_string(),
        });
    }
    fn get<T>(&mut self, source: &str, result: io::Result<T>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.gap(source, error);
                None
            }
        }
    }
    fn lines(
        &mut self,
        source: &str,
        text: &str,
        parse: impl Fn(&str) -> io::Result<Option<Value>>,
    ) {
        let mut bad = 0;
        let mut good = false;
        for line in text.lines() {
            match parse(line) {
                Ok(Some(v)) => {
                    self.record(source, v);
                    good = true;
                }
                Ok(None) => {}
                Err(_) => bad += 1,
            }
        }
        if bad == 0 || good {
            self.success();
        }
        if bad > 0 {
            self.gap(source, source::invalid(format!("{bad} malformed rows")));
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Inventory {
    pub schema_version: u16,
    pub captured_at_unix_ms: i64,
    pub sections: BTreeMap<String, Section>,
}
impl Inventory {
    fn section(&mut self, name: &str) -> &mut Section {
        self.sections.entry(name.into()).or_default()
    }
}

/// Leaves RPM ownership unknown until the caller supplies a complete file index.
pub fn collect() -> Inventory {
    collect_with_ownership(|_| Ownership::Unknown)
}

/// The resolver must return Unknown when its RPM ownership index is incomplete.
pub fn collect_with_ownership(owner: impl Fn(&Path) -> Ownership) -> Inventory {
    let mut report = Inventory {
        schema_version: 2,
        captured_at_unix_ms: now(),
        sections: BTreeMap::new(),
    };
    hardware::collect(&mut report);
    network::collect(&mut report);
    operating_system::collect(&mut report);
    services::collect(&mut report);
    runtime::collect(&mut report, &owner);
    report.section("listeners").gap(
        "rhel-proc::Snapshot",
        io::Error::other("process snapshot has not been attached"),
    );
    report
}

#[cfg(test)]
mod tests;
