//! Separated host operator metadata store (`web_host_operator_meta`) and
//! auto-collected hardware/DNF facts store (`web_agent_hardware_facts`).
//!
//! Critical invariant: periodic agent snapshots write ONLY to `web_agent_hardware_facts`
//! and NEVER overwrite operator-entered fields in `web_host_operator_meta`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rhel_core::model::AgentRecord;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};

use crate::audit::AuditLog;
use crate::web_store::open_control_web_connection;

pub const VALID_CRITICALITIES: &[&str] = &["prod", "stage", "dev", "lab"];

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct HostOperatorMeta {
    pub agent_id: String,
    pub owners: Vec<String>,
    pub description: String,
    pub tags: BTreeMap<String, String>,
    pub host_group: String,
    pub criticality: String,
    pub maintenance_window: String,
    pub location: String,
    pub notes: String,
    pub updated_by: String,
    pub updated_at: u64,
}

impl HostOperatorMeta {
    pub fn empty_for(agent_id: &str) -> Self {
        Self {
            agent_id: agent_id.to_string(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateHostOperatorMeta {
    #[serde(default, deserialize_with = "deserialize_opt_owners")]
    pub owners: Option<Vec<String>>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_tags")]
    pub tags: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub host_group: Option<String>,
    #[serde(default)]
    pub criticality: Option<String>,
    #[serde(default)]
    pub maintenance_window: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct HardwareSummary {
    pub cpu_cores: u32,
    pub mem_total_mib: u64,
    pub gpu_count: usize,
    pub gpu_models: Vec<String>,
    pub ib_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct AgentHardwareFactsRecord {
    pub agent_id: String,
    pub hardware_facts: Value,
    pub dnf_context: Value,
    pub hardware_summary: HardwareSummary,
    pub collected_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CsvImportResult {
    pub updated: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
}

pub struct HostMetaStore {
    db: Arc<Mutex<Connection>>,
}

impl HostMetaStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let db = open_control_web_connection(path)?;
        Self::open_with_connection(db)
    }

    pub fn new_in_memory() -> Result<Self, String> {
        Self::open(":memory:")
    }

    pub fn open_with_connection(db: Arc<Mutex<Connection>>) -> Result<Self, String> {
        Ok(Self { db })
    }

    /// Saves auto-collected hardware facts and DNF policy context for an agent.
    /// Writes strictly to `web_agent_hardware_facts` and never alters `web_host_operator_meta`.
    pub fn save_hardware_facts(
        &self,
        agent_id: &str,
        hardware_facts: &Value,
        dnf_context: &Value,
        collected_at: u64,
    ) -> Result<AgentHardwareFactsRecord, String> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err("agent_id is required".to_string());
        }
        let now = unix_now();
        let effective_collected = if collected_at > 0 { collected_at } else { now };
        let normalized_hw = if hardware_facts.is_object() {
            hardware_facts.clone()
        } else {
            json!({})
        };
        let normalized_dnf = if dnf_context.is_object() {
            dnf_context.clone()
        } else {
            json!({})
        };
        let summary = summarize_hardware_facts(&normalized_hw);

        let hw_json = serde_json::to_string(&normalized_hw)
            .map_err(|e| format!("serialize hardware_facts: {e}"))?;
        let dnf_json = serde_json::to_string(&normalized_dnf)
            .map_err(|e| format!("serialize dnf_context: {e}"))?;
        let summary_json = serde_json::to_string(&summary)
            .map_err(|e| format!("serialize hardware_summary: {e}"))?;

        let conn = self
            .db
            .lock()
            .map_err(|_| "host_meta db poisoned".to_string())?;
        conn.execute(
            "INSERT INTO web_agent_hardware_facts (
                agent_id, hardware_facts_json, dnf_context_json,
                hardware_summary_json, collected_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(agent_id) DO UPDATE SET
                hardware_facts_json = excluded.hardware_facts_json,
                dnf_context_json = excluded.dnf_context_json,
                hardware_summary_json = excluded.hardware_summary_json,
                collected_at = excluded.collected_at,
                updated_at = excluded.updated_at",
            params![
                agent_id,
                hw_json,
                dnf_json,
                summary_json,
                effective_collected as i64,
                now as i64,
            ],
        )
        .map_err(|e| format!("persist hardware_facts: {e}"))?;

        Ok(AgentHardwareFactsRecord {
            agent_id: agent_id.to_string(),
            hardware_facts: normalized_hw,
            dnf_context: normalized_dnf,
            hardware_summary: summary,
            collected_at: effective_collected,
            updated_at: now,
        })
    }

    pub fn get_hardware_facts(&self, agent_id: &str) -> Option<AgentHardwareFactsRecord> {
        let conn = self.db.lock().ok()?;
        conn.query_row(
            "SELECT agent_id, hardware_facts_json, dnf_context_json, hardware_summary_json,
                    collected_at, updated_at
             FROM web_agent_hardware_facts
             WHERE agent_id = ?1",
            [agent_id],
            |row| {
                let hw_raw: String = row.get(1)?;
                let dnf_raw: String = row.get(2)?;
                let sum_raw: String = row.get(3)?;
                let hardware_facts = serde_json::from_str(&hw_raw).unwrap_or_else(|_| json!({}));
                let dnf_context = serde_json::from_str(&dnf_raw).unwrap_or_else(|_| json!({}));
                let hardware_summary = serde_json::from_str(&sum_raw)
                    .unwrap_or_else(|_| summarize_hardware_facts(&hardware_facts));
                Ok(AgentHardwareFactsRecord {
                    agent_id: row.get(0)?,
                    hardware_facts,
                    dnf_context,
                    hardware_summary,
                    collected_at: row.get::<_, i64>(4)?.max(0) as u64,
                    updated_at: row.get::<_, i64>(5)?.max(0) as u64,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn list_hardware_summaries(&self) -> BTreeMap<String, HardwareSummary> {
        let mut out = BTreeMap::new();
        let Ok(conn) = self.db.lock() else {
            return out;
        };
        let Ok(mut stmt) =
            conn.prepare("SELECT agent_id, hardware_summary_json FROM web_agent_hardware_facts")
        else {
            return out;
        };
        let Ok(rows) = stmt.query_map([], |row| {
            let agent_id: String = row.get(0)?;
            let sum_raw: String = row.get(1)?;
            let summary: HardwareSummary = serde_json::from_str(&sum_raw).unwrap_or_default();
            Ok((agent_id, summary))
        }) else {
            return out;
        };
        for row in rows.flatten() {
            out.insert(row.0, row.1);
        }
        out
    }

    pub fn find_operator_meta(&self, agent_id: &str) -> Option<HostOperatorMeta> {
        let conn = self.db.lock().ok()?;
        conn.query_row(
            "SELECT agent_id, owners_json, description, tags_json, host_group,
                    criticality, maintenance_window, location, notes, updated_by, updated_at
             FROM web_host_operator_meta
             WHERE agent_id = ?1",
            [agent_id],
            decode_operator_meta_row,
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn get_operator_meta(&self, agent_id: &str) -> HostOperatorMeta {
        self.find_operator_meta(agent_id)
            .unwrap_or_else(|| HostOperatorMeta::empty_for(agent_id))
    }

    pub fn list_operator_meta(&self) -> BTreeMap<String, HostOperatorMeta> {
        let mut out = BTreeMap::new();
        let Ok(conn) = self.db.lock() else {
            return out;
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT agent_id, owners_json, description, tags_json, host_group,
                    criticality, maintenance_window, location, notes, updated_by, updated_at
             FROM web_host_operator_meta",
        ) else {
            return out;
        };
        let Ok(rows) = stmt.query_map([], decode_operator_meta_row) else {
            return out;
        };
        for row in rows.flatten() {
            out.insert(row.agent_id.clone(), row);
        }
        out
    }

    pub fn upsert_operator_meta(
        &self,
        audit: &AuditLog,
        agent_id: &str,
        target_label: &str,
        actor: &str,
        update: UpdateHostOperatorMeta,
    ) -> Result<HostOperatorMeta, String> {
        let now = unix_now();
        let clean_id = agent_id.trim();
        if clean_id.is_empty() {
            return Err("agent_id is required".to_string());
        }
        let updated = {
            let mut conn = self
                .db
                .lock()
                .map_err(|_| "host_meta db poisoned".to_string())?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin host_meta tx: {e}"))?;
            let existing = load_operator_meta_tx(&tx, clean_id)?
                .unwrap_or_else(|| HostOperatorMeta::empty_for(clean_id));
            let merged = apply_operator_meta_update(existing, update, actor, now)?;
            save_operator_meta_tx(&tx, &merged)?;
            tx.commit()
                .map_err(|e| format!("commit host_meta tx: {e}"))?;
            merged
        };

        let target = if target_label.trim().is_empty() {
            clean_id
        } else {
            target_label.trim()
        };
        audit.record(
            actor,
            "host.metadata.update",
            target,
            "ok",
            &format!(
                "agent_id={}, owners={}, group={}, criticality={}, tags={}",
                updated.agent_id,
                updated.owners.join(";"),
                updated.host_group,
                updated.criticality,
                format_tags_kv(&updated.tags)
            ),
        );
        Ok(updated)
    }

    pub fn import_csv(
        &self,
        audit: &AuditLog,
        actor: &str,
        csv_text: &str,
        known_agents: &BTreeSet<String>,
    ) -> Result<CsvImportResult, String> {
        let rows = parse_rfc4180_csv(csv_text)?;
        if rows.is_empty() {
            return Err("CSV input is empty".to_string());
        }
        let header: Vec<String> = rows[0]
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        let col_idx = |name: &str| header.iter().position(|h| h == name);
        let id_col = col_idx("agent_id").ok_or_else(|| "missing agent_id column".to_string())?;
        let owners_col = col_idx("owners");
        let desc_col = col_idx("description");
        let tags_col = col_idx("tags");
        let group_col = col_idx("host_group");
        let crit_col = col_idx("criticality");
        let maint_col = col_idx("maintenance_window");
        let loc_col = col_idx("location");
        let notes_col = col_idx("notes");

        let now = unix_now();
        let mut result = CsvImportResult::default();
        let mut conn = self
            .db
            .lock()
            .map_err(|_| "host_meta db poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin csv import tx: {e}"))?;

        for (i, row) in rows.iter().enumerate().skip(1) {
            let row_num = i + 1;
            if row.iter().all(|c| c.trim().is_empty()) {
                continue;
            }
            let agent_id = row.get(id_col).map(|s| s.trim()).unwrap_or("");
            if agent_id.is_empty() {
                result.skipped += 1;
                result.errors.push(format!("row {row_num}: empty agent_id"));
                continue;
            }
            if !known_agents.contains(agent_id) {
                result.skipped += 1;
                result
                    .errors
                    .push(format!("row {row_num}: unknown agent_id '{agent_id}'"));
                continue;
            }
            let cell = |idx: Option<usize>| -> Option<String> {
                idx.map(|c| row.get(c).map(|s| s.as_str()).unwrap_or("").to_string())
            };
            let update = UpdateHostOperatorMeta {
                owners: cell(owners_col).map(|s| parse_owners_str(&s)),
                description: cell(desc_col),
                tags: cell(tags_col).map(|s| parse_tags_str(&s)),
                host_group: cell(group_col),
                criticality: cell(crit_col),
                maintenance_window: cell(maint_col),
                location: cell(loc_col),
                notes: cell(notes_col),
            };
            let existing = load_operator_meta_tx(&tx, agent_id)?
                .unwrap_or_else(|| HostOperatorMeta::empty_for(agent_id));
            match apply_operator_meta_update(existing, update, actor, now) {
                Ok(merged) => {
                    save_operator_meta_tx(&tx, &merged)?;
                    result.updated += 1;
                }
                Err(err) => {
                    result.skipped += 1;
                    result
                        .errors
                        .push(format!("row {row_num} ({agent_id}): {err}"));
                }
            }
        }
        tx.commit()
            .map_err(|e| format!("commit csv import tx: {e}"))?;

        let status = if result.errors.is_empty() {
            "ok"
        } else {
            "partial"
        };
        audit.record(
            actor,
            "host.metadata.import_csv",
            "fleet",
            status,
            &format!(
                "updated={}, skipped={}, errors={}",
                result.updated,
                result.skipped,
                result.errors.len()
            ),
        );
        Ok(result)
    }

    pub fn remove_agent(&self, agent_id: &str) -> Result<(), String> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| "host_meta db poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin host_meta remove tx: {e}"))?;
        tx.execute(
            "DELETE FROM web_host_operator_meta WHERE agent_id = ?1",
            [agent_id],
        )
        .map_err(|e| format!("delete operator_meta: {e}"))?;
        tx.execute(
            "DELETE FROM web_agent_hardware_facts WHERE agent_id = ?1",
            [agent_id],
        )
        .map_err(|e| format!("delete hardware_facts: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit host_meta remove tx: {e}"))?;
        Ok(())
    }
}

pub fn summarize_hardware_facts(hw: &Value) -> HardwareSummary {
    let cpu_cores = hw
        .get("cpu")
        .and_then(|c| c.get("logical_cores"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let mem_total_mib = hw
        .get("memory")
        .and_then(|m| m.get("total_mib"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut gpu_models = Vec::new();
    let mut seen_models = BTreeSet::new();
    let smi_devices = hw
        .get("gpu")
        .and_then(|g| g.get("devices"))
        .and_then(Value::as_array);
    if let Some(arr) = smi_devices {
        for dev in arr {
            if let Some(name) = dev.get("name").and_then(Value::as_str) {
                let trimmed = name.trim();
                if !trimmed.is_empty() && seen_models.insert(trimmed.to_string()) {
                    gpu_models.push(trimmed.to_string());
                }
            }
        }
    }
    let smi_count = smi_devices.map(Vec::len).unwrap_or(0);
    let pci_count = hw
        .get("gpu")
        .and_then(|g| g.get("pci_devices"))
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let gpu_count = hw
        .get("gpu")
        .and_then(|g| g.get("gpu_count"))
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or_else(|| smi_count.max(pci_count));
    let ib_count = hw
        .get("infiniband")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);

    HardwareSummary {
        cpu_cores,
        mem_total_mib,
        gpu_count,
        gpu_models,
        ib_count,
    }
}

pub fn export_metadata_csv(
    agents: &[AgentRecord],
    metas: &BTreeMap<String, HostOperatorMeta>,
    hw_summaries: &BTreeMap<String, HardwareSummary>,
) -> String {
    let mut out = String::from(
        "agent_id,hostname,owners,description,tags,host_group,criticality,maintenance_window,location,notes,os_name,os_version,arch,kernel,cpu_cores,mem_total_mib,gpu_count,gpu_models,ib_count\r\n",
    );
    let mut sorted: Vec<&AgentRecord> = agents.iter().collect();
    sorted.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
    for agt in sorted {
        let meta = metas
            .get(&agt.agent_id)
            .cloned()
            .unwrap_or_else(|| HostOperatorMeta::empty_for(&agt.agent_id));
        let hw = hw_summaries.get(&agt.agent_id).cloned().unwrap_or_default();
        let owners_cell = meta.owners.join(";");
        let tags_cell = format_tags_kv(&meta.tags);
        let gpu_models_cell = hw.gpu_models.join(";");
        let cells = [
            agt.agent_id.as_str(),
            agt.hostname.as_str(),
            owners_cell.as_str(),
            meta.description.as_str(),
            tags_cell.as_str(),
            meta.host_group.as_str(),
            meta.criticality.as_str(),
            meta.maintenance_window.as_str(),
            meta.location.as_str(),
            meta.notes.as_str(),
            agt.os_name.as_str(),
            agt.os_version.as_str(),
            agt.arch.as_str(),
            agt.kernel.as_str(),
        ];
        for (idx, val) in cells.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_csv_field(&mut out, val);
        }
        let _ = write!(
            out,
            ",{},{},{},",
            hw.cpu_cores, hw.mem_total_mib, hw.gpu_count
        );
        push_csv_field(&mut out, &gpu_models_cell);
        let _ = write!(out, ",{}\r\n", hw.ib_count);
    }
    out
}

fn push_csv_field(buf: &mut String, val: &str) {
    if val.contains([',', '"', '\r', '\n']) {
        buf.push('"');
        for ch in val.chars() {
            if ch == '"' {
                buf.push_str("\"\"");
            } else {
                buf.push(ch);
            }
        }
        buf.push('"');
    } else {
        buf.push_str(val);
    }
}

/// Parses RFC-4180 CSV (supporting `\r\n`, `\n`, quoted fields, embedded commas/newlines, and `""`).
pub fn parse_rfc4180_csv(input: &str) -> Result<Vec<Vec<String>>, String> {
    let trimmed_bom = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut at_field_start = true;
    let mut chars = trimmed_bom.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
            continue;
        }
        match ch {
            '"' if at_field_start => {
                in_quotes = true;
                at_field_start = false;
            }
            ',' => {
                row.push(std::mem::take(&mut field));
                at_field_start = true;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
                at_field_start = true;
            }
            '\n' => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
                at_field_start = true;
            }
            other => {
                field.push(other);
                at_field_start = false;
            }
        }
    }
    if in_quotes {
        return Err("unterminated quoted field in CSV".to_string());
    }
    if !at_field_start || !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

fn format_tags_kv(tags: &BTreeMap<String, String>) -> String {
    tags.iter()
        .map(|(k, v)| {
            if v.is_empty() {
                k.clone()
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn parse_owners_str(raw: &str) -> Vec<String> {
    dedup_strings(
        raw.split([';', ','])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

fn parse_tags_str(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for item in raw.split([';', ',']) {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), v.trim().to_string());
            }
        } else {
            map.insert(t.to_string(), String::new());
        }
    }
    map
}

fn normalize_tags_map(raw: BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        let key = k.trim();
        if !key.is_empty() {
            out.insert(key.to_string(), v.trim().to_string());
        }
    }
    out
}

fn dedup_strings(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for raw in items {
        let t = raw.trim();
        if !t.is_empty() && !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    out
}

fn validate_criticality(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() || VALID_CRITICALITIES.contains(&norm.as_str()) {
        Ok(norm)
    } else {
        Err(format!(
            "invalid criticality '{}'; expected one of {:?}",
            raw.trim(),
            VALID_CRITICALITIES
        ))
    }
}

fn apply_operator_meta_update(
    mut current: HostOperatorMeta,
    update: UpdateHostOperatorMeta,
    actor: &str,
    now: u64,
) -> Result<HostOperatorMeta, String> {
    if let Some(owners) = update.owners {
        current.owners = dedup_strings(owners);
    }
    if let Some(description) = update.description {
        current.description = description.trim().to_string();
    }
    if let Some(tags) = update.tags {
        current.tags = normalize_tags_map(tags);
    }
    if let Some(host_group) = update.host_group {
        current.host_group = host_group.trim().to_string();
    }
    if let Some(criticality) = update.criticality {
        current.criticality = validate_criticality(&criticality)?;
    }
    if let Some(maintenance_window) = update.maintenance_window {
        current.maintenance_window = maintenance_window.trim().to_string();
    }
    if let Some(location) = update.location {
        current.location = location.trim().to_string();
    }
    if let Some(notes) = update.notes {
        current.notes = notes.trim().to_string();
    }
    current.updated_by = actor.trim().to_string();
    current.updated_at = now;
    Ok(current)
}

fn decode_operator_meta_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<HostOperatorMeta> {
    let owners_raw: String = row.get(1)?;
    let tags_raw: String = row.get(3)?;
    let owners: Vec<String> = serde_json::from_str(&owners_raw).unwrap_or_default();
    let tags = decode_tags_json(&tags_raw);
    Ok(HostOperatorMeta {
        agent_id: row.get(0)?,
        owners,
        description: row.get(2)?,
        tags,
        host_group: row.get(4)?,
        criticality: row.get(5)?,
        maintenance_window: row.get(6)?,
        location: row.get(7)?,
        notes: row.get(8)?,
        updated_by: row.get(9)?,
        updated_at: row.get::<_, i64>(10)?.max(0) as u64,
    })
}

fn decode_tags_json(raw: &str) -> BTreeMap<String, String> {
    if let Ok(map) = serde_json::from_str::<BTreeMap<String, String>>(raw) {
        return normalize_tags_map(map);
    }
    if let Ok(vec) = serde_json::from_str::<Vec<String>>(raw) {
        return parse_tags_str(&vec.join(";"));
    }
    BTreeMap::new()
}

fn load_operator_meta_tx(
    tx: &rusqlite::Transaction<'_>,
    agent_id: &str,
) -> Result<Option<HostOperatorMeta>, String> {
    tx.query_row(
        "SELECT agent_id, owners_json, description, tags_json, host_group,
                criticality, maintenance_window, location, notes, updated_by, updated_at
         FROM web_host_operator_meta
         WHERE agent_id = ?1",
        [agent_id],
        decode_operator_meta_row,
    )
    .optional()
    .map_err(|e| format!("load operator_meta {agent_id}: {e}"))
}

fn save_operator_meta_tx(
    tx: &rusqlite::Transaction<'_>,
    meta: &HostOperatorMeta,
) -> Result<(), String> {
    let owners_json =
        serde_json::to_string(&meta.owners).map_err(|e| format!("serialize owners: {e}"))?;
    let tags_json =
        serde_json::to_string(&meta.tags).map_err(|e| format!("serialize tags: {e}"))?;
    tx.execute(
        "INSERT INTO web_host_operator_meta (
            agent_id, owners_json, description, tags_json, host_group,
            criticality, maintenance_window, location, notes, updated_by, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(agent_id) DO UPDATE SET
            owners_json = excluded.owners_json,
            description = excluded.description,
            tags_json = excluded.tags_json,
            host_group = excluded.host_group,
            criticality = excluded.criticality,
            maintenance_window = excluded.maintenance_window,
            location = excluded.location,
            notes = excluded.notes,
            updated_by = excluded.updated_by,
            updated_at = excluded.updated_at",
        params![
            meta.agent_id,
            owners_json,
            meta.description,
            tags_json,
            meta.host_group,
            meta.criticality,
            meta.maintenance_window,
            meta.location,
            meta.notes,
            meta.updated_by,
            meta.updated_at as i64,
        ],
    )
    .map_err(|e| format!("persist operator_meta {}: {e}", meta.agent_id))?;
    Ok(())
}

fn deserialize_opt_owners<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OwnersVisitor;
    impl<'de> Visitor<'de> for OwnersVisitor {
        type Value = Option<Vec<String>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("null, string, or array of owner strings")
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(parse_owners_str(v)))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                out.push(item);
            }
            Ok(Some(dedup_strings(out)))
        }
    }
    deserializer.deserialize_any(OwnersVisitor)
}

fn deserialize_opt_tags<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, String>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct TagsVisitor;
    impl<'de> Visitor<'de> for TagsVisitor {
        type Value = Option<BTreeMap<String, String>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(
                "null, object map, array of key=value strings, or semicolon-delimited string",
            )
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(parse_tags_str(v)))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                items.push(item);
            }
            Ok(Some(parse_tags_str(&items.join(";"))))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((k, v)) = map.next_entry::<String, Value>()? {
                let val_str = match v {
                    Value::String(s) => s,
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                };
                let key = k.trim();
                if !key.is_empty() {
                    out.insert(key.to_string(), val_str.trim().to_string());
                }
            }
            Ok(Some(out))
        }
    }
    deserializer.deserialize_any(TagsVisitor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web_store::ControlWebBundle;
    use rhel_core::model::TargetMeta;

    #[test]
    fn snapshots_never_overwrite_operator_metadata_invariant() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("control-web.sqlite");
        let bundle = ControlWebBundle::open(&db_path).unwrap();
        let audit = AuditLog::open(tmp.path().join("audit.jsonl"));

        let (tok, _) = bundle
            .auth
            .create_enrollment_token_ext("gpu-wave", 3600, 1, "ops", "default-owner", vec![])
            .unwrap();
        let (agent, _) = bundle
            .auth
            .enroll_agent_full(
                &tok,
                "gpu-node01",
                "Red Hat Enterprise Linux",
                "9.4",
                "x86_64",
                "5.14.0-427.el9.x86_64",
                TargetMeta::default(),
                true,
                "default-owner",
                "systemd-system",
            )
            .unwrap();

        // Operator sets multi-owners, description, key=value tags, group, criticality, and maint window.
        let mut tags = BTreeMap::new();
        tags.insert("env".into(), "prod".into());
        tags.insert("cluster".into(), "ai-train".into());
        let saved_meta = bundle
            .host_meta
            .upsert_operator_meta(
                &audit,
                &agent.agent_id,
                &agent.hostname,
                "web:admin",
                UpdateHostOperatorMeta {
                    owners: Some(vec!["alice".into(), "bob".into()]),
                    description: Some("Primary H100 training node".into()),
                    tags: Some(tags.clone()),
                    host_group: Some("gpu-prod".into()),
                    criticality: Some("prod".into()),
                    maintenance_window: Some("Sun 02:00-05:00".into()),
                    location: Some("DC1-R04-U12".into()),
                    notes: Some("Do not reboot during checkpoints".into()),
                },
            )
            .unwrap();
        assert_eq!(saved_meta.owners, vec!["alice", "bob"]);
        assert_eq!(saved_meta.criticality, "prod");

        // Periodic agent snapshot updates hardware facts & DNF context (multiple times).
        let hw1 = json!({
            "cpu": {"model_name": "AMD EPYC 9654", "logical_cores": 192, "physical_sockets": 2},
            "memory": {"total_mib": 1048576, "available_mib": 900000},
            "gpu": {
                "gpu_count": 8,
                "driver_version": "550.90.07",
                "devices": [{"name": "NVIDIA H100 80GB HBM3", "memory_total_mib": 81559, "driver_version": "550.90.07", "uuid": "GPU-1"}]
            },
            "infiniband": [{"name": "mlx5_0", "ports": [{"port": "1", "state": "4: ACTIVE", "link_rate": "400 Gb/sec"}]}]
        });
        let dnf1 = json!({"releasever": "9.4", "installonly_limit": "3", "running_kernel": "5.14.0-427.el9.x86_64"});
        let hw_rec1 = bundle
            .host_meta
            .save_hardware_facts(&agent.agent_id, &hw1, &dnf1, 1700000100)
            .unwrap();
        assert_eq!(hw_rec1.hardware_summary.cpu_cores, 192);
        assert_eq!(hw_rec1.hardware_summary.gpu_count, 8);
        assert_eq!(hw_rec1.hardware_summary.ib_count, 1);

        // Second snapshot changes memory/kernel, must still NEVER touch operator metadata.
        let hw2 = json!({
            "cpu": {"model_name": "AMD EPYC 9654", "logical_cores": 192, "physical_sockets": 2},
            "memory": {"total_mib": 1048576, "available_mib": 512000},
            "gpu": {"gpu_count": 8, "devices": [{"name": "NVIDIA H100 80GB HBM3"}]},
            "infiniband": []
        });
        let dnf2 = json!({"releasever": "9.4", "installonly_limit": "5", "running_kernel": "5.14.0-503.el9.x86_64"});
        bundle
            .host_meta
            .save_hardware_facts(&agent.agent_id, &hw2, &dnf2, 1700000900)
            .unwrap();

        let after_meta = bundle.host_meta.get_operator_meta(&agent.agent_id);
        assert_eq!(after_meta, saved_meta);

        let after_hw = bundle
            .host_meta
            .get_hardware_facts(&agent.agent_id)
            .unwrap();
        assert_eq!(after_hw.dnf_context["installonly_limit"], "5");
        assert_eq!(after_hw.hardware_summary.ib_count, 0);

        let (chain_valid, count) = audit.verify_chain();
        assert!(chain_valid);
        assert_eq!(count, 1);
    }

    #[test]
    fn csv_roundtrip_and_bulk_import_preserve_hw_facts_and_audit() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = ControlWebBundle::open(tmp.path().join("control-web.sqlite")).unwrap();
        let audit = AuditLog::open(tmp.path().join("audit.jsonl"));

        let (tok, _) = bundle
            .auth
            .create_enrollment_token("wave", 3600, 5)
            .unwrap();
        let (agt1, _) = bundle
            .auth
            .enroll_agent(
                &tok,
                "node-01",
                "RHEL",
                "9.4",
                "x86_64",
                TargetMeta::default(),
            )
            .unwrap();
        let (agt2, _) = bundle
            .auth
            .enroll_agent(
                &tok,
                "node-02",
                "RHEL",
                "9.4",
                "x86_64",
                TargetMeta::default(),
            )
            .unwrap();

        let hw = json!({
            "cpu": {"logical_cores": 64},
            "memory": {"total_mib": 262144},
            "gpu": {"gpu_count": 2, "devices": [{"name": "NVIDIA A100"}]},
            "infiniband": [{"name": "mlx5_0", "ports": []}]
        });
        bundle
            .host_meta
            .save_hardware_facts(
                &agt1.agent_id,
                &hw,
                &json!({"releasever": "9.4"}),
                1700000000,
            )
            .unwrap();

        let csv_in = format!(
            "\u{feff}agent_id,owners,description,tags,host_group,criticality,maintenance_window,location,notes\r\n\
             {},\"alice;bob\",\"GPU, training \"\"primary\"\"\",env=prod;team=ml,gpu-cluster,prod,Sun 02:00-05:00,Seoul-DC1,\"Line 1\nLine 2\"\r\n\
             {},carol,Stage box,env=stage,app-stage,invalid_crit,Sat 01:00-02:00,Busan,note\r\n\
             missing-agent,dave,Nope,env=dev,grp,dev,Mon 00:00,Seoul,none\r\n",
            agt1.agent_id, agt2.agent_id
        );
        let known: BTreeSet<String> = [agt1.agent_id.clone(), agt2.agent_id.clone()]
            .into_iter()
            .collect();
        let import_res = bundle
            .host_meta
            .import_csv(&audit, "admin:ops", &csv_in, &known)
            .unwrap();
        assert_eq!(import_res.updated, 1);
        assert_eq!(import_res.skipped, 2);
        assert_eq!(import_res.errors.len(), 2);

        let m1 = bundle.host_meta.get_operator_meta(&agt1.agent_id);
        assert_eq!(m1.owners, vec!["alice", "bob"]);
        assert_eq!(m1.description, "GPU, training \"primary\"");
        assert_eq!(m1.tags.get("env").map(String::as_str), Some("prod"));
        assert_eq!(m1.tags.get("team").map(String::as_str), Some("ml"));
        assert_eq!(m1.host_group, "gpu-cluster");
        assert_eq!(m1.criticality, "prod");
        assert_eq!(m1.maintenance_window, "Sun 02:00-05:00");
        assert_eq!(m1.notes, "Line 1\nLine 2");

        // HW facts untouched!
        let hw_after = bundle.host_meta.get_hardware_facts(&agt1.agent_id).unwrap();
        assert_eq!(hw_after.hardware_summary.cpu_cores, 64);
        assert_eq!(hw_after.hardware_summary.gpu_count, 2);

        // Export CSV and re-import roundtrip.
        let exported = export_metadata_csv(
            &[agt1.clone(), agt2.clone()],
            &bundle.host_meta.list_operator_meta(),
            &bundle.host_meta.list_hardware_summaries(),
        );
        assert!(exported.contains("NVIDIA A100"));
        assert!(exported.contains("262144"));
        let roundtrip = bundle
            .host_meta
            .import_csv(&audit, "admin:ops", &exported, &known)
            .unwrap();
        assert_eq!(roundtrip.updated, 2);
        assert_eq!(roundtrip.skipped, 0);

        let (valid, count) = audit.verify_chain();
        assert!(valid);
        assert_eq!(count, 2);
    }
}
