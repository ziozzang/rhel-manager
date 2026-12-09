//! 운영자가 웹 화면에서 거는 Sec-DB 유지보수 작업(전체 만들기 · 증분 갱신 · 내보내기 수집).
//!
//! 공개 자료를 내려받는 `rhel-secdb` CLI 작업은 수십 분 걸릴 수 있어 HTTP 요청 안에서
//! 실행하지 않는다. `POST /api/v1/secdb/jobs`는 요청의 값을 검사한 뒤 직렬 작업 큐에
//! 올리고, 화면은 `GET /api/v1/secdb/jobs`로 진행 상태를 주기적으로 받아 보여 준다.
//! 작업 상태는 작업 폴더의 `job.json`과 `runner.log`에 남아 서버를 다시 시작해도
//! 무슨 일이 있었는지 조회할 수 있다. 빌더 실행 파일은 서버와 같은 폴더의 `rhel-secdb`,
//! `RHEL_SECDB_BUILDER_BIN` 환경변수, 또는 PATH에서 찾는다.
use super::*;
use std::collections::VecDeque;
use std::io::Seek;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Weak;
use std::time::Duration;

/// 화면 표지에 실어 주는 로그 꼬리 줄 수.
const TAIL_LINES: usize = 40;
/// 메모리에 남는 로그 꼬리 최대 줄 수.
const MAX_TAIL_LINES: usize = 1000;
/// 작업 기록이 메모리에 남는 최대 개수. 파일은 작업 폴더에 계속 남는다.
const MAX_HISTORY: usize = 200;
/// 로그 조회 API가 한 번에 돌려주는 최대 바이트.
const MAX_LOG_WIRE_BYTES: u64 = 1024 * 1024;
/// 증분 갱신으로 복사할 수 있는 원본 데이터베이스 크기 상한.
const MAX_SYNC_DB_BYTES: u64 = 8 * 1024 * 1024 * 1024;

const KINDS: [&str; 3] = ["build_all", "sync", "collect"];
const FEEDS: [&str; 10] = [
    "csaf-vex-changes",
    "csaf-advisories-changes",
    "csaf-vex",
    "nvd",
    "ghsa",
    "kev",
    "epss",
    "osv",
    "rust-sec",
    "go-vuln-db",
];
const ARCHES: [&str; 4] = ["x86_64", "aarch64", "ppc64le", "s390x"];

struct Ticket {
    shared: Arc<JobShared>,
    /// 완료 기록을 감사 로그에 남기기 위한 약한 상태 참조. 순환 참조를 피한다.
    state: Weak<AppState>,
}

pub(super) struct SecDbJobRunner {
    builder_bin: PathBuf,
    work_dir: PathBuf,
    jobs: RwLock<Vec<Arc<JobShared>>>,
    next_seq: AtomicU64,
    tx: mpsc::Sender<Ticket>,
}

struct JobShared {
    record: RwLock<JobRecord>,
    tail: RwLock<VecDeque<String>>,
    cancel_requested: AtomicBool,
}

#[derive(Clone)]
struct JobRecord {
    job_id: String,
    kind: String,
    params: JobParams,
    command: Vec<String>,
    status: String,
    created_at: u64,
    started_at: u64,
    finished_at: u64,
    exit_code: Option<i32>,
    error: String,
    artifacts: Vec<(String, u64)>,
    created_by: String,
    /// 증분 갱신 작업이 시작 전에 작업 폴더로 복사할 원본 경로.
    sync_source: String,
}

#[derive(Clone, Default)]
struct JobParams {
    rhel_versions: Vec<u8>,
    include_eus: bool,
    arch: String,
    db_source: String,
    since: String,
    feed: String,
    feed_cve: String,
    feed_since: String,
    feed_until: String,
    feed_date: String,
    feed_ecosystem: String,
    timeout_seconds: u64,
    auto_activate: bool,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 빌더 실행 파일을 찾는 순서: 환경변수 → 실행 파일과 같은 폴더 → PATH.
pub(super) fn resolve_builder_bin() -> PathBuf {
    if let Some(path) = env::var_os("RHEL_SECDB_BUILDER_BIN") {
        return PathBuf::from(path);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("rhel-secdb");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rhel-secdb");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from("rhel-secdb")
}

impl JobParams {
    fn to_json(&self) -> JsonValue {
        obj(vec![
            (
                "rhel_versions",
                JsonValue::Array(
                    self.rhel_versions
                        .iter()
                        .map(|v| JsonValue::Number(*v as f64))
                        .collect(),
                ),
            ),
            ("include_eus", JsonValue::Bool(self.include_eus)),
            ("arch", JsonValue::String(self.arch.clone())),
            ("db_source", JsonValue::String(self.db_source.clone())),
            ("since", JsonValue::String(self.since.clone())),
            ("feed", JsonValue::String(self.feed.clone())),
            ("feed_cve", JsonValue::String(self.feed_cve.clone())),
            ("feed_since", JsonValue::String(self.feed_since.clone())),
            ("feed_until", JsonValue::String(self.feed_until.clone())),
            ("feed_date", JsonValue::String(self.feed_date.clone())),
            (
                "feed_ecosystem",
                JsonValue::String(self.feed_ecosystem.clone()),
            ),
            (
                "timeout_seconds",
                JsonValue::Number(self.timeout_seconds as f64),
            ),
            ("auto_activate", JsonValue::Bool(self.auto_activate)),
        ])
    }

    fn from_json(v: &JsonValue) -> Self {
        let numbers = |key: &str| -> Vec<u8> {
            v.get(key)
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_f64())
                        .filter(|n| n.fract() == 0.0 && *n >= 0.0 && *n <= 255.0)
                        .map(|n| n as u8)
                        .collect()
                })
                .unwrap_or_default()
        };
        Self {
            rhel_versions: numbers("rhel_versions"),
            include_eus: v.get_bool("include_eus"),
            arch: v.get_str("arch"),
            db_source: v.get_str("db_source"),
            since: v.get_str("since"),
            feed: v.get_str("feed"),
            feed_cve: v.get_str("feed_cve"),
            feed_since: v.get_str("feed_since"),
            feed_until: v.get_str("feed_until"),
            feed_date: v.get_str("feed_date"),
            feed_ecosystem: v.get_str("feed_ecosystem"),
            timeout_seconds: v.get_f64("timeout_seconds") as u64,
            auto_activate: v.get_bool("auto_activate"),
        }
    }
}

impl JobRecord {
    fn to_json(&self, tail: Option<&VecDeque<String>>, cancel_requested: bool) -> JsonValue {
        let mut entries = vec![
            ("job_id", JsonValue::String(self.job_id.clone())),
            ("kind", JsonValue::String(self.kind.clone())),
            ("status", JsonValue::String(self.status.clone())),
            ("cancel_requested", JsonValue::Bool(cancel_requested)),
            ("created_at", JsonValue::Number(self.created_at as f64)),
            ("started_at", JsonValue::Number(self.started_at as f64)),
            ("finished_at", JsonValue::Number(self.finished_at as f64)),
            (
                "exit_code",
                match self.exit_code {
                    Some(code) => JsonValue::Number(code as f64),
                    None => JsonValue::Null,
                },
            ),
            ("error", JsonValue::String(self.error.clone())),
            ("created_by", JsonValue::String(self.created_by.clone())),
            (
                "command",
                JsonValue::Array(
                    self.command
                        .iter()
                        .map(|c| JsonValue::String(c.clone()))
                        .collect(),
                ),
            ),
            ("params", self.params.to_json()),
            (
                "artifacts",
                JsonValue::Array(
                    self.artifacts
                        .iter()
                        .map(|(name, bytes)| {
                            obj(vec![
                                ("name", JsonValue::String(name.clone())),
                                ("bytes", JsonValue::Number(*bytes as f64)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ];
        if let Some(lines) = tail {
            entries.push((
                "log_tail",
                JsonValue::Array(lines.iter().map(|l| JsonValue::String(l.clone())).collect()),
            ));
        }
        obj(entries)
    }

    fn from_json(v: &JsonValue) -> Self {
        let command = match v.get("command").and_then(|x| x.as_array()) {
            Some(arr) => arr
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect(),
            None => Vec::new(),
        };
        let artifacts = match v.get("artifacts").and_then(|x| x.as_array()) {
            Some(arr) => arr
                .iter()
                .filter_map(|item| {
                    let name = item.get_str("name");
                    (!name.is_empty()).then(|| (name, item.get_f64("bytes") as u64))
                })
                .collect(),
            None => Vec::new(),
        };
        Self {
            job_id: v.get_str("job_id"),
            kind: v.get_str("kind"),
            params: JobParams::from_json(&v.get("params").cloned().unwrap_or(JsonValue::Null)),
            command,
            status: v.get_str("status"),
            created_at: v.get_f64("created_at") as u64,
            started_at: v.get_f64("started_at") as u64,
            finished_at: v.get_f64("finished_at") as u64,
            exit_code: v
                .get("exit_code")
                .and_then(|x| x.as_f64())
                .map(|n| n as i32),
            error: v.get_str("error"),
            artifacts,
            created_by: v.get_str("created_by"),
            sync_source: v.get_str("sync_source"),
        }
    }

    fn is_terminal(&self) -> bool {
        matches!(self.status.as_str(), "succeeded" | "failed" | "cancelled")
    }
}

impl SecDbJobRunner {
    pub(super) fn new(builder_bin: PathBuf, work_dir: PathBuf) -> Self {
        let (tx, rx) = mpsc::channel::<Ticket>();
        let worker = Worker {
            builder_bin: builder_bin.clone(),
            work_dir: work_dir.clone(),
        };
        thread::Builder::new()
            .name("secdb-jobs".to_string())
            .spawn(move || {
                while let Ok(ticket) = rx.recv() {
                    worker.run(&ticket);
                }
            })
            .expect("spawn secdb job worker");
        let runner = Self {
            builder_bin,
            work_dir,
            jobs: RwLock::new(Vec::new()),
            next_seq: AtomicU64::new(1),
            tx,
        };
        runner.restore_from_disk();
        runner
    }

    fn restore_from_disk(&self) {
        let entries = match fs::read_dir(&self.work_dir) {
            Ok(iter) => iter,
            Err(_) => return,
        };
        let mut restored: Vec<(u64, Arc<JobShared>)> = Vec::new();
        let mut max_seq = 0u64;
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(seq) = name.strip_prefix("sj-").and_then(|s| s.parse::<u64>().ok()) else {
                continue;
            };
            max_seq = max_seq.max(seq);
            let Some(bytes) = bounded_read(&dir.join("job.json"), 4 * 1024 * 1024) else {
                continue;
            };
            let Ok(text) = String::from_utf8(bytes) else {
                continue;
            };
            let Ok(parsed) = json::parse(&text) else {
                continue;
            };
            let mut record = JobRecord::from_json(&parsed);
            if !record.is_terminal() {
                record.status = "failed".to_string();
                record.finished_at = now_secs();
                record.error =
                    "서버를 다시 시작하는 동안 작업이 중단되었습니다. 필요하면 다시 시작해 주세요."
                        .to_string();
                persist_record(&dir, &record);
            }
            let tail = read_last_lines(&dir.join("runner.log"), TAIL_LINES);
            restored.push((
                seq,
                Arc::new(JobShared {
                    record: RwLock::new(record),
                    tail: RwLock::new(tail),
                    cancel_requested: AtomicBool::new(false),
                }),
            ));
        }
        restored.sort_by_key(|(seq, _)| *seq);
        let mut jobs = self.jobs.write().unwrap();
        jobs.extend(restored.into_iter().map(|(_, shared)| shared));
        while jobs.len() > MAX_HISTORY {
            jobs.remove(0);
        }
        self.next_seq.store(max_seq + 1, Ordering::SeqCst);
    }

    /// 요청 값을 검사하고 작업을 큐에 올린다. 오류 메시지는 운영자가 바로 이해할 수
    /// 있는 한국어로 돌려준다.
    pub(super) fn enqueue(
        &self,
        state: &Arc<AppState>,
        actor: &str,
        body: &JsonValue,
    ) -> Result<JsonValue, String> {
        let kind = body.get_str("kind");
        if !KINDS.contains(&kind.as_str()) {
            return Err(format!(
                "알 수 없는 작업 종류 '{kind}'입니다. build_all, sync, collect 중 하나여야 합니다."
            ));
        }
        if !self.builder_bin.is_file() {
            return Err(format!(
                "빌더 실행 파일을 찾을 수 없습니다: {}. 서버 실행 파일과 같은 폴더에 rhel-secdb를 두거나 RHEL_SECDB_BUILDER_BIN 환경변수로 경로를 지정하세요.",
                self.builder_bin.display()
            ));
        }
        let active_secdb = PathBuf::from(state.secdb_path.read().unwrap().clone());
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let job_id = format!("sj-{seq:06}");
        let job_dir = self.work_dir.join(&job_id);
        fs::create_dir_all(&job_dir)
            .map_err(|e| format!("작업 폴더를 만들 수 없습니다 ({}): {e}", job_dir.display()))?;
        let plan = plan_job(&kind, body, &active_secdb, &self.builder_bin)?;
        let record = JobRecord {
            job_id: job_id.clone(),
            kind,
            params: plan.params,
            command: plan.command,
            status: "queued".to_string(),
            created_at: now_secs(),
            started_at: 0,
            finished_at: 0,
            exit_code: None,
            error: String::new(),
            artifacts: Vec::new(),
            created_by: actor.to_string(),
            sync_source: plan.sync_source.display().to_string(),
        };
        persist_record(&job_dir, &record);
        let shared = Arc::new(JobShared {
            record: RwLock::new(record.clone()),
            tail: RwLock::new(VecDeque::new()),
            cancel_requested: AtomicBool::new(false),
        });
        {
            let mut jobs = self.jobs.write().unwrap();
            jobs.push(Arc::clone(&shared));
            while jobs.len() > MAX_HISTORY {
                jobs.remove(0);
            }
        }
        let ticket = Ticket {
            shared: Arc::clone(&shared),
            state: Arc::downgrade(state),
        };
        if self.tx.send(ticket).is_err() {
            let mut r = shared.record.write().unwrap();
            r.status = "failed".to_string();
            r.finished_at = now_secs();
            r.error = "작업 실행기가 응답하지 않아 작업을 시작하지 못했습니다.".to_string();
            persist_record(&job_dir, &r);
            return Err(r.error.clone());
        }
        Ok(record.to_json(None, false))
    }

    pub(super) fn list_json(&self) -> JsonValue {
        let jobs = self.jobs.read().unwrap();
        let items: Vec<JsonValue> = jobs
            .iter()
            .rev()
            .map(|shared| {
                shared.record.read().unwrap().to_json(
                    Some(&shared.tail.read().unwrap()),
                    shared.cancel_requested.load(Ordering::Acquire),
                )
            })
            .collect();
        JsonValue::Array(items)
    }

    pub(super) fn get_json(&self, job_id: &str) -> Option<JsonValue> {
        if !valid_id(job_id) {
            return None;
        }
        let jobs = self.jobs.read().unwrap();
        let shared = jobs
            .iter()
            .find(|j| j.record.read().unwrap().job_id == job_id)?;
        let record = shared.record.read().unwrap();
        let snapshot = record.to_json(
            Some(&shared.tail.read().unwrap()),
            shared.cancel_requested.load(Ordering::Acquire),
        );
        Some(snapshot)
    }

    pub(super) fn cancel_job(&self, job_id: &str) -> Result<JsonValue, String> {
        if !valid_id(job_id) {
            return Err("작업 번호 형식이 올바르지 않습니다.".to_string());
        }
        let shared = {
            let jobs = self.jobs.read().unwrap();
            jobs.iter()
                .find(|j| j.record.read().unwrap().job_id == job_id)
                .cloned()
        }
        .ok_or_else(|| "찾을 수 없는 작업 번호입니다.".to_string())?;

        let job_dir = self.work_dir.join(job_id);
        let was_queued = {
            let mut record = shared.record.write().unwrap();
            if record.is_terminal() {
                return Err("이미 종료된 작업입니다.".to_string());
            }
            shared.cancel_requested.store(true, Ordering::Release);
            if record.status == "queued" {
                record.status = "cancelled".to_string();
                record.finished_at = now_secs();
                record.error = "사용자가 작업을 취소했습니다.".to_string();
                persist_record(&job_dir, &record);
                true
            } else {
                false
            }
        };

        if was_queued {
            append_log(
                &job_dir,
                &shared,
                "[runner] 사용자가 대기 중인 작업을 취소했습니다.",
            );
        } else {
            append_log(
                &job_dir,
                &shared,
                "[runner] 사용자가 작업 취소를 요청했습니다. 실행 프로세스를 종료합니다...",
            );
        }

        let snapshot = {
            let record = shared.record.read().unwrap();
            let tail = shared.tail.read().unwrap();
            record.to_json(Some(&tail), shared.cancel_requested.load(Ordering::Acquire))
        };
        Ok(snapshot)
    }

    pub(super) fn log_text(&self, job_id: &str) -> Option<String> {
        if !valid_id(job_id) {
            return None;
        }
        let mut file = fs::File::open(self.work_dir.join(job_id).join("runner.log")).ok()?;
        let len = file.metadata().ok()?.len();
        if len > MAX_LOG_WIRE_BYTES {
            file.seek(std::io::SeekFrom::Start(len - MAX_LOG_WIRE_BYTES))
                .ok()?;
        }
        let mut bytes = Vec::new();
        file.take(MAX_LOG_WIRE_BYTES + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        let mut text = String::from_utf8_lossy(&bytes).into_owned();
        if len > MAX_LOG_WIRE_BYTES {
            let cut = text.find('\n').map(|i| i + 1).unwrap_or(0);
            text = format!("(로그가 길어 앞부분은 생략했습니다)\n{}", &text[cut..]);
        }
        Some(text)
    }

    /// 내려받기 요청에서 지정한 이름을 검사하고 작업 폴더 안의 파일 경로를 돌려준다.
    pub(super) fn artifact_path(&self, job_id: &str, name: &str) -> Option<PathBuf> {
        if !valid_id(job_id) || !valid_artifact_name(name) {
            return None;
        }
        let path = self.work_dir.join(job_id).join(name);
        let meta = fs::symlink_metadata(&path).ok()?;
        meta.is_file().then_some(path)
    }

    /// 완료된 build_all / sync 작업에서 서명·반영할 수 있는 데이터베이스 산출물을 찾는다.
    pub(super) fn publishable_artifact(
        &self,
        job_id: &str,
        requested: Option<&str>,
    ) -> Result<(PathBuf, String), String> {
        if !valid_id(job_id) {
            return Err("작업 번호 형식이 올바르지 않습니다.".to_string());
        }
        let jobs = self.jobs.read().unwrap();
        let Some(shared) = jobs
            .iter()
            .find(|j| j.record.read().unwrap().job_id == job_id)
        else {
            return Err("찾을 수 없는 작업 번호입니다.".to_string());
        };
        let record = shared.record.read().unwrap();
        if record.status != "succeeded" {
            return Err("완료(succeeded)된 작업만 서명 후 적용할 수 있습니다.".to_string());
        }
        if !matches!(record.kind.as_str(), "build_all" | "sync") {
            return Err(
                "전체 만들기 또는 증분 갱신 작업만 보안 자료로 적용할 수 있습니다.".to_string(),
            );
        }
        let is_db = |name: &str| {
            name.ends_with(".sqlite.zst") || name.ends_with(".sqlite") || name.ends_with(".json")
        };
        let selected = if let Some(req) = requested.map(str::trim).filter(|s| !s.is_empty()) {
            if !valid_artifact_name(req) || !is_db(req) {
                return Err("적용할 데이터베이스 산출물 이름이 올바르지 않습니다.".to_string());
            }
            record
                .artifacts
                .iter()
                .find(|(n, _)| n == req)
                .map(|(n, _)| n.clone())
        } else {
            record
                .artifacts
                .iter()
                .find(|(n, _)| n.ends_with(".sqlite.zst"))
                .or_else(|| {
                    record
                        .artifacts
                        .iter()
                        .find(|(n, _)| n.ends_with(".sqlite"))
                })
                .or_else(|| record.artifacts.iter().find(|(n, _)| n.ends_with(".json")))
                .map(|(n, _)| n.clone())
        };
        let Some(name) = selected else {
            return Err(
                "이 작업에 적용 가능한 보안 자료(.sqlite.zst/.sqlite) 파일이 없습니다.".to_string(),
            );
        };
        let path = self
            .artifact_path(job_id, &name)
            .ok_or_else(|| "산출물 파일을 찾을 수 없습니다.".to_string())?;
        Ok((path, name))
    }

    pub(super) fn register_artifact(&self, job_id: &str, name: &str, bytes: u64) {
        if !valid_id(job_id) || !valid_artifact_name(name) {
            return;
        }
        let jobs = self.jobs.read().unwrap();
        let Some(shared) = jobs
            .iter()
            .find(|j| j.record.read().unwrap().job_id == job_id)
        else {
            return;
        };
        let mut record = shared.record.write().unwrap();
        if let Some(entry) = record.artifacts.iter_mut().find(|(n, _)| n == name) {
            entry.1 = bytes;
        } else {
            record.artifacts.push((name.to_string(), bytes));
            record.artifacts.sort_by(|a, b| a.0.cmp(&b.0));
        }
        persist_record(&self.work_dir.join(job_id), &record);
    }

    pub(super) fn delete_job(&self, job_id: &str) -> Result<(), String> {
        if !valid_id(job_id) {
            return Err("작업 번호 형식이 올바르지 않습니다.".to_string());
        }
        let mut jobs = self.jobs.write().unwrap();
        let index = jobs
            .iter()
            .position(|j| j.record.read().unwrap().job_id == job_id);
        let Some(index) = index else {
            return Err("찾을 수 없는 작업 번호입니다.".to_string());
        };
        {
            let record = jobs[index].record.read().unwrap();
            if !record.is_terminal() {
                return Err(
                    "진행 중이나 대기 중인 작업은 지울 수 없습니다. 작업이 끝난 뒤 다시 시도하세요."
                        .to_string(),
                );
            }
        }
        let dir = self.work_dir.join(job_id);
        fs::remove_dir_all(&dir)
            .map_err(|e| format!("작업 폴더를 지우지 못했습니다 ({}): {e}", dir.display()))?;
        jobs.remove(index);
        Ok(())
    }
}

fn audit_finish(state: Option<Arc<AppState>>, record: &JobRecord) {
    let Some(state) = state else {
        return;
    };
    let outcome = match record.status.as_str() {
        "succeeded" => "ok",
        "cancelled" => "cancelled",
        _ => "failed",
    };
    let detail = format!(
        "job_id={}, kind={}, exit_code={}, artifacts={}, bytes_total={}",
        record.job_id,
        record.kind,
        match record.exit_code {
            Some(code) => code.to_string(),
            None => "-".to_string(),
        },
        record.artifacts.len(),
        record
            .artifacts
            .iter()
            .map(|(_, bytes)| *bytes)
            .sum::<u64>(),
    );
    state.audit.record(
        &record.created_by,
        "secdb.job.finish",
        "secdb",
        outcome,
        &detail,
    );
}

fn valid_id(job_id: &str) -> bool {
    job_id.len() == 9
        && job_id.starts_with("sj-")
        && job_id[3..].chars().all(|c| c.is_ascii_digit())
}

fn valid_artifact_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains('/')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

struct JobPlan {
    params: JobParams,
    command: Vec<String>,
    sync_source: PathBuf,
}

/// 요청 값을 검사하고 빌더 명령행을 만든다. 검사에 걸리면 한국어 오류를 돌려준다.
fn plan_job(
    kind: &str,
    body: &JsonValue,
    active_secdb: &Path,
    builder_bin: &Path,
) -> Result<JobPlan, String> {
    let rhel_versions = parse_versions(body)?;
    let include_eus = body.get_bool("include_eus");
    let arch = {
        let arch = body.get_str("arch");
        if arch.is_empty() {
            "x86_64".to_string()
        } else {
            arch
        }
    };
    if !ARCHES.contains(&arch.as_str()) {
        return Err(format!(
            "아키텍처 '{arch}'는 쓸 수 없습니다. x86_64, aarch64, ppc64le, s390x 중 하나여야 합니다."
        ));
    }
    let version_list = rhel_versions
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let version_tag = rhel_versions
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-");
    let mut params = JobParams {
        rhel_versions,
        include_eus,
        arch: arch.clone(),
        timeout_seconds: 600,
        auto_activate: body.get_bool("auto_activate"),
        ..Default::default()
    };
    let mut command: Vec<String> = vec![builder_bin.to_string_lossy().into_owned()];
    let mut sync_source = PathBuf::new();
    match kind {
        "build_all" => {
            let output = format!("rhel{version_tag}-secdb.sqlite.zst");
            command.push("build-all".into());
            command.push("--output".into());
            command.push(output);
            command.push("--rhel-versions".into());
            command.push(version_list);
            if include_eus {
                command.push("--include-eus".into());
            }
            command.push("--arch".into());
            command.push(arch);
        }
        "sync" => {
            let since = bounded_text(body.get_str("since"), "기준 시각(since)")?;
            params.since = since.clone();
            let source = resolve_sync_source(&body.get_str("db_path"), active_secdb)?;
            let zst = source.as_os_str().to_string_lossy().ends_with(".zst");
            let target = if zst {
                "secdb-input.sqlite.zst"
            } else {
                "secdb-input.sqlite"
            };
            sync_source = source;
            command.push("sync".into());
            command.push("--db".into());
            command.push(target.into());
            command.push("--rhel-versions".into());
            command.push(version_list);
            if include_eus {
                command.push("--include-eus".into());
            }
            if !since.is_empty() {
                command.push("--since".into());
                command.push(since);
            }
        }
        "collect" => {
            let feed = body.get_str("feed");
            if !FEEDS.contains(&feed.as_str()) {
                return Err(format!(
                    "알 수 없는 수집 대상 '{feed}'입니다. {} 중 하나여야 합니다.",
                    FEEDS.join(", ")
                ));
            }
            params.feed = feed.clone();
            let timeout = body.get_f64("timeout_seconds");
            params.timeout_seconds = if timeout == 0.0 {
                600
            } else if (1.0..=3600.0).contains(&timeout) {
                timeout as u64
            } else {
                return Err("수집 제한 시간은 1초 이상 3600초 이하여야 합니다.".to_string());
            };
            let mut feed_args: Vec<String> = Vec::new();
            match feed.as_str() {
                "csaf-vex-changes" | "csaf-advisories-changes" => {
                    let since =
                        bounded_text(body.get_str("feed_since"), "수집 기준 시각(feed_since)")?;
                    if since.is_empty() {
                        return Err(
                            "이 수집 대상은 기준 시각(feed_since, 예: 2026-11-01T00:00:00Z)이 필요합니다."
                                .to_string(),
                        );
                    }
                    params.feed_since = since.clone();
                    feed_args.push("csaf-changes".into());
                    if feed == "csaf-advisories-changes" {
                        feed_args.push("--advisories".into());
                    }
                    feed_args.push("--since".into());
                    feed_args.push(since);
                }
                "csaf-vex" => {
                    let cve = body.get_str("feed_cve").trim().to_ascii_uppercase();
                    let parts: Vec<&str> = cve.split('-').collect();
                    let ok = parts.len() == 3
                        && parts[0] == "CVE"
                        && parts[1].len() == 4
                        && parts[1].chars().all(|c| c.is_ascii_digit())
                        && (4..=7).contains(&parts[2].len())
                        && parts[2].chars().all(|c| c.is_ascii_digit());
                    if !ok {
                        return Err(
                            "CVE 번호 형식이 올바르지 않습니다. 예: CVE-2024-3094".to_string()
                        );
                    }
                    params.feed_cve = cve.clone();
                    feed_args.push("csaf-vex".into());
                    feed_args.push(cve);
                }
                "nvd" | "ghsa" => {
                    let since =
                        bounded_text(body.get_str("feed_since"), "수집 기준 시각(feed_since)")?;
                    let until =
                        bounded_text(body.get_str("feed_until"), "수집 종료 시각(feed_until)")?;
                    match (since.is_empty(), until.is_empty()) {
                        (false, false) | (true, true) => {}
                        _ => {
                            return Err(
                                "기준 시각(feed_since)과 종료 시각(feed_until)은 함께 지정하거나 함께 비워야 합니다."
                                    .to_string(),
                            )
                        }
                    }
                    params.feed_since = since.clone();
                    params.feed_until = until.clone();
                    feed_args.push(feed.clone());
                    if !since.is_empty() {
                        feed_args.push("--since".into());
                        feed_args.push(since);
                        feed_args.push("--until".into());
                        feed_args.push(until);
                    }
                }
                "epss" => {
                    let date = bounded_text(body.get_str("feed_date"), "EPSS 날짜(feed_date)")?;
                    if date.is_empty() {
                        return Err(
                            "EPSS 수집은 날짜(feed_date, 예: 2026-11-01)가 필요합니다.".to_string()
                        );
                    }
                    params.feed_date = date.clone();
                    feed_args.push("epss".into());
                    feed_args.push(date);
                }
                "osv" => {
                    let eco_raw = body.get_str("feed_ecosystem");
                    let eco = eco_raw.trim();
                    if eco.is_empty()
                        || eco.len() > 40
                        || !eco.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-' | '_')
                        })
                    {
                        return Err(
                            "OSV 생태계 이름이 올바르지 않습니다. 예: PyPI, crates.io, Go"
                                .to_string(),
                        );
                    }
                    params.feed_ecosystem = eco.to_string();
                    feed_args.push("osv".into());
                    feed_args.push(eco.to_string());
                }
                _ => {
                    // kev, rust-sec, go-vuln-db: 추가 인자 없음
                    feed_args.push(match feed.as_str() {
                        "kev" => "kev".to_string(),
                        "rust-sec" => "rust-sec".to_string(),
                        _ => "go-vuln-db".to_string(),
                    });
                }
            }
            let output = format!("collect-{feed}.jsonl");
            command.push("collect".into());
            command.push("--output".into());
            command.push(output);
            command.push("--timeout-seconds".into());
            command.push(params.timeout_seconds.to_string());
            command.extend(feed_args);
        }
        _ => unreachable!("kind validated above"),
    }
    params.db_source = sync_source.to_string_lossy().into_owned();
    Ok(JobPlan {
        params,
        command,
        sync_source,
    })
}

fn parse_versions(body: &JsonValue) -> Result<Vec<u8>, String> {
    let mut versions: Vec<u8> = Vec::new();
    let mut absorb = |raw: &str| -> Result<(), String> {
        let value = raw
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("RHEL 버전 '{raw}'을(를) 이해할 수 없습니다. 숫자여야 합니다."))?;
        if !(7..=30).contains(&value) {
            return Err(format!(
                "RHEL 버전 {value}은(는) 지원하지 않습니다. 7 이상 30 이하의 숫자여야 합니다."
            ));
        }
        if !versions.contains(&value) {
            versions.push(value);
        }
        Ok(())
    };
    match body.get("rhel_versions") {
        Some(JsonValue::Array(items)) => {
            for item in items {
                match item {
                    JsonValue::String(s) => absorb(s)?,
                    JsonValue::Number(n) if n.fract() == 0.0 && *n >= 0.0 && *n <= 255.0 => {
                        absorb(&n.to_string())?
                    }
                    _ => {
                        return Err(
                            "RHEL 버전 목록에는 숫자나 문자열만 넣을 수 있습니다.".to_string()
                        )
                    }
                }
            }
        }
        Some(JsonValue::String(s)) => {
            for part in s.split(',') {
                absorb(part)?;
            }
        }
        None | Some(JsonValue::Null) => absorb("9")?,
        _ => return Err("RHEL 버전 목록 형식이 올바르지 않습니다.".to_string()),
    }
    if versions.is_empty() {
        return Err("RHEL 버전을 최소 하나 지정해야 합니다.".to_string());
    }
    if versions.len() > 4 {
        return Err("한 번에 지정할 수 있는 RHEL 버전은 최대 4개입니다.".to_string());
    }
    versions.sort_unstable();
    Ok(versions)
}

/// 증분 갱신할 원본 데이터베이스를 정한다. 비워 두면 서버가 사용 중인 sqlite 계열
/// Sec-DB를 쓰고, 원본은 그대로 둔 채 작업 폴더로 복사해 갱신한다.
fn resolve_sync_source(db_path: &str, active_secdb: &Path) -> Result<PathBuf, String> {
    let requested = db_path.trim();
    if requested.is_empty() {
        let active = active_secdb.to_string_lossy();
        if active.ends_with(".sqlite") || active.ends_with(".sqlite.zst") {
            return Ok(active_secdb.to_path_buf());
        }
        return Err(
            "증분 갱신은 .sqlite 또는 .sqlite.zst 형식의 Sec-DB에서만 할 수 있습니다. db_path에 기존 파일 경로를 지정해 주세요."
                .to_string(),
        );
    }
    if requested.contains("..") {
        return Err("db_path에 상위 경로 요소(..)는 사용할 수 없습니다.".to_string());
    }
    let path = PathBuf::from(requested);
    let meta = fs::metadata(&path).map_err(|_| {
        "db_path가 가리키는 파일을 읽을 수 없습니다. 서버가 접근할 수 있는 경로인지 확인해 주세요."
            .to_string()
    })?;
    if !meta.is_file() {
        return Err("db_path는 파일을 가리켜야 합니다.".to_string());
    }
    if meta.len() > MAX_SYNC_DB_BYTES {
        return Err(format!(
            "원본 Sec-DB가 너무 큽니다 ({} 바이트). 최대 8GiB까지 지원합니다.",
            meta.len()
        ));
    }
    let text = path.to_string_lossy();
    if !(text.ends_with(".sqlite") || text.ends_with(".sqlite.zst")) {
        return Err("db_path는 .sqlite 또는 .sqlite.zst 파일이어야 합니다.".to_string());
    }
    Ok(path)
}

/// 시각·날짜처럼 짧은 텍스트 값이 명령행에 안전하게 들어가는지 검사한다.
fn bounded_text(value: String, label: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.len() > 40 {
        return Err(format!("{label}이(가) 너무 깁니다 (최대 40자)."));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '+' | '-' | '.' | 'T' | 'Z'))
    {
        return Err(format!(
            "{label}에 사용할 수 없는 문자가 있습니다. 시각은 2026-11-01T00:00:00Z 형태로 입력하세요."
        ));
    }
    Ok(trimmed.to_string())
}

fn bounded_read(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let file = fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

fn read_last_lines(path: &Path, count: usize) -> VecDeque<String> {
    let bytes = match bounded_read(path, MAX_LOG_WIRE_BYTES) {
        Some(bytes) => bytes,
        None => return VecDeque::new(),
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: VecDeque<String> = VecDeque::new();
    for line in text.lines() {
        if lines.len() == count {
            lines.pop_front();
        }
        lines.push_back(line.to_string());
    }
    lines
}

fn persist_record(job_dir: &Path, record: &JobRecord) {
    let snapshot = record.to_json(None, false);
    let tmp = job_dir.join("job.json.tmp");
    if fs::write(&tmp, snapshot.to_json_string()).is_ok() {
        let _ = fs::rename(&tmp, job_dir.join("job.json"));
    }
}

fn append_log(job_dir: &Path, shared: &JobShared, line: &str) {
    {
        let mut tail = shared.tail.write().unwrap();
        if tail.len() >= MAX_TAIL_LINES {
            tail.pop_front();
        }
        tail.push_back(line.to_string());
    }
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(job_dir.join("runner.log"))
    {
        let _ = writeln!(file, "{line}");
    }
}

/// 작업 폴더에서 실행기가 만든 파일(작업 기록과 로그 제외)을 산출물로 등록한다.
fn collect_artifacts(job_dir: &Path) -> Vec<(String, u64)> {
    let Ok(entries) = fs::read_dir(job_dir) else {
        return Vec::new();
    };
    let mut artifacts: Vec<(String, u64)> = entries
        .flatten()
        .filter(|entry| {
            entry.file_type().is_ok_and(|t| t.is_file())
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n != "runner.log" && n != "job.json" && !n.ends_with(".tmp"))
        })
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            entry.metadata().ok().map(|m| (name, m.len()))
        })
        .collect();
    artifacts.sort();
    artifacts
}

struct Worker {
    builder_bin: PathBuf,
    work_dir: PathBuf,
}

impl Worker {
    fn run(&self, ticket: &Ticket) {
        let shared = &ticket.shared;
        if shared.cancel_requested.load(Ordering::Acquire) {
            let already_terminal = shared.record.read().unwrap().is_terminal();
            if !already_terminal {
                let job_id = shared.record.read().unwrap().job_id.clone();
                self.finish_cancelled(
                    ticket.state.upgrade(),
                    shared,
                    &self.work_dir.join(&job_id),
                    None,
                );
            }
            return;
        }
        let (job_id, command, sync_source) = {
            let mut record = shared.record.write().unwrap();
            if record.is_terminal() {
                return;
            }
            record.status = "running".to_string();
            record.started_at = now_secs();
            (
                record.job_id.clone(),
                record.command.clone(),
                record.sync_source.clone(),
            )
        };
        let job_dir = self.work_dir.join(&job_id);
        persist_record(&job_dir, &shared.record.read().unwrap());
        append_log(
            &job_dir,
            shared,
            &format!("[runner] 작업 시작: {}", command.join(" ")),
        );

        if !sync_source.is_empty()
            && !self.prepare_sync_copy(ticket, shared, &job_dir, &sync_source)
        {
            return;
        }

        if shared.cancel_requested.load(Ordering::Acquire) {
            self.finish_cancelled(ticket.state.upgrade(), shared, &job_dir, None);
            return;
        }

        let mut child = match Command::new(&self.builder_bin)
            .args(&command[1..])
            .current_dir(&job_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(error) => {
                self.finish(
                    ticket.state.upgrade(),
                    shared,
                    &job_dir,
                    None,
                    &format!(
                        "빌더 프로세스를 시작하지 못했습니다 ({}): {error}",
                        self.builder_bin.display()
                    ),
                );
                return;
            }
        };
        let mut readers: Vec<thread::JoinHandle<()>> = Vec::new();
        fn spawn_reader(
            readers: &mut Vec<thread::JoinHandle<()>>,
            pipe: impl Read + Send + 'static,
            label: &str,
            shared: &Arc<JobShared>,
            job_dir: &Path,
        ) {
            let shared = Arc::clone(shared);
            let job_dir = job_dir.to_path_buf();
            let label = label.to_string();
            readers.push(thread::spawn(move || {
                for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                    append_log(&job_dir, &shared, &format!("[{label}] {line}"));
                }
            }));
        }
        if let Some(pipe) = child.stdout.take() {
            spawn_reader(&mut readers, pipe, "stdout", shared, &job_dir);
        }
        if let Some(pipe) = child.stderr.take() {
            spawn_reader(&mut readers, pipe, "stderr", shared, &job_dir);
        }
        let mut killed_for_cancel = false;
        let status = loop {
            if !killed_for_cancel && shared.cancel_requested.load(Ordering::Acquire) {
                killed_for_cancel = true;
                let _ = child.kill();
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => thread::sleep(Duration::from_millis(100)),
                Err(error) => {
                    for reader in readers {
                        let _ = reader.join();
                    }
                    self.finish(
                        ticket.state.upgrade(),
                        shared,
                        &job_dir,
                        None,
                        &format!("빌더 종료 상태를 확인하지 못했습니다: {error}"),
                    );
                    return;
                }
            }
        };
        for reader in readers {
            let _ = reader.join();
        }
        let exit_code = status.code();
        if killed_for_cancel || shared.cancel_requested.load(Ordering::Acquire) {
            self.finish_cancelled(ticket.state.upgrade(), shared, &job_dir, exit_code);
            return;
        }
        if status.success() {
            let state_arc = ticket.state.upgrade();
            let mut artifacts = collect_artifacts(&job_dir);
            let (kind, auto_activate, actor) = {
                let record = shared.record.read().unwrap();
                (
                    record.kind.clone(),
                    record.params.auto_activate,
                    record.created_by.clone(),
                )
            };
            if matches!(kind.as_str(), "build_all" | "sync") {
                if let Some(ref state) = state_arc {
                    if state.signing_available() {
                        let db_artifact = artifacts
                            .iter()
                            .find(|(n, _)| n.ends_with(".sqlite.zst"))
                            .or_else(|| artifacts.iter().find(|(n, _)| n.ends_with(".sqlite")))
                            .or_else(|| artifacts.iter().find(|(n, _)| n.ends_with(".json")))
                            .map(|(n, _)| n.clone());
                        if let Some(name) = db_artifact {
                            let artifact_path = job_dir.join(&name);
                            let base = name
                                .strip_suffix(".sqlite.zst")
                                .or_else(|| name.strip_suffix(".sqlite"))
                                .or_else(|| name.strip_suffix(".json"))
                                .unwrap_or(&name);
                            let package_name = format!("{base}.secdb");
                            let package_path = job_dir.join(&package_name);
                            if auto_activate {
                                match state.sign_and_publish_artifact(&artifact_path, &package_path)
                                {
                                    Ok(((version, _, _, digest, _), seq, _)) => {
                                        state.audit.record(
                                            &actor,
                                            "secdb.job.publish",
                                            "secdb",
                                            "ok",
                                            &format!(
                                                "job_id={}, artifact={}, package={}, seq={}, sha256={}, auto=true",
                                                job_id,
                                                name,
                                                package_name,
                                                seq,
                                                &digest[..16.min(digest.len())]
                                            ),
                                        );
                                        append_log(
                                            &job_dir,
                                            shared,
                                            &format!(
                                                "[runner] 단일 서명 패키지 생성 및 서버 반영 완료: {package_name} (판본 {version}, 순번 #{seq})"
                                            ),
                                        );
                                    }
                                    Err(err) => {
                                        append_log(
                                            &job_dir,
                                            shared,
                                            &format!(
                                                "[runner] 자동 서명·반영 실패({err:?}): 원본 산출물은 유지됩니다."
                                            ),
                                        );
                                    }
                                }
                            } else {
                                match state.sign_artifact_to_package(&artifact_path, &package_path)
                                {
                                    Ok((_, _, seq, _)) => {
                                        append_log(
                                            &job_dir,
                                            shared,
                                            &format!(
                                                "[runner] 단일 서명 패키지 생성 완료: {package_name} (순번 #{seq})"
                                            ),
                                        );
                                    }
                                    Err(err) => {
                                        append_log(
                                            &job_dir,
                                            shared,
                                            &format!(
                                                "[runner] 단일 서명 패키지 자동 생성 건너뜀({err:?}): 원본 산출물은 유지됩니다."
                                            ),
                                        );
                                    }
                                }
                            }
                            artifacts = collect_artifacts(&job_dir);
                        }
                    }
                }
            }
            append_log(
                &job_dir,
                shared,
                &format!("[runner] 작업 완료: 산출물 {}개", artifacts.len()),
            );
            self.finish_with(state_arc, shared, &job_dir, exit_code, "", artifacts);
        } else {
            let error = match exit_code {
                Some(code) => format!(
                    "빌더가 실패로 끝났습니다 (종료 코드 {code}). 아래 로그를 확인해 주세요."
                ),
                None => "빌더가 신호에 의해 종료되었습니다. 아래 로그를 확인해 주세요.".to_string(),
            };
            self.finish_with(
                ticket.state.upgrade(),
                shared,
                &job_dir,
                exit_code,
                &error,
                collect_artifacts(&job_dir),
            );
        }
    }

    /// 증분 갱신 원본을 작업 폴더로 복사한다. 성공하면 참을 돌려준다.
    fn prepare_sync_copy(
        &self,
        ticket: &Ticket,
        shared: &Arc<JobShared>,
        job_dir: &Path,
        sync_source: &str,
    ) -> bool {
        let source = PathBuf::from(sync_source);
        let target = job_dir.join(if sync_source.ends_with(".zst") {
            "secdb-input.sqlite.zst"
        } else {
            "secdb-input.sqlite"
        });
        let copied = fs::metadata(&source)
            .ok()
            .filter(|m| m.is_file())
            .and_then(|_| fs::copy(&source, &target).ok());
        match copied {
            Some(bytes) => {
                let name = source
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| sync_source.to_string());
                append_log(
                    job_dir,
                    shared,
                    &format!("[runner] 원본 복사 완료: {name} ({bytes} 바이트)"),
                );
                true
            }
            None => {
                self.finish(
                    ticket.state.upgrade(),
                    shared,
                    job_dir,
                    None,
                    "원본 Sec-DB를 작업 폴더로 복사하지 못했습니다. 파일이 남아 있는지 확인해 주세요.",
                );
                false
            }
        }
    }

    fn finish(
        &self,
        state: Option<Arc<AppState>>,
        shared: &Arc<JobShared>,
        job_dir: &Path,
        exit_code: Option<i32>,
        error: &str,
    ) {
        self.finish_with(state, shared, job_dir, exit_code, error, Vec::new());
    }

    fn finish_cancelled(
        &self,
        state: Option<Arc<AppState>>,
        shared: &Arc<JobShared>,
        job_dir: &Path,
        exit_code: Option<i32>,
    ) {
        {
            let mut record = shared.record.write().unwrap();
            record.exit_code = exit_code;
            record.finished_at = now_secs();
            record.status = "cancelled".to_string();
            record.error = "사용자가 작업을 취소했습니다.".to_string();
            record.artifacts = collect_artifacts(job_dir);
        }
        let record = shared.record.read().unwrap().clone();
        append_log(job_dir, shared, "[runner] 작업이 취소되었습니다.");
        persist_record(job_dir, &record);
        audit_finish(state, &record);
    }

    fn finish_with(
        &self,
        state: Option<Arc<AppState>>,
        shared: &Arc<JobShared>,
        job_dir: &Path,
        exit_code: Option<i32>,
        error: &str,
        artifacts: Vec<(String, u64)>,
    ) {
        {
            let mut record = shared.record.write().unwrap();
            record.exit_code = exit_code;
            record.finished_at = now_secs();
            record.artifacts = artifacts;
            if error.is_empty() {
                record.status = "succeeded".to_string();
                record.error.clear();
            } else {
                record.status = "failed".to_string();
                record.error = error.to_string();
            }
        }
        let record = shared.record.read().unwrap().clone();
        if !error.is_empty() {
            append_log(job_dir, shared, &format!("[runner] 실패: {error}"));
        }
        persist_record(job_dir, &record);
        audit_finish(state, &record);
    }
}
