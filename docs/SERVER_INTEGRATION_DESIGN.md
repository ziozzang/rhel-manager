# RHEL Server ↔ Sec-DB(`rhel-secdb-core`) 연동 설계서

> 이 문서는 `crates/rhel-secdb-core` / `crates/rhel-secdb-builder`를 건드리지 않고, 중앙 분석 서버(`crates/rhel-server`)가 `.sqlite` / `.sqlite.zst` Sec-DB와 실시간 연동하기 위한 인터페이스 계약과 TDD 기준을 정의합니다.

## 1. 데이터 흐름 아키텍처

```text
[rhel-secdb-builder]
  CSAF VEX + CPE + repodata  ──▶  secdb.sqlite.zst (+ .sha256)
                                        │
                  POST /api/v1/secdb/reload (Bearer + sha256)
                                        ▼
[rhel-server]  ◀── RwLock<SecDbHandle> (무중단 원자적 스왑)
  ▲    │  ├── rhel-secdb-core::archive::resolve_readable_db()
  │    │  ├── rhel-secdb-core::query::check_package_cve()
  │    │  └── rhel-secdb-core::query::blast_radius_by_pkg_ids()
  │    │
  │    └── RwLock<RepoIndex> (POST /api/v1/repos/reload)
  │
[rhel-scanner (Host / Container Agent)]
  ├── POST /api/v1/agents/enroll       (Bootstrap 토큰 → 전용 Bearer 토큰 발급)
  ├── POST /api/v1/scans/rpmdb         (원본 /var/lib/rpm/rpmdb.sqlite 바이너리 업로드)
  ├── GET  /api/v1/agents/{id}/jobs/next (승인된 upgrade / remove 잡 폴링)
  └── POST /api/v1/jobs/{id}/report    (실행 결과 보고 → SHA-256 해시체인 Audit 기록)
```

## 2. `rhel-secdb-core` ↔ `rhel-server` 어댑터 계약

### 2.1 동적 Sec-DB 핫리로드 (`POST /api/v1/secdb/reload`)
- **호출 주체**: `rhel-secdb-builder --reload-url http://<server>/api/v1/secdb/reload` (`crates/rhel-secdb-builder/src/notify.rs`)
- **요청 헤더**: `Authorization: Bearer <RHEL_RELOAD_TOKEN>` (서버에 `--reload-token` 설정 시 필수)
- **요청 바디 (`ReloadPayload`)**:
  ```json
  {
    "db_path": "/data/sec-db/secdb.sqlite.zst",
    "size_bytes": 12345678,
    "sha256": "<64-hex>",
    "rebuilt_at": "2026-11-30T07:00:00Z"
  }
  ```
- **서버 처리 규칙**:
  1. `sha256` 필드가 있으면 디스크 파일의 실제 SHA-256과 대조(불일치 시 `400 Bad Request`, 기존 DB 유지).
  2. 확장자에 따라 분기:
     - `.sqlite` / `.sqlite.zst`: `rhel_secdb_core::archive::resolve_readable_db()`로 임시 디렉토리에 해제 후 `Connection::open_with_flags(..., SQLITE_OPEN_READ_ONLY)` 열기 (`TempDir` 가드를 `SecDbHandle`과 함께 보관).
     - `.json`: 기존 `rhel-secdb::Matcher` 폴백 로드.
  3. `RwLock::write()`로 핸들 원자적 교체(교체 완료 후 이전 `TempDir` 자동 Drop 정리).
  4. `AuditLog`에 `secdb.reload` 이벤트 기록.

### 2.2 취약점 매칭 연동 (`check_package_cve`)
- 입력: 호스트/컨테이너의 `InstalledPackage` → `NEVRA` 문자열 (`name-epoch:version-release.arch`) + 선택적 `cpe_filter` (호스트 `os_version` 기반 `cpe:/o:redhat:enterprise_linux:9` 등).
- 출력 매핑:
  - `Verdict::Vulnerable` → `Finding` 생성 (`cve_id`, `severity`, `cvss_v3_score`, `fixed_nevra`, `rhsa_id`, `cpe`, `module_stream`).
  - `Verdict::Fixed` / `Verdict::NotAffected` → 취약 항목 제외.
  - `POST /api/v1/scans/{id}/reanalyze`: 저장된 스캔(또는 원본 `rpmdb.sqlite`)을 최신 리로드된 Sec-DB로 즉시 재평가.

### 2.3 그래프 & 제거 안전성 연동
- **호스트 로컬 그래프 (`rhel-graph`)**: 실제 호스트에 설치된 패키지 기준으로 미사용 리프 패키지(`GET /api/v1/scans/{id}/unused`) 및 제거 안전성(`POST /api/v1/scans/{id}/removal-impact`) 계산.
- **저장소 전역 Blast Radius (`rhel-secdb-core::query::blast_radius_by_pkg_ids`)**: 특정 CVE나 패키지가 전체 RHEL 레포 기준으로 어떤 상위 패키지에 영향을 주는지 보조 조회(`GET /api/v1/secdb/blast-radius?pkg=<name>&cve=<cve_id>`).

## 3. TDD 검증 매트릭스 (`tests/tdd/`)

| 테스트 케이스 | 검증 대상 계약 |
| :--- | :--- |
| `test_01_health_and_metadata` | `GET /api/v1/health` 상태 및 Sec-DB/Repo/Audit 메타 |
| `test_02_secdb_reload_webhook` | `ReloadPayload` SHA-256 검증, 불일치 거부(400), 토큰 거부(401), `.sqlite` 리로드 |
| `test_03_repos_reload` | `POST /api/v1/repos/reload` 무중단 저장소 재인덱싱 |
| `test_04_agent_enroll_and_revoke` | Enrollment 토큰 발급 → 에이전트 등록(호스트/컨테이너 메타) → Bearer 검증 → 폐기(401) |
| `test_05_raw_rpmdb_sqlite_upload` | 실제 SQLite3 `rpmdb.sqlite` 바이너리 업로드(`POST /api/v1/scans/rpmdb`) → 파싱 & CVE 매칭 |
| `test_06_unused_and_removal_safety` | 미사용 리프 패키지 탐지, `curl` 안전 제거 허용, `glibc` 보호 패키지 차단 |
| `test_07_offline_tar_gz_bundle` | `.tar.gz` 다운로드 후 `rpms/*.rpm`, `manifest.json`, `SHA256SUMS` 실해시 일치, `install.sh` 검증 |
| `test_08_jobs_and_audit_chain` | `remove` 잡 생성/폴링/결과 보고 및 `/api/v1/audit` SHA-256 해시 체인 무결성 검증 |

## 4. 멀티 Repo `repomd.xml` / `primary.xml(.gz)` 통합 의존성 그래프 설계

실제 RHEL 환경은 `BaseOS`·`AppStream` 외에 `CRB`, `EPEL`, 사내 내부 저장소 등 **여러 원격/로컬 Repo가 조합**되어 동작합니다. 각 Repo의 `repodata/repomd.xml`에서 `primary` 메타데이터(`*-primary.xml.gz`)를 수집해 **단일 통합 의존성 그래프**로 합치면 취약점뿐 아니라 업그레이드·제거 시 교차 저장소 의존성까지 사전 검증할 수 있습니다.

### 4.1 통합 파이프라인
1. **Repo 목록 동적 등록**: `POST /api/v1/repos/sources`로 여러 Repo(로컬 경로 또는 원격 HTTP 미러 URL, `priority`, `repo_id`, `enabled`) 등록.
2. **`repomd.xml` → `primary.xml(.gz)` 파싱 & 병합**:
   - 각 Repo의 `repodata/repomd.xml`에서 `<data type="primary"><location href="..."/>`와 `<checksum type="sha256">`를 검증하고 변경된 Repo만 증분 갱신.
   - `rhel-secdb-core` Layer 1 테이블(`packages`, `capabilities`, `pkg_provides`, `pkg_requires`, `pkg_dependencies`)에 `repo_id`와 함께 적재.
3. **교차 저장소(Cross-Repo) 의존성 & 영향도 검토**:
   - **업그레이드 전이 의존성**: `AppStream`/`EPEL` 패키지 업그레이드 시 `BaseOS`/`CRB`에서 함께 끌어와야 할 선행 의존성 자동 탐색.
   - **미러 누락(Missing Provider) 탐지**: 폐쇄망 미러에 `EPEL`은 복사됐는데 `CRB` 라이브러리가 빠져 있는 경우 번들 생성 전 사전 경고.
   - **호스트 + 멀티 Repo 오버레이**: 호스트의 `rpmdb.sqlite`(설치본)와 통합 Repo 그래프(가용본)를 겹쳐 최소 패치 번들(`tar.gz`)과 서비스 재시작 영향도를 한 번에 산출.

