# rhel-server

취약점 매칭(`.sqlite.zst`/`JSON`), 의존성/제거 영향도 분석, 로컬 Repo 메타데이터 캐시(`repocache.sqlite`), 오프라인 번들 생성, 에이전트 제어 및 Audit 로그를 제공하는 **중앙 분석 서버 (`rhel-sec-server`)** 입니다.

## 주요 REST API
- **헬스 & 동적 핫리로드**:
  - `GET /api/v1/health`: 현재 Sec-DB 버전/백엔드(`sqlite.zst`/`sqlite`/`json`)/SHA-256, Repo 목록, Audit 체인 무결성 조회
  - `POST /api/v1/secdb/reload`: Sec-DB 무중단 핫리로드 (`rhel-secdb-builder --reload-url` 호환, SHA-256 검증)
  - `GET /api/v1/secdb/blast-radius?pkg=<name>&cve=<cve>`: SQLite Layer-1 전역 역의존 Blast Radius 조회
- **로컬 Repo 메타데이터 미러 캐시 & SQLite 카탈로그 (`rhel-repocache`)**:
  - `GET /api/v1/repocache/sources`: 캐싱된 원격/로컬 Repo 목록, 우선순위, `primary_sha256`, 패키지 수 조회
  - `POST /api/v1/repocache/sync`: 원격 HTTP 또는 로컬 Repo 증분 동기화 (`primary_sha256` 일치 시 `cache_hit=true`) 및 교차 저장소 의존성 재계산
  - `GET /api/v1/repocache/packages?q=<검색어>&repo=<repo_id>&arch=<arch>`: `srpm_name`·`download_url`·`pkg_sha256` 포함 SQL 검색
  - `POST /api/v1/repocache/plan`: 전이 의존성 다운로드 매니페스트, 교차 Repo 엣지, 역의존 Blast Radius, 미러 누락 라이브러리 조회
- **스캔 · 제거 안전성 · 오프라인 번들 · 컨트롤 플레인**:
  - `POST /api/v1/scans` (JSON), `POST /api/v1/scans/rpmdb` (원본 `rpmdb.sqlite` 바이너리)
  - `GET /api/v1/scans/{id}/{summary,graph,unused}`, `POST /api/v1/scans/{id}/{impact,removal-impact,reanalyze,bundle/plan,bundle/download}`
  - `POST /api/v1/tokens/enrollment`, `POST /api/v1/agents/enroll`, `GET /api/v1/agents`, `POST /api/v1/agents/{id}/revoke`
  - `GET/POST /api/v1/jobs`, `GET /api/v1/audit`

## 테스트
```bash
cargo test -p rhel-server
```
