# rhel-server

취약점 매칭, 의존성/제거 영향도 분석, 오프라인 번들 생성, 에이전트 제어, 동적 DB/Repo 핫리로드를 제공하는 **중앙 분석 서버 (`rhel-sec-server`)** 입니다.

## 주요 REST API
- **헬스 & 동적 핫리로드**:
  - `GET /api/v1/health`: 현재 Sec-DB 버전/SHA-256, Repo 목록, Audit 체인 무결성 조회
  - `POST /api/v1/secdb/reload`: `rhel-secdb-builder --reload-url` 호환 Sec-DB 무중단 핫리로드(SHA-256 검증)
  - `POST /api/v1/repos/reload`: 로컬 `BaseOS`/`AppStream` 저장소 무중단 재인덱싱
- **스캔 & 분석**:
  - `POST /api/v1/scans` (JSON), `POST /api/v1/scans/rpmdb` (원본 `rpmdb.sqlite` 바이너리)
  - `GET /api/v1/scans/{id}/{summary,graph,unused}`
  - `POST /api/v1/scans/{id}/{impact,removal-impact,reanalyze,bundle/plan,bundle/download}`
- **컨트롤 플레인 & Audit**:
  - `POST /api/v1/tokens/enrollment`, `POST /api/v1/agents/enroll`, `GET /api/v1/agents`, `POST /api/v1/agents/{id}/revoke`
  - `GET/POST /api/v1/jobs`, `GET /api/v1/agents/{id}/jobs/next`, `POST /api/v1/jobs/{id}/report`
  - `GET /api/v1/audit`

## 실행 및 테스트
```bash
cargo test -p rhel-server
./target/release/rhel-sec-server --addr 0.0.0.0:8080 --reload-token <secret>
```
