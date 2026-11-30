# rhel-secdb-builder

Red Hat CSAF, CPE 매핑, YUM/DNF `repodata`를 수집해 `.sqlite.zst` Sec-DB와 `.sha256` 사이드카를 생성하고 분석 서버에 핫리로드를 통지하는 빌더 CLI입니다.

## 주요 모듈
- `ingest_csaf`: Red Hat CSAF 보안 권고 스트리밍 수집
- `ingest_cpe`: CPE ↔ RHEL 저장소 매핑
- `ingest_repodata`: `BaseOS`/`AppStream` 메타데이터 수집
- `notify`: `.sha256` 사이드카 생성 및 `POST /api/v1/secdb/reload` 웹훅 트리거 (`--reload-url`)

## 테스트
```bash
cargo test -p rhel-secdb-builder
```
