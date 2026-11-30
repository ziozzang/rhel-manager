# rhel-repocache

원격(HTTP/HTTPS) 및 로컬 YUM/DNF 저장소의 `repomd.xml` + `primary.xml(.gz|.zst)` 메타데이터를 **로컬 디스크에 미러 캐싱(`raw/<repo_id>/repodata/`)** 하고, 정규화된 **SQLite 카탈로그(`repocache.sqlite`)** 로 가공해 교차 저장소 의존성과 다운로드 매니페스트를 고속 조회하는 크레이트입니다.

## 아키텍처 (2-Tier Cache & SQLite Catalog)
1. **Tier 1 — Raw Repodata 디스크 캐시 (`raw/<repo_id>/repodata/`)**
   - `repomd.xml`의 `<data type="primary">` SHA-256을 기존 `repo_sources.primary_sha256`과 비교해 변경이 없으면 재다운로드·재파싱을 건너뛰는 **O(1) 증분 동기화(`cache_hit = true`)** 수행
2. **Tier 2 — 정규화 SQLite DB (`repocache.sqlite`, WAL 모드)**
   - `repo_sources`: 저장소 URL, 우선순위(`priority`), 활성 여부, `primary_sha256`, 패키지 수, 동기화 시각
   - `repo_packages`: `nevra`, `srpm_name`(소스 RPM 매핑), `location_href`, `pkg_sha256`, `size_bytes`, `summary`
   - `repo_provides` / `repo_requires`: 버전 제약(`GE`, `EQ`, `LE` 등) 포함 capability 테이블
   - `repo_resolved_deps` / `repo_missing_deps`: 전체 활성 저장소 우선순위와 RPM EVR 비교를 반영해 사전 계산된 **교차 저장소 의존성 엣지** 및 **미러 누락 의존성(예: CRB 미동기화)** 테이블

## 테스트
```bash
cargo test -p rhel-repocache
```
