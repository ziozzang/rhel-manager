# rhel-repocache

원격(HTTP/HTTPS) 및 로컬 YUM/DNF 저장소의 `repomd.xml` + `primary.xml(.gz|.zst)` 메타데이터와 RPM 페이로드를 로컬 디스크에 캐싱하고, **정규화·최적화된 SQLite 3 카탈로그(`repocache.sqlite`, v2)** 로 컴파일하여 서버의 단일 진실 공급원(Single Source of Truth)으로 동작하는 크레이트입니다.

## 아키텍처 (2-Tier Local Cache & Normalized SQLite v2 Engine)
1. **Tier 1 — Raw Repodata & 온디맨드 RPM 디스크 캐시**
   - `raw/<repo_id>/repodata/`: `repomd.xml`의 `<data type="primary">` SHA-256을 기존 `repo_sources.primary_sha256`과 비교해 변경이 없으면 다운로드·XML 파싱을 완전히 건너뛰는 **O(1) 증분 동기화(`cache_hit = true`)** 수행
   - `packages/<repo_id>/<filename>.rpm`: 오프라인 패치 번들(`.tar.gz`) 생성 시 필요한 RPM만 로컬에 온디맨드 캐싱하고 `pkg_sha256`을 검증하여 재사용
2. **Tier 2 — 정규화·클러스터링 SQLite v2 카탈로그 (`repocache.sqlite`)**
   - `repo_sources` (`WITHOUT ROWID`): 저장소 URL, 우선순위(`priority`), 활성 여부, `primary_sha256`, 패키지 수, 동기화 시각
   - `repo_packages`: `nevra`, `srpm_name`, `location_href`, `pkg_sha256`, `size_bytes`, `summary` 및 복합 인덱스 `idx_rp_name_arch_repo`
   - `repo_capabilities`: `(name, flag, evr)` 중복 제거 사전 테이블 — 수만 개 패키지에 반복 등장하는 공유 라이브러리/기능 문자열 중복을 제거해 DB 용량 절감 및 정수 키 조인 수행
   - `repo_pkg_provides` / `repo_pkg_requires` (`WITHOUT ROWID`): `(pkg_id, cap_id)` 클러스터형 B-Tree 조인 테이블 + 역방향 커버링 인덱스(`idx_rpp_cap_pkg`, `idx_rpr_cap_pkg`) + 호환 SQL 뷰(`repo_provides`, `repo_requires`)
   - `repo_resolved_deps` / `repo_missing_deps` (`WITHOUT ROWID`): 전체 활성 저장소 우선순위 및 RPM EVR 비교를 반영해 사전 계산된 교차 저장소 의존성 그래프와 미러 누락 의존성
   - SQLite 튜닝: `WAL`, `synchronous = NORMAL`, `mmap_size = 256 MiB`, `cache_size = 64 MiB`, 동기화 직후 `ANALYZE` 및 `PRAGMA optimize` 자동 갱신

## 주요 기능
- `RepoCacheStore::sync_sources_with_settings`: 원격/로컬 저장소 증분 동기화 및 교차 의존성 그래프 재계산
- `RepoCacheStore::plan`: 저장소 간 전이적 의존성, 다운로드 매니페스트, 역방향 영향 반경(Blast Radius) SQL 조회
- `RepoCacheStore::plan_host_bundle`: 호스트 스캔(`HostScan`) 대비 업그레이드/신규 설치 대상 RPM 선별 및 온디맨드 페이로드 검증(`rhel-server` 인메모리 XML 중복 파싱 불필요)

## 테스트
```bash
cargo test -p rhel-repocache
```
