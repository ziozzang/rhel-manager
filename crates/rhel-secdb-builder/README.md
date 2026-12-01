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

## 외부 피드의 서명 반입용 입력

외부망 작업자는 라이브러리 함수 `sources::collect(feed, collected_at, new_path)`를 호출합니다. 성공하면 UTF-8 JSON Lines 파일 하나를 게시하고 공지 개정 수를 돌려줍니다. 수집기는 공개 HTTPS 주소만 사용합니다. 서명, 내부 DB 게시, 설치 계획 작성은 후속 단계의 책임입니다.

```rust,no_run
use rhel_secdb_builder::sources::{collect, Feed, SourceError};
use std::path::Path;

fn collect_vex() -> Result<usize, SourceError> {
    collect(
        Feed::CsafVex { cve: "CVE-2024-3094" },
        chrono::Utc::now(),
        Path::new("CVE-2024-3094.jsonl"),
    )
}
```

| 입력 | 수집 단위 |
|---|---|
| `CsafVex`, `CsafChanges` | 단일 VEX 또는 기준 UTC 시각 이후 Red Hat VEX·권고 변경 및 삭제 목록. 기준 시각은 미포함입니다. 손상 문서가 0.1% 이하이면 경로와 사유를 헤더에 남기고, 초과하면 게시 전에 실패합니다. |
| `Kev { previous }` | CISA 전체 목록. 이전에 검증한 CISA JSON이나 이 수집기가 만든 직전 KEV 파일을 주면 등재 해제된 CVE의 철회 행도 생성합니다. |
| `Epss { date }` | FIRST가 안내하는 공식 보관소에서 지정 날짜의 전체 CSV 압축 파일을 받습니다. 점수와 백분위를 원래 십진 문자열로 보존합니다. |
| `Osv { ecosystem }`, `RustSec`, `GoVulnDb` | OSV의 생태계 ZIP, crates.io ZIP의 RUSTSEC 공지, Go 공식 ZIP. 철회 시각과 원문을 보존합니다. |
| `Ghsa`, `Nvd` | GitHub 검토 공지의 다음 페이지 링크, NVD의 시작 위치와 전체 건수를 따라갑니다. NVD의 CPE 조건식과 발행 기관별 지표는 참고 자료입니다. |

첫 줄의 `schema_version=1`, `schema=rhel-manager/source-revisions/v1`을 확인합니다. `mode=snapshot`은 지정 출처·범위의 전체 수집, `mode=revisions`는 지정한 문서 또는 변경분입니다. `count`는 이후 개정 행 수이며 `collected_us`는 UTC Unix 마이크로초입니다. 본문은 공지 ID와 발행 수정 시각순입니다. 임시 파일을 같은 디렉터리에서 완성한 뒤 새 이름으로 한 번만 게시합니다.

- 각 개정에는 `source`, `advisory`, `modified_us`, `withdrawn`, 원문 UTF-8 문자열 `raw`, 전체 `facts`, 출처별 `source_facts`가 있습니다. NVD의 원문 단위는 API의 `{"cve": ...}` 항목입니다. EPSS의 원문 단위는 CSV 한 행이며 모델 버전과 발행 시각을 함께 저장합니다. KEV 삭제와 CSAF 삭제에는 삭제 근거를 나타내는 JSON을 넣습니다.
- 반입기는 서명 확인 뒤 각 `facts[]`의 `vulnerabilities[]`에 대해 같은 그룹의 `metrics/products/ranges`를 전달합니다. PR #19의 `evidence::Revision`과 `Facts`에 대응하며, 수집 시각은 헤더에서 가져옵니다. 출처 식별자는 `CSAF/KEV/EPSS/OSV/GHSA/RustSec/GoVulnDB/NVD`입니다. 제품 상태·생태계 문자열은 core의 `as_str()` 철자를 사용합니다.
- 개정 한 건은 그 출처와 공지의 **전체** 입장입니다. 새 개정에서 사라진 제품·조치와 이전 CVE 별칭을 남기지 않아야 합니다. 삭제 공지가 CVE를 열거하지 않을 때는 기존 공지의 CVE 연결 전체에 철회를 반영합니다. 더 늦게 수집한 과거 개정이 최신 입장을 대체하지 않도록 발행 시각을 비교합니다.
- `Exact`는 열거된 버전 하나, `Interval`은 양 끝의 포함 여부와 무한 경계를 나타냅니다. `Git`은 저장소와 커밋 이벤트 원문을 담습니다. 자동 변환이 지원되지 않는 조건은 원문과 `unprojected` 개수로 남습니다. 패치 가능한 RPM의 출처는 Red Hat 제품 진술입니다.
- 일반 응답 64 MiB, 개별 문서 16 MiB, ZIP 256 MiB, ZIP 전체 해제 2 GiB, 생성 파일 본문 16 GiB가 상한입니다. 공개 피드가 한도를 넘으면 그 실행은 실패합니다. 임시 저장 공간은 출력 크기의 약 두 배가 필요할 수 있습니다.

크레이트 전용 잠금 파일로 재현하려면 저장소 루트에서 다음 명령을 컨테이너 안에서 실행합니다. Cargo 1.97 이상에서 잠금 파일 경로를 선택할 수 있습니다.

```bash
export CARGO_RESOLVER_LOCKFILE_PATH="$PWD/crates/rhel-secdb-builder/Cargo.lock"
cargo test --locked -p rhel-secdb-builder
cargo clippy --locked -p rhel-secdb-builder --all-targets --all-features --no-deps -- -D warnings
cargo fmt -p rhel-secdb-builder --check
```
