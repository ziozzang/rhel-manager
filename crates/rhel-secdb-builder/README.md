# rhel-secdb-builder

Red Hat CSAF, CPE 매핑, YUM/DNF `repodata`를 수집해 `.sqlite.zst` Sec-DB와 `.sha256` 사이드카를 생성하고 분석 서버에 핫리로드를 통지하는 빌더 CLI입니다.

## 판본을 만들어 옮기고 선택하기

`rhel-secdb build`는 수집한 공지와 함께 만든 시각(UTC), 출처, 판본을 데이터베이스 안에 기록합니다. 기존 `build-all` 명령도 사용할 수 있습니다. `stats`로 기록을 확인합니다.

```sh
rhel-secdb build --output el9.sqlite.zst --rhel-versions 9 --edition el9-2026-12-03 --source 'Red Hat CSAF / UBI 9'
rhel-secdb stats --db el9.sqlite.zst
rhel-secdb export --db el9.sqlite.zst --output current.secdb --sequence 42 \
  --trust-dir /etc/rhel-manager --signing-key /run/secrets/secdb-release.seed
rhel-secdb import current.secdb --server http://127.0.0.1:8080
rhel-secdb list
rhel-secdb refresh current.secdb --force
rhel-secdb switch "$EDITION_SHA256"
```

- **내보내기**는 위임받은 Ed25519 서명 키(운영자 소유, 권한 0600, 원시 32바이트)와 현재 신뢰 정책을 사용합니다. 파일 첫 줄은 판본의 순번·유효기간·SHA-256·바이트 수를 담은 서명 문서입니다. 줄바꿈 다음부터 파일 끝까지가 원본 DB입니다. 서버가 받을 수 있는 DB 크기는 최대 128 MiB입니다.
- **가져오기**는 현재 정책으로 서명, 만료 시각, 해시와 크기를 확인합니다. 서버마다 마지막으로 받아들인 순번보다 큰 순번을 써야 합니다. 성공하면 자료가 보관되고 즉시 활성화됩니다. 서버에는 `RHEL_TRUST_DIR`로 신뢰 디렉터리를 지정하고, 클라이언트에는 쓰기 권한을 가진 `RHEL_RELOAD_TOKEN`을 환경으로 제공합니다. `--server` 기본값은 로컬 8080 포트입니다.
- **다시 읽기**는 서버의 `RHEL_SECDB_IMPORT_DIR`에 놓은 서명 파일을 읽습니다. 디렉터리 기본값은 서버 `--secdb` 파일이 있는 곳이고 파일 이름 기본값은 `current.secdb`입니다. 일반 모드도 파일을 검증하며 같은 판본이면 기존 판정 자료를 재사용합니다. `--force`를 주면 파일로부터 판정 자료와 보관 사본을 다시 만듭니다.
- **바꿔 쓰기**에는 `list`의 전체 SHA-256을 사용합니다. 서버는 보관본 해시를 다시 확인하고 선택을 저장합니다. 이후 판정과 재시작에 선택이 반영되고, 새 파일을 받아들이는 순번 기준도 유지됩니다. 처음 기동한 서버는 배포된 기본 자료를 표시합니다. 서명 반입한 판본부터 목록에서 다시 선택할 수 있습니다.
- **웹**의 운영 콘솔에서 보안 자료 관리 링크(`/secdb`)를 열면 활성 판본과 해시를 보고 파일을 가져오거나 다시 읽고 선택할 수 있습니다. 화면의 내보내기는 선택한 판본에 보관된 원래 서명을 포함합니다. 기존 서버에서 이관한 판본의 서명 파일을 보관하려면 새 순번으로 한 번 가져옵니다.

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

외부망 작업자는 CLI의 collect 하위 명령 또는 라이브러리 함수 `sources::collect(feed, collected_at, new_path)`를 호출합니다. 성공하면 UTF-8 JSON Lines 파일 하나를 게시하고 공지 개정 수를 돌려줍니다. 수집기는 공개 HTTPS 주소만 사용합니다. 서명, 내부 DB 게시, 설치 계획 작성은 후속 단계의 책임입니다.

```rust,no_run
use rhel_secdb_builder::sources::{collect, Feed, SourceError};
use std::path::Path;

fn collect_vex() -> Result<usize, SourceError> {
    collect(
        Feed::CsafVex { cve: "CVE-2024-3094" },
        jiff::Timestamp::now(),
        Path::new("CVE-2024-3094.jsonl"),
    )
}
```

| 입력 | 수집 단위 |
|---|---|
| `CsafVex`, `CsafChanges` | 단일 VEX 또는 기준 UTC 시각 이후 Red Hat VEX·권고 변경 및 삭제 목록. 기준 시각은 미포함입니다. 손상 문서는 1,000건당 한 건까지 허용하며 소량 변경에는 한 건까지 허용합니다. 모두 손상됐으면 실패합니다. 제외 경로와 사유는 헤더에 남습니다. |
| `Kev { previous }` | CISA 전체 목록. 이전에 검증한 CISA JSON이나 이 수집기가 만든 직전 KEV 파일을 주면 등재 해제된 CVE의 철회 행도 생성합니다. |
| `Epss { date }` | FIRST가 안내하는 공식 보관소에서 지정 날짜의 전체 CSV 압축 파일을 받습니다. 점수와 백분위를 원래 십진 문자열로 보존합니다. |
| `Osv { ecosystem }`, `RustSec`, `GoVulnDb` | OSV의 생태계 ZIP, crates.io ZIP의 RUSTSEC 공지, Go 공식 ZIP. 철회 시각과 원문을 보존합니다. |
| `Ghsa`, `Nvd` | GitHub 검토 공지의 다음 페이지 링크, NVD의 시작 위치와 전체 건수를 따라갑니다. NVD의 CPE 조건식과 발행 기관별 지표는 참고 자료입니다. |

첫 줄의 `schema_version=1`, `schema=rhel-manager/source-revisions/v1`을 확인합니다. `mode=snapshot`은 지정 출처·범위의 전체 수집, `mode=revisions`는 지정한 문서 또는 변경분입니다. `count`는 이후 개정 행 수이며 `collected_us`는 UTC Unix 마이크로초입니다. 본문은 공지 ID와 발행 수정 시각순입니다. 임시 파일을 같은 디렉터리에서 완성한 뒤 새 이름으로 한 번만 게시합니다.

- 각 개정에는 `source`, `advisory`, `modified_us`, `withdrawn`, 원문 UTF-8 문자열 `raw`, 전체 `facts`, 출처별 `source_facts`가 있습니다. NVD의 원문 단위는 API의 `{"cve": ...}` 항목입니다. EPSS의 원문 단위는 CSV 한 행이며 모델 버전과 발행 시각을 함께 저장합니다. KEV 삭제와 CSAF 삭제에는 삭제 근거를 나타내는 JSON을 넣습니다.
- 반입기는 서명 확인 뒤 각 `facts[]`의 `vulnerabilities[]`에 대해 같은 그룹의 `metrics/products/ranges`를 전달합니다. PR #19의 `evidence::Revision`과 `Facts`에 대응하며, 수집 시각은 헤더에서 가져옵니다. 출처 식별자는 `CSAF/KEV/EPSS/OSV/GHSA/RustSec/GoVulnDB/NVD`입니다. 제품 상태·생태계 문자열은 core의 `as_str()` 철자를 사용합니다.
- 개정 한 건은 그 출처와 공지의 **전체** 입장입니다. 새 개정에서 사라진 제품·조치와 이전 CVE 별칭을 남기지 않아야 합니다. 삭제 공지가 CVE를 열거하지 않을 때는 기존 공지의 CVE 연결 전체에 철회를 반영합니다. 더 늦게 수집한 과거 개정이 최신 입장을 대체하지 않도록 발행 시각을 비교합니다.
- `Exact`는 열거된 버전 하나, `Interval`은 양 끝의 포함 여부와 무한 경계를 나타냅니다. `Git`은 저장소와 커밋 이벤트 원문을 담습니다. 자동 변환이 지원되지 않는 조건은 원문과 `unprojected` 개수로 남습니다. 패치 가능한 RPM의 출처는 Red Hat 제품 진술입니다.
- 일반 응답 64 MiB, 개별 문서 16 MiB, ZIP 256 MiB, ZIP 전체 해제 2 GiB, 생성 파일 본문 16 GiB가 상한입니다. 공개 피드가 한도를 넘으면 그 실행은 실패합니다. 출력 디렉터리에는 정렬용 파일과 게시용 파일, 재개용 응답 저장소(최대 16 GiB)가 함께 생깁니다.

### 기간을 지정한 수집과 재개

```sh
rhel-secdb collect --timeout-seconds 80 --output nvd.jsonl nvd --since 2026-11-23T14:17:20Z --until 2026-11-23T14:17:22Z
rhel-secdb collect --timeout-seconds 80 --output ghsa.jsonl ghsa --since 2025-08-12T21:44:24Z --until 2025-08-12T21:44:26Z
```

NVD와 GHSA는 양 끝을 포함한 UTC 수정 시각 범위(최대 120일)를 받을 수 있습니다. 다음 수집의 시작 시각에 직전 종료 시각을 사용하면 경계의 개정도 다시 확인합니다. 전체 수집과 CSAF 변경 수집도 기본 시간 예산 10분을 적용합니다. HTTP 요청 하나는 최대 60초입니다. 대기 시간이 남은 예산이나 60초를 넘으면 종료합니다. 할당량이 회복된 뒤 같은 명령과 출력 이름으로 실행하면 이전에 받은 페이지를 재사용합니다. 완성된 출력은 덮어쓰지 않습니다. 출력 경로는 수집 계정이 관리하는 디렉터리를 사용합니다. 새로 수집하려면 새 출력 이름을 지정합니다. 재개 파일은 해당 작업의 전체 게시 후 정리합니다.

Maven 구간은 점으로 나눈 숫자 버전과 단일 한정자·숫자 빌드를 비교합니다. 지원하지 않는 복합 표기는 원문과 누락 개수에 남습니다. 패키지를 특정할 수 없는 Git 구간은 출처 자료의 `git_ranges`에 따로 보존합니다.

워크스페이스 기본 잠금 파일은 통합 시 갱신해야 합니다. 버전을 고정한 뒤 `cargo test --locked -p rhel-secdb-builder`를 실행합니다. PR #19의 반입 라이브러리와 실제 개정 대체를 검증하려면 별도 체크아웃을 지정합니다.

```sh
crates/rhel-secdb-builder/tests/interop/check.sh /path/to/pr19/crates/rhel-secdb-core
```
