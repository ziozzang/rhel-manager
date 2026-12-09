# rhel-manager — RHEL Security Patch, Sec-DB & Dependency Analyzer

RHEL (8 / 9 / 10+) 호스트 스캐너, 분석 서버/웹 UI, 오프라인 패치 번들러, 그리고 Red Hat 공식 CSAF 2.0 + `repodata` 자동 수집·빌드(`.sqlite.zst`) 파이프라인을 하나로 통합한 Rust Cargo Workspace입니다.

## Workspace 크레이트 구조

```text
rhel-manager/
├── Cargo.toml
├── Makefile
├── Dockerfile / docker-compose.yml
├── web/index.html
├── data/
└── crates/
    ├── rhel-core/            # 제로 디펜던시 공용 모델, JSON 파서, rpmvercmp, SHA-256
    ├── rhel-secdb/           # JSON 기반 Sec-DB 매칭 엔진 (로컬 PoC / 서버 연동)
    ├── rhel-graph/           # 패키지 의존성 그래프(DAG), Blast Radius, 서비스 재시작 순서
    ├── rhel-bundler/         # 오프라인 RPM 패치 번들러 (.tar.gz + SHA256SUMS + install.sh)
    ├── rhel-scanner/         # 정적 호스트 스캐너 (`rhel-sec-scanner`)
    ├── rhel-server/          # 분석 서버 & 내장 웹 UI (`rhel-sec-server`)
    ├── rhel-secdb-core/      # SQLite 3 스키마, `.sqlite.zst` 아카이브 I/O, rpmvercmp, CVE/Blast Radius 쿼리
    └── rhel-secdb-builder/   # 자동 다운로드·스트리밍 파싱·증분 동기화 CLI (`rhel-secdb`)
```

## 통합 빌드와 검증

서버에서 사용하는 libsolv와 Python 바인딩, DNF 대조용 컨테이너가 필요합니다. Linux 빌드 호스트에 CMake, C 컴파일러, expat·zlib 개발 파일, 시스템 Python의 solv 모듈과 Docker를 설치한 뒤 저장소 루트에서 실행합니다.

```bash
export LIBSOLV_PREFIX="$PWD/target/native-solv"
scripts/dev/build-server-solv.sh "$LIBSOLV_PREFIX"
cargo build --workspace --locked
scripts/dev/test-workspace-el.sh
```

에이전트의 정적 빌드는 서버 라이브러리와 분리돼 있습니다. 두 musl 타깃을 설치한 뒤 `cargo build --release --locked --target <target> -p rhel-scanner -p rhel-agent-exec`로 빌드합니다. AArch64 교차 빌드에는 대상용 C 컴파일러와 링커가 필요합니다. EL 세 배포판의 종단 시험은 `scripts/dev/test-enrollment-dry-run.sh`에서 재현할 수 있습니다. 이 시험은 서버와 SQLite까지 컨테이너에서 실행하기 위해 x86_64 musl용 정적 libsolv 경로를 사용합니다.

### 노드 등록부터 서명 계획 수령까지

서버 관리자는 루트 공개키를 `root.pub`, 루트가 서명한 현재 정책을 `policy.json`에 배치합니다. HTTP 서버의 `RHEL_TRUST_DIR`, 노드 서버의 `trust_dir`, 실행기의 설정 디렉터리는 각 프로세스에서 이 파일들을 읽을 수 있어야 합니다. 노드 인증서 발급용 CA와 계획 서명용 키에는 서로 다른 역할이 있습니다.

1. 서버 설정에는 등록 주소와 상호 TLS 주소, DNS 이름, CA 파일, 노드 명부 DB와 제어 DB를 지정합니다. 승인 기록을 작성하는 관리 프로그램과 노드 서버가 같은 제어 DB를 사용해야 합니다. 최초 발급 CA를 `rhel-node-server SERVER.json activate-ca`로 활성화하고 `rhel-node-server SERVER.json`으로 서비스합니다.
2. 호스트를 배포 그룹에 등록한 뒤 제어 등록 토큰을 발급합니다. `rhel-node-server SERVER.json invite HOST INVITATION.json`으로 해당 호스트용 초대 파일을 만듭니다. 노드에 CA 지문, 권한이 제한된 상태 디렉터리, 실행기 소켓을 설정하고 `rhel-sec-scanner node enroll NODE.json INVITATION.json CONTROL_TOKEN_FILE`을 실행합니다.
3. 스캔 결과를 `rhel-sec-scanner node inventory NODE.json SCAN.json`으로 전송합니다. 운영 서버에서 승인된 계획에 위임 키로 서명하는 명령은 `rhel-node-server SERVER.json sign-approved CAMPAIGN KEYFILE`입니다. 키 파일은 소유자만 읽을 수 있는 32바이트 원본 키입니다. 서명이 끝난 계획은 `rhel-sec-scanner node poll NODE.json`으로 받아 실행기 소켓에 전달합니다. 실행기는 서비스 설정의 저장소 메타데이터와 예상 변경 해시를 실제 DNF 결과와 비교하고 수령·결과를 서버에 기록합니다.

서버의 `rhel-repository-plan mirror POLICY.toml ID=PRIMARY ...`는 미러에 필요한 RPM을 계산합니다. `rhel-repository-plan preview INPUT.json`은 고정 저장소의 변경 목록과 해시를 출력합니다. 실행 가능한 설정·호출 예는 [종단 시험](crates/rhel-secdb-builder/tests/el_delivery.rs), 통합된 PR 및 교차 리뷰 판단은 [통합 검토 원장](docs/design/integration-review-ledger.md)에 있습니다.

## 1. Sec-DB 자동 다운로드·빌드 (`rhel-secdb`)

Red Hat 공식 CSAF 2.0 VEX/Advisories(`.tar.zst` 메모리 스트리밍, 원본 JSON 디스크 미추출), `repository-to-cpe.json`, RHEL/UBI 및 서드파티 `repodata`를 수집해 단일 압축 파일(`.sqlite.zst`)만 최종 산출물로 남깁니다.

```bash
# RHEL 9 메인스트림 전체 자동 빌드 (UBI 9 repodata + CSAF VEX/Advisories + Repo-to-CPE)
./target/release/rhel-secdb build-all --rhel-versions 9 -o rhel9-secdb.sqlite.zst

# RHEL 9 + 10 메인스트림 통합 빌드
./target/release/rhel-secdb build-all --rhel-versions 9,10 -o rhel-9-10-secdb.sqlite.zst

# 순수 Sec-DB만 빌드 (repodata 제외)
./target/release/rhel-secdb build-all --skip-repodata -o rhel9-secdb-only.sqlite.zst

# RHEL 호스트 추출 repodata 로컬 디렉터리 또는 커스텀/서드파티 리포지토리 지정
./target/release/rhel-secdb build-all --repodata-dir /path/to/dnf-cache -o rhel9-full.sqlite.zst
./target/release/rhel-secdb build-all \
  --repo-url ubi-9-baseos=https://cdn-ubi.redhat.com/content/public/ubi/dist/ubi9/9/x86_64/baseos/os \
  --repo-url docker-ce=https://download.docker.com/linux/rhel/9/x86_64/stable \
  -o rhel9-with-docker.sqlite.zst

# 마이너 고정 EUS/E4S CPE까지 포함
./target/release/rhel-secdb build-all --include-eus -o rhel9-eus-secdb.sqlite.zst

# changes.csv 기반 증분 동기화 (.sqlite.zst 자동 해제 -> 업서트 -> 원자적 재압축)
./target/release/rhel-secdb sync --db rhel9-secdb.sqlite.zst --incremental

# 취약점 판별 / 역방향 Blast Radius / 통계 조회 (.sqlite.zst 직접 입력 지원)
./target/release/rhel-secdb check-cve --db rhel9-secdb.sqlite.zst --nevra openssl-1:3.0.7-27.el9_4.x86_64
./target/release/rhel-secdb blast-radius --db rhel9-secdb.sqlite.zst --pkg openssl
./target/release/rhel-secdb stats --db rhel9-secdb.sqlite.zst
```

## 2. 분석 서버 & 호스트 스캐너 실행

HTTP 서버는 기본으로 같은 컴퓨터의 `127.0.0.1:8080`에서 접속을 받습니다. 다른 주소에서 받을 때는 서버의 `--addr`, Make의 `SERVER_ADDR`, Docker Compose의 호스트 공개 주소 `RHEL_HTTP_PUBLISH_ADDR`를 지정합니다.

| 서버 환경변수 | 기본값 | 적용 범위 |
|---|---:|---|
| `RHEL_HTTP_BODY_BYTES` | 2 MiB | 일반 요청 본문 |
| `RHEL_HTTP_SCAN_BYTES` | 16 MiB | 스캔 JSON과 RPM 데이터베이스 |
| `RHEL_HTTP_SECDB_BYTES` | 2 GiB + 4 MiB + 1바이트 | 서명 데이터베이스 반입. 원본 DB에는 형식 상한 2 GiB도 적용 |
| `RHEL_HTTP_HEADER_BYTES` / `RHEL_HTTP_HEADER_COUNT` | 64 KiB / 64개 | 요청 줄을 포함한 머리글 전체 크기와 머리글 개수 |
| `RHEL_HTTP_READ_SECS` / `RHEL_HTTP_WRITE_SECS` | 각각 30초 | 요청 수신 전체와 응답 전송 전체 |
| `RHEL_HTTP_CONNECTIONS` | 32개 | 동시에 처리하는 연결 |

설정값은 양의 정수이며 크기는 바이트로 입력합니다. 서버는 크기를 넘긴 본문에 HTTP 413을 응답하고 동시 연결 수를 넘긴 새 연결은 즉시 닫습니다.

```bash
# 분석 서버 + 웹 UI 실행 (http://localhost:8080)
make run

# 스캐너로 호스트 스캔 업로드 테스트
./target/release/rhel-sec-scanner \
  --mock-file data/samples/rhel9-prod-web01.json \
  --hostname rhel9-stage-api02.internal \
  --server http://localhost:8080
```

### 서버 실행 파일 갱신

`--self-update`는 선택된 배포 파일과 같은 위치에서 파일명에 `.sig`를 붙인 서명 문서를 읽습니다. 발행자는 `rhel_crypto::ServerRelease`에 버전, 운영체제, CPU 종류, 배포 파일명, 배포 파일과 압축을 푼 실행 파일의 SHA-256, 유효 기간을 넣고 `Document::sign`과 `rhel_crypto::encode`로 문서를 만듭니다. 루트가 서명한 정책에서 이 키의 역할은 `server_release`여야 합니다. 보안자료를 서명하는 `bundle` 키에는 실행 파일 배포 권한이 없습니다.

CLI는 `RHEL_TRUST_DIR` 또는 기본 경로 `~/.config/rhel-manager/trust/`에서 현재 정책을 확인합니다. 서명과 내용이 일치해야 실행 파일을 교체합니다. `--rollback-update`도 백업과 함께 보관된 서명을 현재 정책으로 다시 검증합니다. 처음 설치한 실행 파일에 서명 기록이 없으면 자동 복원은 거부됩니다. 웹에서는 실행 파일 교체와 복원을 계속 차단합니다.
