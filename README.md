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

## 빌드 및 전체 테스트

```bash
# 전체 8개 크레이트 단위 테스트
make test

# 전체 릴리즈 바이너리 빌드
# -> target/release/{rhel-sec-scanner, rhel-sec-server, rhel-secdb}
make build
```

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

```bash
# 분석 서버 + 웹 UI 실행 (http://localhost:8080)
make run

# 스캐너로 호스트 스캔 업로드 테스트
./target/release/rhel-sec-scanner \
  --mock-file data/samples/rhel9-prod-web01.json \
  --hostname rhel9-stage-api02.internal \
  --server http://localhost:8080
```
