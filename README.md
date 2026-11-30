# RHEL Security Patch & Dependency Analyzer (Local PoC)

외부 라이브러리 의존성 없이 **순수 Go 표준 라이브러리(`CGO_ENABLED=0`)** 로 구성한 RHEL 보안 취약점 매칭 · 의존성 영향도 그래프 · 오프라인 RPM 패치 번들러 PoC입니다.

## 구성 요소

0. **정적 스캐너 (`cmd/scanner`, `rhel-sec-scanner`)**
   - Linux(RHEL)용 단일 정적 바이너리로 크로스 컴파일 (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64`)
   - 대상 RHEL 서버에서 `rpm -qa`, `rpm -qR`, `rpm -q --provides`를 수집해 JSON 생성 또는 분석 서버로 HTTP POST 업로드
   - 비-RHEL 로컬 테스트용 `--mock-file` 옵션 지원
1. **분석 서버 & 의존성 영향도 그래프 (`cmd/server`, `rhel-sec-server`)**
   - `internal/rpmver`: 표준 RPM `rpmvercmp`(Epoch:Version-Release) 비교 엔진
   - `internal/secdb`: RHSA / RHEA + CVE + CVSS v3.1 + CISA KEV(실제 악용/오남용) + EPSS 매칭 및 리스크 스코어링
   - `internal/graph`: 패키지 간 의존성 그래프(DAG) 생성, 업그레이드 시 하위 의존 패키지·상위 역의존(Blast Radius)·재시작 필요 systemd 서비스·설치 순서 계산
   - 외부 CDN 없는 내장 웹 UI (`cmd/server/web/index.html`)
2. **오프라인 Repo 패치 번들러 (`internal/bundler`)**
   - `data/repos/` 하위의 로컬 저장소(`BaseOS`, `AppStream`, 또는 사용자 정의 디렉토리)의 `repodata/primary.xml`(.xml.gz 포함) 인덱싱
   - 선택한 취약 패키지의 전이 의존성까지 자동 추출하여 `rpms/*.rpm`, `manifest.json`, `SHA256SUMS`, `install.sh`(`rpm -Uvh --test` / `rpm -Uvh`)를 단일 `.tar.gz`로 패키징

## 빠른 실행 (로컬 바이너리)

```bash
# 1) 로컬(macOS/Linux) 바이너리 빌드 및 서버 실행
make run
# 브라우저에서 http://localhost:8080 접속

# 2) 다른 터미널에서 스캐너로 호스트 스캔 업로드 테스트
./bin/rhel-sec-scanner \
  --mock-file data/samples/rhel9-prod-web01.json \
  --hostname rhel9-stage-api02.internal \
  --server http://localhost:8080
```

## RHEL 서버 배포용 정적 바이너리 빌드

```bash
make build-linux
# 생성물: bin/rhel-sec-scanner-linux-amd64, bin/rhel-sec-scanner-linux-arm64
```

대상 RHEL 서버에서 실행:
```bash
./rhel-sec-scanner-linux-amd64 --server http://<분석서버>:8080
# 또는 폐쇄망에서 JSON 파일만 추출 후 웹 UI에서 업로드
./rhel-sec-scanner-linux-amd64 --out host-scan.json
```

## 컨테이너 실행 (Docker / Podman)

```bash
docker compose up --build
```
실제 운영 시 `docker-compose.yml`의 `./data/repos` 볼륨에 사내 미러링된 RHEL `BaseOS` / `AppStream` 디렉토리를 마운트하면 즉시 연동됩니다.
