# rhel-server

취약점 매칭(`.sqlite.zst`/`JSON`), 의존성/제거 영향도 분석, 설정 기반 외부·로컬 Repo 메타데이터 캐시(`repocache.sqlite`), 오프라인 번들 생성, 호스트 에이전트 패치/사후검증 제어 및 Audit 로그를 제공하는 **중앙 분석 서버 (`rhel-sec-server`)** 입니다.

## 1. 네이티브 프로세스 교체 · 세션 독립 데모나이즈 · Non-Root 강제 (`src/lifecycle.rs`)
- **기존 서버 감지 및 안전 종료 후 재기동 (`--replace`, 기본 활성)**:
  - `--pid-file` (`data/run/rhel-sec-server.pid`) 및 포트 스캔(`lsof`/`ss`)으로 기존 인스턴스를 감지하고, Linux `/proc/<pid>/{stat,comm,cmdline}` 또는 POSIX `ps`로 실행 바이너리가 `rhel-sec-server`인지 검증합니다 (OS PID 재사용 오종료 및 외부 프로그램 종료 차단).
  - `SIGTERM` 정상 종료 대기(`--stop-timeout-ms`, 기본 `5000ms`) → 미종료 시 `SIGKILL` 에스컬레이션 → 소켓 해제 대기(`bind_with_retry`) 후 새 PID 파일을 원자적으로 기록합니다.
- **콘솔 종료 후에도 유지되는 네이티브 데모나이즈 (`--daemon` / `--restart`)**:
  - Linux `libc` / macOS `libSystem` 네이티브 POSIX FFI(`setsid()`, `signal(SIGHUP, SIG_IGN)`, `umask(0o027)`)로 제어 터미널(`TTY = ?`/`??`)을 완전히 분리하고 `stdin`/`stdout`/`stderr`를 `/dev/null` 및 `--log-file`(`data/run/rhel-sec-server.log`)로 전환하여 SSH/콘솔 종료(`SIGHUP`) 시에도 데몬이 유지됩니다.
- **Non-Root 최소 권한 강제 (`--run-user <계정명|UID[:GID]>`)**:
  - 일반 계정 실행 시 즉시 `euid != 0`을 검증합니다.
  - `sudo`/root로 실행된 경우 `--run-user` (또는 `SUDO_UID`/`rhelsec`/`nobody`) 계정으로 런타임 디렉토리 소유권(`chown`)을 맞춘 뒤 `setgroups` → `setgid` → `setuid`로 영구 강등하며, `setuid(0)` 복귀 불가를 검증합니다. 대상 계정이 없으면 root 직접 구동을 차단합니다.

## 2. GitHub Releases & 내부망 자동 바이너리 업그레이드 (`src/updater.rs`, `data/config/updater.json`)
- **3가지 검사 모드**:
  - `github`: GitHub Releases REST API (`/repos/{owner}/{repo}/releases/latest`) 버전(SemVer) 비교 및 OS/아키텍처(`linux`/`macos`, `x86_64`/`aarch64`) 에셋 자동 선택
  - `internal`: 폐쇄망·내부망 릴리스 매니페스트 URL 또는 로컬/NFS 경로(`internal_manifest_url`) 기반 버전 검토 및 바이너리 교체
  - `disabled` 또는 `--skip-update-check` (`RHEL_SKIP_UPDATE=1`): 업데이트 검사 완전 생략(Skip)
- **무결성 검증 & 무중단 원자적 교체**:
  - `SHA-256` 해시(`digest`/`SHA256SUMS`/매니페스트) 및 실행 파일 매직 헤더(`ELF` / `Mach-O`) 검증 통과 시에만 기존 바이너리를 `.prev`로 백업하고 동일 디렉토리 `rename(2)`로 원자적 교체합니다 (Linux `ETXTBSY` 회피 및 `--rollback-update` 즉시 롤백 지원).

## 3. 주요 CLI & REST API
- **CLI**:
  - `make restart` / `make status` / `make stop`
  - `rhel-sec-server --check-update` / `--self-update` / `--skip-update-check` / `--update-mode internal --update-url /path/to/latest.json`
- **시스템 & 자동 업그레이드 API**:
  - `GET /api/v1/system/status`: 현재 버전, PID, Non-Root `uid`/`euid`, 세션 분리(`session_detached`), 롤백 백업 유무 조회
  - `GET/POST /api/v1/system/update/config`: `data/config/updater.json` 모드(`github`/`internal`/`disabled`) 및 설정 저장
  - `POST /api/v1/system/update/check`, `POST /api/v1/system/update/apply`, `POST /api/v1/system/update/rollback`

## 테스트
```bash
cargo test -p rhel-server
```
