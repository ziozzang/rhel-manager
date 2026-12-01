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
  - 버전 확인과 설정 저장은 활성 `super_admin` 계정이 필요합니다. 서버 기동 전에 `RHEL_SUPER_ADMIN_USER`로 계정을 지정하고, 이 계정 전용 `RHEL_SUPER_ADMIN_TOKEN`을 설정합니다. 요청에는 `Authorization: Bearer <token>`을 사용합니다. 계정을 비활성화하면 다음 요청부터 거부합니다.
  - HTTP 바이너리 교체 및 롤백 요청은 감사 로그에 기록합니다. 미등록 토큰 또는 비활성·최고 관리자가 아닌 연결 계정이면 401, 인증된 다른 유지보수 토큰 역할이면 403, 권한이 확인되면 서명된 릴리스 공급 절차 확정 전까지 503을 반환합니다. 저장된 자동 적용 설정이나 서버 기동 시의 버전 확인으로도 교체할 수 없습니다. 위의 수동 CLI는 별도 운영 경로입니다.

## 저장소와 보안 데이터 관리

저장소 설정 변경·조회용 연결 검사·동기화와 Sec-DB 반입에는 별도의 `RHEL_RELOAD_TOKEN`을 Bearer 토큰으로 사용합니다. 빈 값이나 공백만 설정하면 해당 역할을 사용할 수 없습니다. 두 토큰의 앞뒤 공백을 제거한 뒤 값이 같으면 기동 로그에 경고가 남고 두 역할 모두 비활성화됩니다. 관리자 생성·비활성화에도 활성 최고 관리자의 유지보수 토큰이 필요합니다. 업데이트 설정과 상태 응답에서는 GitHub 토큰과 프록시 주소를 마스킹합니다.

`secdb/upload`와 `secdb/reload`는 운영 서명 검증기를 연결할 때까지 인증된 요청에도 503을 반환합니다. 검증기는 서명된 매니페스트와 실제 파일 바이트를 받습니다. `X-SHA256`은 추가 무결성 검사에만 사용합니다. 빈 해시는 생략할 수 있습니다. 경로를 생략하거나 공백만 보내면 현재 파일을 읽습니다. 다른 파일을 지정할 때는 현재 DB와 같은 디렉터리의 일반 파일 이름 또는 그 경로를 사용합니다. 초기 DB가 단순 파일 이름이면 대체 파일과 게시 위치는 스캔 디렉터리입니다. 해당 디렉터리는 서비스 계정이 쓸 수 있고 하드 링크를 지원해야 합니다. 운영 계정만 디렉터리와 원본을 수정할 수 있도록 권한을 설정합니다. 파일과 업로드의 상한은 128 MiB이며 경로 요청 JSON의 상한은 16 KiB입니다.

서명 목록 헤더가 중복되면 인증된 요청에 400을 반환합니다. 서명 거부는 작업 이름, 확인된 역할과 거부 사유로 감사 파일에 남습니다. 저장소 토글·삭제가 실패하면 HTTP 응답의 JSON `error`에서 원인을 확인할 수 있습니다.

## 테스트
```bash
cargo test -p rhel-server
```
