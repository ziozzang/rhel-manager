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

저장소 설정 조회·변경·동기화와 Sec-DB 반입에는 `RHEL_RELOAD_TOKEN`을 사용합니다. 관리자 목록·생성·비활성화, 시스템 상태 및 업데이트 설정 조회·변경에는 활성 최고 관리자와 연결한 `RHEL_SUPER_ADMIN_TOKEN`이 필요합니다. 내장 웹 화면은 각 작업에 해당하는 비밀번호 입력란의 토큰을 한 번 사용한 뒤 비웁니다. 빈 토큰은 해당 역할을 비활성화합니다. 업그레이드 전에 두 역할에 서로 다른 토큰을 배포하십시오. 앞뒤 공백을 제거한 두 토큰이 같으면 기동 경고를 출력하고 두 역할 모두 비활성화합니다.

공개 상태 점검 경로인 `GET /api/v1/health`는 분석 서비스의 버전과 집계 수치를 제공합니다. 프로세스 번호와 실행 계정은 최고 관리자 토큰으로 `GET /api/v1/system/status`에서 확인합니다.

업데이트 설정은 일반 프록시 주소를 그대로 표시합니다. 인증 정보가 포함된 URL은 호스트와 포트만 확인할 수 있게 가립니다. 마스킹된 값을 그대로 보내거나 `proxy_url`을 생략하거나 `null`로 보내면 저장된 주소를 유지합니다. `clear_proxy_url: true`로 삭제할 수 있습니다.

### Sec-DB 파일 배치와 권한

- 운영자가 초기 DB와 반입 디렉터리를 관리합니다. 서비스 계정에는 디렉터리 탐색 권한과 파일 읽기 권한만 필요합니다. 예를 들어 운영 계정 소유 디렉터리를 `0750`, 원본을 `0640`으로 설정하고 서비스 계정에 해당 그룹의 읽기 권한을 줍니다.
- `db_path`를 생략하면 현재 DB를 다시 읽습니다. 초기 DB가 운영자가 관리하는 심볼릭 링크라면 링크 교체 후에도 같은 경로를 다시 읽습니다. 초기 DB가 파일명뿐이면 작업 디렉터리를 기준으로 해석합니다.
- 대체 파일은 기본적으로 초기 DB의 상위 디렉터리에서 읽습니다. 기존 배포가 별도 스테이징 디렉터리를 쓰면 서버 기동 시 `RHEL_SECDB_IMPORT_DIR`을 그 경로로 설정하십시오. 파일명과 같은 디렉터리를 가리키는 전체 경로를 받으며, 대체 파일 자체는 일반 파일이어야 합니다.
- 서비스가 검증한 사본은 `--scans` 디렉터리 아래 `secdb/`에 게시합니다. 이 위치는 서비스 계정이 쓰고 운영 원본과 분리해 관리합니다. 대체 파일 또는 업로드를 게시하면 이후 경로 생략 요청은 그 사본을 사용합니다.
- `secdb/upload`와 `secdb/reload`는 운영 서명 검증기가 연결될 때까지 인증된 요청에도 503을 반환합니다. 검증기는 서명된 매니페스트와 실제 파일 바이트를 받습니다. `X-SHA256`은 추가 무결성 검사에 사용합니다. 파일과 업로드 상한은 128 MiB, 경로 요청 JSON 상한은 16 KiB입니다.
- 서명 누락·중복·거부와 해시 불일치는 400, 크기 초과 요청은 413이며 감사 로그에는 `denied`로 남습니다. 검증기는 만료·미등록 키·잘못된 매니페스트·서명 불일치를 구분해 기록합니다. 원본 읽기·검증 후 형식 해석·임시 저장·게시 장애는 500, 검증기 미연결은 503이며 `failed`로 기록합니다. HTTP 응답에 운영체제 오류나 내부 경로를 싣지 않습니다.

서버에 포함되는 웹 화면의 원본은 이 크레이트의 `web/index.html`입니다.

## 테스트
```bash
cargo test -p rhel-server
```

내장 웹 화면의 회귀 시험은 Python Playwright와 Chromium이 설치된 환경에서 저장소 루트에서 실행합니다. 시험은 임시 디렉터리에 전용 서버를 띄웁니다.

```bash
cargo build --locked -p rhel-server
python3 crates/rhel-server/tests/maintenance_browser.py target/debug/rhel-sec-server
```
