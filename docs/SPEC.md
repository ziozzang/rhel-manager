# rhel-manager — RHEL 계열 호스트·컨테이너·런타임 통합 보안 관리 플랫폼
## Master Architecture & Implementation Specification (`SPEC.md` v1.3)

> **Target Consumer:** 구현 에이전트(코딩 에이전트) 및 리뷰어
> **Base Repository:** `github.com/ziozzang/rhel-manager` (기존 12개 크레이트를 유지·발전. 전면 재작성 금지)
> **Language:** Rust (workspace edition 2021 유지, 신규 크레이트는 2024 허용 / MSRV 1.89+)
> **품질 기준:** 각 절의 완료 판정은 짝 문서 `docs/ACCEPTANCE.md`의 기준 ID(예: `RPMDB-03`)를 따른다. §5의 표는 요약이며 두 문서가 다르면 ACCEPTANCE.md가 우선한다. 각 기준의 근거와 테스트 케이스 도출은 `docs/TEST_BASIS.md`.
> **v1.0 대비 핵심 변경:** ① SBOM(SPDX/CycloneDX) 출력 신설 ② 컨테이너를 skip하지 않고 검사 ③ 에이전트 root / non-root 이원화 ④ 패치 실행을 호스트 `dnf`에 위임 ⑤ Debian·CentOS 7·russh 범위 제외 ⑥ proxy-auth + 이메일 기반 관리자 ⑦ RHEL 8 BerkeleyDB rpmdb 필수화

---

## 0. 가정 및 미확정 항목 (구현 전 확인 대상)

아래는 사용자 확정 전 기본값이다. 바뀌면 해당 절만 수정한다.

| # | 항목 | v1.1 기본 가정 | 영향 범위 |
|---|---|---|---|
| A1 | 대상 OS | RHEL 8 / 9 / 10 및 호환(Rocky, Alma, UBI). RHEL 7 제외 | §4.2 BDB 리더(8 때문에 필수) |
| A2 | 컨테이너 런타임 | podman, docker, containerd/CRI-O(K8s·OpenShift 노드) | §4.5 |
| A3 | 규모 | 수백~수천 호스트 | §4.10 DB(SQLite 기본, Postgres는 trait 뒤로) |
| A4 | Debian/Ubuntu | 범위 제외. `Ecosystem` enum 값만 유지 | 전체 |
| A5 | "rpm db를 그대로 쓴다"의 해석 | 수집기는 `rpm` CLI를 실행하지 않고 rpmdb 파일을 직접 읽는다. 로컬 파싱이 기본이며, 원본 rpmdb 업로드 후 서버 파싱(기존 `--upload-raw-rpmdb`)도 유지 | §4.2, §4.7 |
| A6 | FIPS 모드 호스트 | 미정. 암호 provider 교체가 가능하도록 `rhel-crypto` 뒤에 격리 | §4.9 |

---

## 1. 전역 불변 규칙 (HARD CONSTRAINTS)

위반 시 해당 단계는 실패로 간주한다.

1. **에이전트 정적 링크 순도**
   - `rhel-agent` 바이너리는 `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` 정적 빌드. 동적 링크·시스템 라이브러리 의존 금지.
   - 에이전트 의존성 트리에 `openssl-sys`, `libsqlite3-sys`, `zstd-sys`, `libz-sys`, `bzip2-sys` 금지. (`ring`처럼 소스에 포함된 C/asm을 정적으로 묶는 크레이트는 허용한다. v1.0의 "Zero-C"는 폐기.)
   - 검증: `cargo tree -p rhel-scanner --target x86_64-unknown-linux-musl | grep -E -- '(openssl|sqlite3|zstd|libz|bzip2)-sys'` 출력이 비어야 하고, `ldd`가 "not a dynamic executable"을 보고해야 한다.
2. **Sans-IO 파서**
   - `rhel-core`, `rhel-rpmdb`, `rhel-artifact`, `rhel-sbom`, 그리고 `rhel-control::rollout`은 `std::fs`/`std::net`/`std::process`를 쓰지 않는다. 입력은 `&[u8]` 또는 `Read (+ Seek)`.
   - 파일을 여는 책임은 `rhel-proc`, `rhel-container`, `rhel-scanner`에만 있다.
3. **신뢰할 수 없는 입력에서 panic 금지**
   - 파서 크레이트는 `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]`. 오류는 타입이 있는 `Result`로 반환(기존 `Result<_, String>`은 점진적으로 enum 오류로 교체).
   - 기존 `rhel-rpmdb/src/sqlite.rs`의 `page[hdr_off + n]` 직접 인덱싱은 `get()` 기반으로 교체한다.
4. **unsafe 격리**
   - 허용 위치: `rhel-solv`(libsolv FFI, 서버 전용), `rhel-server::lifecycle`(기존 데몬화 코드), `rhel-proc`(rustix로 안 되는 syscall의 최소 래핑). 그 외는 `unsafe_code = "forbid"`.
5. **전체 파일시스템 순회 금지**
   - 탐색은 `/proc` 역추적 경로와 화이트리스트 루트(`/opt`, `/usr/local`, `/app`, `/srv`)로 한정한다.
   - 마운트 경계: 커널 5.6+는 `openat2(RESOLVE_NO_XDEV)`, 그 미만(RHEL 8의 4.18 포함, 런타임에 `ENOSYS` 감지)은 디렉터리마다 `st_dev` 비교로 폴백. 두 경로 모두 테스트한다.
6. **에이전트 자원 상한 (모드별)**
   - `fast` 모드(패키지 DB + /proc): 2초 이내, RSS 40 MiB 이하.
   - `deep` 모드(아티팩트·컨테이너 rootfs 포함): RSS 80 MiB 이하, 디스크 읽기 기본 10 MiB/s 스로틀. 시간 상한 없음.
   - 바이너리 크기(strip 후) 8 MiB 이하 목표. 에이전트는 tokio를 쓰지 않는다(블로킹 I/O).
7. **버전 비교는 librpm과 동치**
   - `rpmvercmp` 구현은 워크스페이스에 한 벌만 둔다(§4.1). CI에서 `librpm`의 `rpmvercmp`와 차분 테스트, 불일치 0.
8. **수집 범위의 정직한 보고**
   - 에이전트는 권한 부족으로 못 본 영역을 반드시 `coverage`에 기록한다(§3.2). 서버는 "못 봄"을 "문제 없음"으로 표시해서는 안 된다.
9. **실행은 서명된 계획만**
   - 에이전트 실행기는 Ed25519 서명이 검증된 `PatchPlan`만 수행한다. 평문 HTTP로 받은 잡은 거부한다.

---

## 2. 워크스페이스 구성 (기존 유지 + 신규)

```text
rhel-manager/
├── crates/
│   ├── rhel-core/           [기존] 모델, JSON 코덱, rpmvercmp(유일본), SHA-256. 의존성 0 유지
│   ├── rhel-rpmdb/          [기존→확장] SQLite(+WAL) / BerkeleyDB 리더, 헤더 파서, 파일 목록
│   ├── rhel-proc/           [신규] /proc 센서: 프로세스, 매핑 라이브러리, 리스닝 포트, cgroup, namespace
│   ├── rhel-container/      [신규] 실행 컨테이너 식별, rootfs 접근, 런타임 메타, 이미지 스토리지
│   ├── rhel-artifact/       [신규] Fat-JAR/WAR, Go buildinfo, Rust auditable, ELF 메타
│   ├── rhel-sbom/           [신규] SPDX 2.3 JSON, CycloneDX 1.6 JSON, (선택) syft-json 인코더
│   ├── rhel-scanner/        [기존→확장] 에이전트 바이너리 `rhel-agent` (별칭 `rhel-sec-scanner` 유지)
│   ├── rhel-agent-exec/     [기존→개편] dnf 기반 실행기, 사전 대조, 검증, 재시작 처리
│   ├── rhel-crypto/         [신규] Ed25519 서명/검증, 번들 anti-replay, 키 교체
│   ├── rhel-cas/            [신규] SHA-256 CAS 블롭 풀, 불변 스냅샷, 채널 승격, repodata 생성
│   ├── rhel-solv/           [신규] libsolv FFI. 서버에서 시뮬레이션·미리보기 전용
│   ├── rhel-secdb-core/     [기존] Sec-DB 스키마·쿼리 (rpmvercmp는 rhel-core 것을 재수출)
│   ├── rhel-secdb-builder/  [기존] CSAF VEX / repo-to-cpe / repodata 수집·빌드
│   ├── rhel-secdb/          [기존] 매칭 엔진 (Track A/B로 확장)
│   ├── rhel-repocache/      [기존] 멀티 repo 메타 캐시
│   ├── rhel-graph/          [기존] 의존성 그래프, blast radius, 제거 안전성
│   ├── rhel-bundler/        [기존→개편] 폐쇄망 번들(.tar.zst, 서명, 미니 repo 포함)
│   ├── rhel-control/        [기존→개편] 인증/인가, 잡, 롤아웃 FSM, 감사 로그 (DB 영속화)
│   └── rhel-server/         [기존→개편] axum 기반 API + 웹 콘솔, proxy-auth
└── bins (크레이트 내 [[bin]])
    ├── rhel-agent           에이전트: collect / sbom / daemon / exec
    ├── rhel-sec-server      중앙 서버
    ├── rhel-secdb           Sec-DB 빌더 CLI
    └── rhel-airgap          외부망 수집(export) / 내부망 반입(import)
```

**의존 방향:** `rhel-core` ← 파서(`rpmdb`, `artifact`, `sbom`) ← I/O(`proc`, `container`) ← `rhel-scanner`. 서버 전용 크레이트(`solv`, `secdb-*`, `repocache`, `cas`, `control`, `server`)는 에이전트 트리에 들어오지 않는다. `rusqlite(bundled)`와 `zstd`는 서버 쪽에서만 허용.

---

## 3. 데이터 계약

### 3.1 패키지 좌표

```rust
pub struct PkgCoord {
    pub ecosystem: Ecosystem,        // Rpm, Maven, PyPi, Npm, Cargo, Golang, GenericElf (Deb/Apk는 값만 존재)
    pub name: String,
    pub epoch: u32,                  // 누락 시 0으로 정규화
    pub has_explicit_epoch: bool,    // 문자열 복원용
    pub version: String,
    pub release: String,             // RPM 외 생태계는 ""
    pub arch: String,
    pub source_rpm: Option<String>,  // 예: "openssl-3.0.7-27.el9_4.src.rpm"
    pub module_stream: Option<String>, // "nodejs:20" (RHEL 8/9. RHEL 10은 모듈 없음)
    pub repo_id: Option<String>,     // 설치 출처 repo (dnf history DB에서 조회, 없으면 None)
    pub license: Option<String>,
    pub vendor: Option<String>,
    pub sig_key_id: Option<String>,  // RPM 서명 키 ID. 미서명·비표준 키 탐지용
    pub install_time: Option<i64>,
}
```

### 3.2 호스트 스냅샷과 수집 범위

```rust
pub struct HostSnapshot {
    pub schema_version: u16,             // 2부터 시작 (기존 HostScan JSON = 1, 서버는 둘 다 수용)
    pub host_id: String,                 // machine-id 기반
    pub captured_at_unix_ms: i64,
    pub agent: AgentInfo,                // 버전, 실행 모드, euid, 보유 capability
    pub coverage: Coverage,
    pub os: OsContext,                   // distro, version, cpe, 커널, 활성 모듈, 활성 repo, versionlock
    pub os_packages: Vec<PkgCoord>,
    pub processes: Vec<ProcessRecord>,
    pub listeners: Vec<ListeningSocket>,
    pub containers: Vec<ContainerRecord>,
    pub artifacts: Vec<UnmanagedArtifact>,
    pub state_hash: [u8; 32],            // 변경 감지용 (델타 업로드 판단)
}

pub struct Coverage {
    pub privilege: PrivilegeLevel,       // Root | NonRootWithCaps | NonRoot
    pub rpmdb: Cov,                      // Full | Partial{reason} | None{reason}
    pub proc_exe: Cov,                   // 타 UID 프로세스의 exe 경로
    pub proc_maps: Cov,                  // 타 UID 프로세스의 메모리 매핑
    pub socket_owner: Cov,               // 소켓 → PID 귀속
    pub container_rootfs: Cov,
    pub artifact_scan: Cov,
    pub skipped_pids: u32,
    pub notes: Vec<String>,
}

pub struct ProcessRecord {
    pub pid: u32, pub ppid: u32, pub uid: u32,
    pub comm: String, pub cmdline: String,
    pub exe_path: Option<String>,        // 권한 없으면 None
    pub exe_deleted: bool,               // 바이너리가 교체·삭제된 채 실행 중
    pub owner_pkg: Option<String>,       // exe를 소유한 RPM (없으면 비관리 바이너리)
    pub systemd_unit: Option<String>,
    pub container_id: Option<String>,    // 호스트 프로세스면 None
    pub mapped_libs: Vec<String>,        // 로드된 .so
    pub deleted_libs: Vec<String>,       // 업그레이드 후에도 옛 .so를 물고 있는 경우
    pub start_time_ticks: u64,
}

pub struct ListeningSocket {
    pub proto: String,                   // tcp, tcp6, udp, udp6
    pub local_addr: String, pub local_port: u16,
    pub is_wildcard: bool,               // 0.0.0.0 / ::
    pub netns_inode: u64,
    pub uid: u32,
    pub pid: Option<u32>,                // 귀속 실패 시 None (coverage.socket_owner 참조)
    pub systemd_unit: Option<String>,
    pub container_id: Option<String>,
    pub host_published: Option<u16>,     // 컨테이너 포트가 호스트로 게시된 경우의 호스트 포트
}

pub struct ContainerRecord {
    pub container_id: String,
    pub runtime: String,                 // podman, docker, containerd, crio, unknown
    pub name: Option<String>,
    pub image_ref: Option<String>, pub image_digest: Option<String>,
    pub pod: Option<String>, pub namespace: Option<String>,   // K8s
    pub init_pid: u32, pub pids: Vec<u32>,
    pub os: Option<OsContext>,           // 컨테이너 내부 os-release
    pub pkg_set_hash: Option<[u8; 32]>,  // 동일 이미지 중복 제거 키
    pub os_packages: Option<Vec<PkgCoord>>, // 같은 pkg_set_hash는 한 번만 싣는다
    pub pkg_db_kind: String,             // rpm-sqlite, rpm-bdb, dpkg(미지원), apk(미지원), none(distroless)
    pub privileged: Option<bool>, pub host_network: Option<bool>, pub host_pid: Option<bool>,
}
```

`UnmanagedArtifact`, `PatchPlan`, `PkgTransition`, `BlastRadiusReport`는 v1.0 정의를 유지하되 `HostPatchAction`에 `dnf_preflight_hash`(§4.8)를 추가한다.

---

## 4. 크레이트 상세

### 4.1 `rhel-core::rpmver` — 버전 비교 단일화

- 현재 `rhel-core/src/rpmver.rs`와 `rhel-secdb-core/src/rpmver.rs` 두 벌이 있다. `rhel-core`를 정본으로 삼고 `rhel-secdb-core`는 재수출만 한다.
- 규칙(유지): 영숫자·`~`·`^` 외 구분자 무시 / `~`는 문자열 끝보다도 앞 / `^`는 문자열 끝보다 뒤, 일반 세그먼트보다 앞 / 숫자 세그먼트는 선행 0 제거 후 길이→사전순(정수 파싱 금지) / 숫자 세그먼트 > 알파 세그먼트.
- 수용 기준: proptest 50,000건 + 고정 엣지케이스 200건을 `librpm` 링크 C 하네스(dev 전용, CI 컨테이너 안)와 비교해 불일치 0.

### 4.2 `rhel-rpmdb` — rpmdb 직접 읽기 (A5)

수집기는 `rpm` 명령을 실행하지 않는다. `/var/lib/rpm`(RHEL 9+는 `/usr/lib/sysimage/rpm` 심볼릭 대상 포함)및 `/usr/share/rpm`의 DB 파일을 읽기 전용으로 직접 파싱한다. 파일 전체를 메모리에 올리지 않고 페이지 단위(`Read + Seek`)로 접근한다. rpmdb는 일반 사용자도 읽을 수 있으므로 **root / non-root 모두 동일하게 동작**한다.

1. **백엔드 자동 판별**: `rpmdb.sqlite` 존재 → SQLite(RHEL 9/10). `Packages` 존재 → BerkeleyDB(RHEL 8). 둘 다 없으면 `Cov::None`.
2. **SQLite 리더(기존 확장)**: 테이블 B-Tree·오버플로 체인은 구현돼 있다. 추가할 것:
   - `rpmdb.sqlite-wal`이 있으면 커밋된 프레임(salt·checksum 검증)을 페이지 맵에 덮어쓴 뒤 읽는다.
   - 순환 포인터 방어는 유지, 인덱싱은 `get()`으로 교체, 페이지 수·블롭 크기 상한 추가.
3. **BerkeleyDB 리더(신규, 필수)**: Hash 메타 페이지 → 버킷 → `H_OFFPAGE` 오버플로 체인을 따라 헤더 블롭 추출. `libdb` 링크 금지. 읽기 전용이며 락 파일(`__db.*`)을 건드리지 않는다.
4. **헤더 파서**: 기존 태그에 더해 `LICENSE(1014)`, `VENDOR(1011)`, `INSTALLTIME(1008)`, `SIGPGP/RSAHEADER`에서 키 ID, `MODULARITYLABEL(5096)`, `DIRINDEXES/BASENAMES/DIRNAMES`(파일 소유 맵), `PROVIDENAME/REQUIRENAME(+FLAGS, VERSION)`를 추출. 상한은 rpm 원본과 같게 `index_count <= 0xFFFF`, `data_len <= 0x0FFFFFFF`(v1.0의 64 MiB는 서명 헤더 한도였다). epoch은 태그 유무(`has_explicit_epoch`)를 보존한다.
5. **설치 출처 repo**: `/var/lib/dnf/history.sqlite`(같은 SQLite 리더 재사용)에서 패키지별 `repoid`를 조회. 실패해도 오류가 아니며 `repo_id = None`.
6. **원본 업로드 경로(유지)**: `--upload-raw-rpmdb`는 DB 파일(및 WAL)을 그대로 서버에 올리고 서버가 같은 크레이트로 파싱한다. 에이전트 버전이 낮은 호스트나 포렌식 용도.
7. **테스트**: 현재 `test_real_sqlite3_rpmdb_parse`는 외부 `sqlite3` CLI가 있어야 한다. 실제 `ubi8`/`ubi9`/`ubi10` 이미지에서 뽑은 rpmdb를 fixture로 커밋하고 CLI 의존을 없앤다. 퍼징 100만 회 panic 0.

### 4.3 `rhel-proc` — 실행 중인 프로세스와 포트

대상은 데몬·일반 프로세스·컨테이너 내부 프로세스 전부다. 건너뛰지 않고 **귀속(attribution)** 한다.

1. **프로세스 열거**: `/proc/[pid]`의 `stat`, `status`, `cmdline`, `cgroup`은 누구나 읽을 수 있으므로 항상 수집.
2. **분류**(수집기는 호스트의 cgroup·pid namespace에서 실행): `/proc/[pid]/cgroup`에서 systemd 유닛(`*.service`, `*.scope`)과 컨테이너 ID 패턴(`libpod-<id>`, `docker-<id>`, `crio-<id>`, `cri-containerd-<id>`, `kubepods`)을 추출. mount namespace(`ns/mnt`)가 PID 1과 다르면 컨테이너 후보로 보고 `rhel-container`에 넘긴다.
3. **exe / maps** (권한 필요): `readlink /proc/[pid]/exe`에서 ` (deleted)` 접미사 처리, `maps`를 줄 단위 스트리밍으로 읽어 로드된 `.so`와 삭제된 `.so`를 수집(`/memfd:`, `/SYSV`, `/dev/zero`, JIT 캐시 제외). 컨테이너 프로세스의 경로는 컨테이너 rootfs 기준임을 표시한다.
4. **패키지 귀속**: exe와 `.so` 경로를 §4.2의 파일 소유 맵(메모리 절약을 위해 정렬 배열 또는 `fst`)에 대조해 `owner_pkg`를 채운다. 소유자가 없으면 비관리 바이너리로 `rhel-artifact`에 넘긴다.
5. **리스닝 소켓**:
   - 네트워크 namespace마다 따로 봐야 한다. 서로 다른 `ns/net` inode별로 대표 PID를 골라 `/proc/[pid]/net/{tcp,tcp6,udp,udp6}`를 읽는다(TCP는 `st == 0A`).
   - 소켓 inode를 `/proc/[pid]/fd/*`의 `socket:[inode]`와 대조해 PID를 귀속(권한 필요). 귀속 실패 시 소켓의 `uid`만 기록.
   - 컨테이너 포트의 호스트 게시 여부는 런타임 설정 파일의 포트 바인딩(§4.5)으로 채운다.
6. **재시작 필요 판정**: 실행 권한이 있는 삭제된 매핑 또는 `exe_deleted`가 있는 프로세스 → 유닛 단위로 묶어 보고. rpm의 임시 접미사(`;16진수 8자리 이상`)를 제거한다. `dnf needs-restarting`은 패키지 설치 시각과 프로세스 시작 시각을 비교하므로 결과가 더 넓다. 우리 결과가 그 부분집합인지 차분 테스트한다.

### 4.4 에이전트 권한 모델 (root / non-root)

에이전트는 시작 시 `euid`와 실효 capability(`/proc/self/status`의 `CapEff`)를 읽어 `PrivilegeLevel`을 결정하고, 기능을 아래 표대로 켠다. 권한이 모자란 기능은 실패가 아니라 `coverage`에 사유를 남기고 계속 진행한다.

| 기능 | Root | NonRootWithCaps (`CAP_DAC_READ_SEARCH` + `CAP_SYS_PTRACE`) | NonRoot |
|---|---|---|---|
| rpmdb 읽기, OS 정보 | 전체 | 전체 | 전체 |
| 프로세스 목록·cmdline·cgroup·유닛 | 전체 | 전체 | 전체 |
| exe 경로, 로드/삭제된 라이브러리 | 전체 | 전체 | 같은 UID 프로세스만 |
| 리스닝 포트 목록 | 전체(모든 netns) | 전체 | 호스트 netns만 |
| 포트 → PID 귀속 | 전체 | 전체 | 같은 UID만, 나머지는 uid까지 |
| 컨테이너 식별(cgroup 기반) | 전체 | 전체 | 전체 (ID·런타임까지) |
| 컨테이너 rootfs·내부 패키지 | 전체 | 전체 | rootless 컨테이너 중 같은 UID 것만 |
| 런타임 메타(이미지 ref, 포트 바인딩) | 전체 | 전체 | 본인의 rootless 스토리지만 |
| 화이트리스트 경로 아티팩트 스캔 | 전체 | 전체 | 읽기 가능한 파일만 |
| SBOM 생성 | 전체 | 전체 | 위 범위 내 (문서에 범위 주석) |
| **패치 실행 / 패키지 제거 / 서비스 재시작** | **가능** | **불가** | **불가** |

- **권장 배포 형태 2가지**
  1. `rhel-agent.service`(수집, 비루트 전용 계정 + `AmbientCapabilities=`로 두 capability 부여) + `rhel-agent-exec.service`(루트, 소켓 활성화, 서명된 계획만 실행). 권한 분리형.
  2. 단일 루트 데몬. 간단하지만 수집 코드가 루트로 돈다.
- 비루트 단독 실행(일회성 `rhel-agent collect`)은 감사·SBOM 용도로 항상 지원한다.
- 실행 요청을 받았는데 권한이 없으면 잡을 `rejected: insufficient_privilege`로 즉시 보고한다. `sudo` 자동 시도는 하지 않는다.
- 서버 UI는 호스트별 `PrivilegeLevel`과 `coverage`를 노출하고, 범위가 부분적인 호스트의 "취약점 0건"은 "부분 수집"으로 표기한다.

### 4.5 `rhel-container` — 컨테이너 검사

런타임 소켓(API)을 호출하지 않고 파일과 `/proc`만 읽는다.

1. **식별**: §4.3의 cgroup 패턴 + mount namespace로 컨테이너별 프로세스 묶음을 만든다. 런타임을 못 알아내도 `runtime = "unknown"`으로 기록한다.
2. **rootfs 접근**: `/proc/[init_pid]/root`를 디렉터리 fd로 열고 하위 접근은 전부 `openat2(RESOLVE_IN_ROOT)`(구 커널은 구성요소별 `O_NOFOLLOW` 해석)로 한다. 일반 `open`으로 내려가면 컨테이너 안의 절대 심볼릭 링크가 호스트 루트 기준으로 풀려 호스트 파일이 읽힌다. 파일은 `O_NONBLOCK`으로 열고 일반 파일·크기 상한을 확인한다(권한 표 참조). 그 안의 `etc/os-release`, `var/lib/rpm` 또는 `usr/lib/sysimage/rpm`을 §4.2로 파싱.
3. **비-RPM 컨테이너**: dpkg/apk DB가 보이면 `pkg_db_kind`만 기록하고 "미지원 생태계"로 표시(A4). DB가 전혀 없으면 `none`으로 두고 §4.6 아티팩트 스캔만 수행.
4. **중복 제거**: 1차 키 `(크기, mtime, SQLite 헤더 해시)`가 처음일 때만 rpmdb 전체를 읽어 `pkg_set_hash`를 확정하고, 같은 이미지의 복제본 N개는 패키지 목록을 한 번만 싣는다.
5. **런타임 메타(파일 기반)**:
   - podman: `<graphroot>/overlay-containers/containers.json`, 컨테이너별 `userdata/config.json` (root: `/var/lib/containers/storage`, rootless: `~/.local/share/containers/storage`)
   - docker: `/var/lib/docker/containers/<id>/config.v2.json`, `hostconfig.json`
   - containerd/CRI-O: 컨테이너 번들의 OCI `config.json`(annotation에서 pod·namespace·image)
   - 여기서 이미지 ref/digest, 포트 바인딩, `privileged`, `hostNetwork`, `hostPID`를 얻는다. 형식이 바뀌어 파싱에 실패하면 메타만 비우고 계속 진행.
6. **저장된(미실행) 이미지 스캔** — 2차: containers-storage / overlay2의 레이어를 위에서 아래로 합쳐 rpmdb만 추출. OCI 아카이브(`.tar`) 입력도 같은 경로로 처리(`rhel-agent sbom --image-archive`).
7. **호스트로의 귀속 금지**: 컨테이너 안의 파일은 호스트 인벤토리에 섞지 않는다. 항상 `ContainerRecord` 아래에 둔다.

### 4.6 `rhel-artifact` — 패키지 관리자 밖의 소프트웨어

- **입력**: §4.3에서 소유 RPM이 없는 exe, 프로세스가 열고 있는 `.jar/.war`, 화이트리스트 루트의 제한된 순회 결과, 컨테이너 rootfs의 같은 대상.
- **JAR/WAR**: 중첩 깊이 3까지. 외부 아카이브는 `Read + Seek`로 중앙 디렉터리를 읽고, 내부 JAR이 `STORED`면 오프셋으로 바로 접근, `DEFLATED`면 엔트리당 16 MiB 상한의 메모리 버퍼에 풀어서 읽는다(상한 초과 시 해시만 기록). `pom.properties` → `MANIFEST.MF` → SHA-1 순으로 식별. 임시 파일 생성 금지, 압축 폭탄은 누적 해제 바이트 상한으로 중단.
- **Go**: `.go.buildinfo`에서 컴파일러 버전과 모듈 목록.
- **Rust**: `.dep-v0`(cargo-auditable).
- **C/C++**: `DT_NEEDED`, `RUNPATH`, `.rodata`의 버전 배너(OpenSSL, curl, zlib, SQLite 등) 시그니처. 추정 결과임을 `confidence`로 표시.
- **Python / Node** — 2차: `site-packages/*.dist-info/METADATA`, `node_modules/*/package.json` (실행 중인 프로세스의 작업 경로 기준으로만).
- **소유 분류(`OwnerDomain`)**: v1.0 규칙 유지(SystemInfra / ThirdPartyVendor / AppTeam / Unknown), 벤더 경로 목록은 설정 파일로 뺀다.

### 4.7 `rhel-sbom` — SBOM 출력

**목표:** RHEL 계열 호스트·컨테이너에서 syft와 같거나 더 정확한 결과를, syft의 SPDX 출력을 소비하는 도구가 그대로 읽을 수 있는 형태로 낸다.

1. **형식**: SPDX 2.3 JSON(기본), CycloneDX 1.6 JSON. syft 고유 JSON은 3차 선택 과제.
2. **CLI**
   ```text
   rhel-agent sbom --target host            -o spdx-json=host.spdx.json
   rhel-agent sbom --target container:<id>  -o cyclonedx-json=c.cdx.json
   rhel-agent sbom --target all --split     -o spdx-json=./out/      # 호스트 1 + 컨테이너(이미지 단위) N
   rhel-agent sbom --rootfs /mnt/img  |  --rpmdb /path/rpmdb.sqlite  |  --image-archive img.tar
   ```
   서버도 저장된 스냅샷에서 같은 인코더로 SBOM을 내려준다(`GET /api/v1/hosts/{id}/sbom?format=spdx-json`).
3. **SPDX 패키지 매핑 (syft 관례를 따른다)**
   - `name`, `versionInfo` = `[epoch:]version-release`, `supplier`/`originator` = RPM vendor, `licenseDeclared` = RPM license를 SPDX 식으로 정규화(실패 시 `NOASSERTION` + 원문은 comment), `filesAnalyzed = false`, `sourceInfo` = 읽은 rpmdb 경로.
   - `externalRefs`: `PACKAGE-MANAGER / purl` 과 `SECURITY / cpe23Type`.
   - 관계: 문서 `DESCRIBES` 루트, 루트 `CONTAINS` 패키지, RPM requires/provides로 푼 `DEPENDS_ON`, 아티팩트 내부 구성요소는 상위 아티팩트 `CONTAINS`.
4. **purl 규칙 (확정 전 기본안)**
   - 기본: syft 호환형 `pkg:rpm/<ns>/<name>@<version>-<release>?arch=<arch>&epoch=<n>&upstream=<source_rpm>&distro=<id>-<version_id>`. `<ns>`는 os-release의 ID이되 syft와 같이 `rhel`은 `redhat`으로 바꾼다. `epoch`은 태그가 있을 때만 넣는다.
   - 병기: Red Hat 관례형 `pkg:rpm/redhat/<name>@...?arch=...&repository_id=<repo_id>`(namespace는 RHEL에서 syft형과 같고 한정자만 다르다)를 두 번째 purl externalRef로 추가(`repo_id`를 아는 경우만). CSAF VEX와 직접 대조할 때 쓴다.
   - `--purl-style syft|redhat|both`로 선택 가능. 정확한 syft 문자열 형태는 아래 골든 테스트로 고정한다.
5. **런타임 정보**: SPDX에 자리가 없는 정보(실행 중 여부, 리스닝 포트, 삭제된 라이브러리)는 패키지 `annotations`에 `rhel-manager:runtime` JSON으로 싣고, CycloneDX에서는 `properties`로 싣는다. `--no-runtime`으로 끌 수 있다.
6. **수집 범위 표기**: `coverage`가 부분적이면 문서 `creationInfo.comment`에 누락 영역을 적는다.
7. **수용 기준 (CI)**
   - 스키마 검증: SPDX 2.3 / CycloneDX 1.6 공식 JSON 스키마 통과.
   - 골든 비교: `ubi8`, `ubi9`, `ubi10`, `rockylinux:9` 등에서 같은 시점의 syft와 (name, version, arch, purl) 집합을 비교. RPM 패키지는 누락 0, purl 불일치 0(의도한 차이는 허용 목록에 사유와 함께 등록).
   - 소비자 검증: 우리 SPDX를 Grype와 Trivy에 넣어 오류 없이 매칭 결과가 나오는지 확인.
   - 성능: 같은 호스트에서 `fast` 모드 SBOM 생성이 syft보다 빠르고 RSS가 낮을 것(벤치 스크립트와 수치를 저장소에 기록).

### 4.8 패치 계획과 실행 — dnf 위임

**원칙:** 무엇을 올릴지는 서버가 정하고, 실제 트랜잭션은 호스트의 `dnf`가 수행한다. 기존 `rpm` 직접 호출(`rhel-agent-exec/src/lib.rs`)은 제거한다.

1. **계획(서버)**: 선택한 CVE의 수정 버전을 Sec-DB에서 구하고, `rhel-solv`(libsolv)가 호스트 스냅샷 + 고정 repo 스냅샷으로 전이 의존성을 풀어 미리보기 트랜잭션을 만든다. 모듈 스트림 마스킹과 versionlock을 반영한다. 풀리지 않으면 충돌 규칙을 구조화해 반환.
2. **v1.0의 "dnf와 100% 일치" 폐기 → 사전 대조로 대체**: 에이전트가 같은 요청을 `dnf --assumeno`로 돌려 얻은 트랜잭션 집합의 해시(`dnf_preflight_hash`)를 계획과 비교한다. 다르면 실행하지 않고 차이를 보고한다. 시뮬레이터가 틀려도 사고가 나지 않는다.
3. **실행(에이전트, Root 전용)**
   - 임시 `.repo` 파일로 고정 스냅샷 repo만 활성화(`--disablerepo='*' --enablerepo='rhelmgr-*'`), `gpgcheck=1` 유지.
   - 명시적 NEVRA로 `dnf -y upgrade/install <nevra...>` 실행. 동시 rpm/dnf 프로세스 검사와 보호 패키지 가드는 기존 로직 유지.
   - dnf history 트랜잭션 ID를 결과에 기록.
4. **검증**: 실행 후 rpmdb를 다시 읽어 목표 NEVRA 확인, `rhel-proc`로 삭제된 라이브러리를 물고 있는 유닛 산출 → 정책에 따라 재시작 또는 "재시작 필요"로 보고. 커널·glibc·systemd 등은 재부팅 필요로 표시.
5. **롤백의 정의**
   - 1단계: `dnf history undo <id>`. 이를 위해 repo 스냅샷은 대상 호스트들이 현재 설치한 버전까지 포함해야 한다(§4.9 "롤백 폐포").
   - 2단계(선택): 외부 스냅샷 훅(`pre_snapshot_cmd`, `rollback_cmd`)으로 LVM/하이퍼바이저 연동. 플랫폼이 직접 구현하지 않는다.
   - 커널은 undo 대신 이전 커널을 기본 부팅 항목으로 되돌린다.
6. **서버 없는 폐쇄 구간**: 번들 안에 미니 repo(`repodata` 포함)를 넣고 `baseurl=file://`로 같은 절차를 수행한다. 기존 `install.sh`는 이 방식의 얇은 래퍼로 교체.

### 4.9 폐쇄망 파이프라인 — `rhel-airgap`, `rhel-cas`, `rhel-crypto`, `rhel-bundler`

```text
[외부망]  rhel-airgap export
            ├─ Sec-DB(.sqlite.zst) 전체 또는 델타
            ├─ repo 메타 + 신규 RPM 블롭 (reposync 결과 디렉터리 또는 미러 URL에서)
            ├─ 에이전트/서버 업데이트 바이너리
            └─ manifest(sequence_number, created_at, expires_at, 블롭 SHA-256 목록) + Ed25519 서명
                       │  (매체 반입)
[내부망]  rhel-airgap import  →  서명·순번·만료 검증  →  rhel-cas 적재  →  스냅샷 생성  →  stage 채널
                                                                      검증 후  →  prod 채널 승격
```

- **CAS 레이아웃·승격**: v1.0 §4.7 유지(SHA-256 블롭 한 벌, 하드링크 스냅샷, 심볼릭 링크 원자 교체). 스냅샷의 `repodata`는 `rhel-cas`가 직접 생성(primary/filelists/repomd, 모듈 메타 포함).
- **반입 검증**: ① 번들 서명 ② `sequence_number`가 현재보다 커야 함 ③ 만료 확인(시계 불신 환경을 위해 "마지막으로 본 created_at보다 과거면 거부"도 함께 적용) ④ 각 RPM의 GPG 서명을 신뢰 키링과 대조 ⑤ 의존성 닫힘 검사: 스냅샷 안에서 provides가 빠진 requires를 찾아 반입 전에 경고.
- **롤백 폐포**: 스냅샷 생성 시 관리 대상 호스트에 설치된 현재 버전을 포함하거나, 직전 prod 스냅샷을 undo용 보조 repo로 유지한다.
- **키 관리**: 오프라인 루트 키 → 온라인 서명 키 위임, 키 ID와 교체·폐기 목록을 manifest에 포함. 에이전트는 루트 공개키를 내장(빌드 시 주입)한다.
- **중계**: DMZ/서브넷용 캐시 프록시(v1.0의 `relay-proxy`)는 2차 과제. 1차는 서버가 스냅샷 repo를 직접 HTTP(S)로 제공.
- **Sec-DB 외 피드**: CISA KEV, EPSS, OSV(Maven/Go/PyPI/npm/Cargo)도 같은 번들에 싣는다.
- **주의**: RHEL 콘텐츠의 내부 반입·재배포는 구독 조건에 따른다. 문서(`docs/AIRGAP.md`)에 운영자 확인 항목으로 명시.

### 4.10 서버 — `rhel-server`, `rhel-control`

1. **프레임워크 교체**: 직접 구현한 HTTP(`main.rs` 3,938줄)를 axum + tokio로 옮기고 `routes/`, `handlers/`, `services/`로 분리. 기존 REST 경로와 `tests/tdd` 계약은 유지. 서버 핸들러의 `unwrap/expect` 제거.
2. **영속화**: 관리자, 에이전트, 토큰, 잡, 캠페인, 스냅샷을 DB로 이전. `Store` trait 뒤에 SQLite 구현(WAL 모드)을 기본으로 두고 Postgres 구현은 A3에 따라 추가. 스캔 원본은 내용 주소 파일 + DB 인덱스.
3. **에이전트 채널**: TLS 필수. 등록 토큰으로 최초 등록 → 에이전트별 자격(토큰, 2차로 클라이언트 인증서 mTLS). 에이전트는 pull 방식(주기적 heartbeat에 `state_hash`만, 변경 시에만 스냅샷 업로드).
4. **사용자 인증 — proxy-auth (1차)**
   - 서버는 자체 로그인 화면을 두지 않고, 앞단 리버스 프록시(oauth2-proxy, Keycloak gatekeeper, 사내 SSO 게이트웨이 등)가 넣어주는 헤더를 신뢰한다.
   - 설정:
     ```toml
     [auth.proxy]
     enabled = true
     email_header  = "X-Forwarded-Email"      # 필수
     user_header   = "X-Forwarded-User"       # 선택
     groups_header = "X-Forwarded-Groups"     # 선택
     trusted_proxies = ["10.0.0.5/32"]         # 이 출처가 아니면 헤더를 무시하고 401
     shared_secret_header = "X-Proxy-Secret"   # 선택: 프록시와 공유한 비밀값 추가 검증
     bootstrap_admins = ["admin@example.com"]  # 최초 super_admin
     allowed_email_domains = ["example.com"]   # 선택
     ```
   - **헤더 위조 방지가 핵심이다.** `trusted_proxies` 밖에서 온 요청의 인증 헤더는 버린다. 서버는 기본적으로 루프백 또는 유닉스 소켓에 바인드하고, 직접 노출 시 경고를 낸다.
   - API 자동화용으로 사용자별 API 키(해시 저장, 기존 `AdminStore` 방식)는 유지.
5. **관리자 = 이메일**
   - 계정의 기본 키는 정규화한 이메일(소문자). 처음 보는 이메일은 `pending`(권한 없음)으로 자동 생성되고, `super_admin`이 역할을 부여한다. `bootstrap_admins`에 있는 이메일만 즉시 `super_admin`.
   - 역할(1차): `super_admin`(전체), `operator`(담당 호스트의 스캔·계획·실행), `approver`(실행 승인), `viewer`(조회). 호스트/그룹 담당 지정은 기존 `assign_host`를 이메일 기준으로 변경.
   - 그룹 헤더 → 역할 매핑(`group_role_map`)은 선택 기능.
   - **`AdminStore::new_with_defaults()`의 하드코딩 계정을 삭제한다.**
6. **감사 로그**: 기존 해시 체인 유지, actor는 이메일(또는 `agent:<id>`, `apikey:<id>`). DB 테이블로 옮기되 체인 검증 API 유지.
7. **취약점 매칭 (Track A / B)**: v1.0 §4.6 유지. A = 벤더 백포트 기준의 조치 가능한 건, B = wont_fix·지원 종료 채널·비관리 아티팩트 등 패치가 없는 노출. 우선순위 점수 가중치는 설정값으로 두고 산출 근거를 함께 저장.
8. **런타임 가중**: "메모리에 로드됨"(`mapped_libs`), "외부 노출 포트를 가진 프로세스가 사용 중"(`listeners`)을 건별로 표시하고 정렬·필터에 쓴다.
9. **롤아웃 FSM**: v1.0 §4.7 유지(Canary → Ring1 10% → Ring2 50% → Ring3 100%, 각 단계 사이 bake 타이머, anti-affinity 키별 동시 실행 상한, 서킷 브레이커). 순수 함수 `step(state, event, now_ms) -> Vec<Command>`로 기존 `rollout.rs`를 재구성.
10. **웹 콘솔**: 기존 단일 `index.html` 유지·확장. 추가 화면: 호스트 상세(프로세스·포트·컨테이너 탭, 수집 범위 표시), SBOM 내려받기, 스냅샷/채널, 관리자·역할.

---

## 5. 검증 스위트 (요약 — 상세 기준은 `docs/ACCEPTANCE.md`)

| 대상 | 필수 테스트 | 통과 기준 |
|---|---|---|
| `rhel-core::rpmver` | librpm 차분 proptest 50,000 + 엣지 200 | 불일치 0 |
| `rhel-rpmdb` | ubi8(BDB)/ubi9/ubi10(SQLite) 실제 DB fixture, WAL 포함 케이스, 퍼징 100만 | `rpm -qa` 대비 diff 0, panic 0 |
| `rhel-proc` | 컨테이너 안에서 `python3 -c "import ssl,time; time.sleep(60)"` 실행 중 openssl-libs 업그레이드 | 해당 PID와 `libssl.so.*`가 `deleted_libs`에 잡힘 |
| `rhel-proc` 포트 | 호스트·컨테이너(별도 netns)·UDP·IPv6 리스너 배치 | 전부 잡히고 PID/유닛/컨테이너 귀속 일치 (root) |
| 권한 모델 | 같은 호스트를 Root / Caps / NonRoot로 각각 수집 | 패키지 목록 동일, `coverage`가 표(§4.4)와 일치, 실행 요청은 Root 외 거부 |
| `rhel-container` | podman(root·rootless), docker로 ubi9·alpine·distroless 실행 | ubi9 내부 패키지 일치, alpine은 미지원 표기, 복제본 중복 제거 |
| `rhel-artifact` | 압축 폭탄, 4단계 중첩 Spring Boot JAR | 상한에서 중단, 깊이 3까지 100% 추출 |
| `rhel-sbom` | 스키마 검증, syft 골든 비교, Grype/Trivy 소비 | §4.7-7 기준 |
| 마운트 경계 | `/opt/mounted_nas`에 tmpfs + 가짜 JAR 1,000개 (`openat2` 경로와 `st_dev` 폴백 경로 각각) | 내부 스캔 0건 |
| 패치 실행 | 고정 로컬 repo로 20개 시나리오(모듈 스트림, versionlock 포함) | 사전 대조 일치 시 실행·검증 성공, 불일치 주입 시 실행 거부, `history undo` 복원 확인 |
| `rhel-crypto` / 반입 | 서명 변조, 순번 재사용, 만료, 미서명 RPM 혼입 | 전부 거부 |
| 롤아웃 FSM | 1,000 노드 / 50 클러스터 결정론적 시뮬레이션 | anti-affinity 위반 0, 브레이커가 임계 틱에 정확히 작동 |
| proxy-auth | 신뢰 프록시 밖에서 헤더 위조, 미등록 이메일, bootstrap 이메일 | 401 / pending / super_admin |
| 에이전트 빌드 | musl 정적 빌드, 금지 `-sys` 검사, 크기, RSS | §1-1, §1-6 |

CI 컨테이너 매트릭스: `ubi8`, `ubi9`, `ubi10`, `rockylinux:8`, `rockylinux:9`, `almalinux:9`.

---

## 6. 구현 순서 (각 단계는 `cargo check --workspace`와 `cargo test --workspace` 통과 후 다음으로)

**Step 1 — 기반 정리**
- [ ] `rpmvercmp` 단일화 + librpm 차분 하네스
- [ ] `rhel-rpmdb` 인덱싱 제거, 오류 타입화, 실제 DB fixture로 테스트 교체(`sqlite3` CLI 의존 제거)
- [ ] `AdminStore` 하드코딩 계정 삭제
- [ ] 워크스페이스 lint 설정, `deny.toml`(에이전트 트리 금지 크레이트)

**Step 2 — 수집기 v2 (rpmdb + /proc + 권한 모델)**
- [ ] `rhel-rpmdb`: WAL, BerkeleyDB, 추가 태그, 파일 소유 맵, dnf history repo 조회
- [ ] `rhel-proc`: 프로세스·라이브러리·포트·유닛·namespace
- [ ] `PrivilegeLevel` 판별과 `Coverage` 보고, `HostSnapshot` v2
- [ ] `rhel-agent collect --mode fast|deep`, musl 정적 빌드 검증

**Step 3 — 컨테이너 + 아티팩트 + SBOM**
- [ ] `rhel-container`: 식별, rootfs 패키지, 런타임 메타, 중복 제거
- [ ] `rhel-artifact`: JAR/WAR, Go, Rust, ELF
- [ ] `rhel-sbom`: SPDX 2.3, CycloneDX 1.6, `rhel-agent sbom`, syft 골든 테스트

**Step 4 — 서버 재구성 + proxy-auth**
- [ ] axum 이전, DB 영속화, TLS 에이전트 채널
- [ ] proxy-auth, 이메일 기반 관리자·역할, 감사 로그 actor 변경
- [ ] 호스트 상세 화면(프로세스·포트·컨테이너·수집 범위), SBOM API

**Step 5 — 폐쇄망 파이프라인**
- [ ] `rhel-crypto`, `rhel-cas`(스냅샷·채널·repodata 생성)
- [ ] `rhel-airgap export/import`, 반입 검증 5종, 번들 형식 개편

**Step 6 — 패치 실행과 롤아웃**
- [ ] `rhel-solv` 미리보기, `rhel-agent-exec` dnf 실행기 + 사전 대조 + undo
- [ ] 롤아웃 FSM 재구성, 시뮬레이션 테스트
- [ ] Track A/B 매칭과 런타임 가중 우선순위

**Step 7 — 2차 과제**
- [ ] 저장된 이미지 스캔, Python/Node 아티팩트, relay-proxy, mTLS, Postgres, 그룹→역할 매핑, syft-json 출력, 리포트·알림

---

## 7. v1.0에서 삭제·보류한 것

- Debian/Ubuntu 파서와 `deb_ver_cmp`, dpkg/apt 동치성 테스트 (A4)
- CentOS/RHEL 7 지원 (A1). 단 BerkeleyDB 리더는 RHEL 8 때문에 유지
- `russh` 기반 에이전트리스 실행 (필요 시 일회성 `rhel-agent collect`를 외부 SSH로 실행)
- "Zero-C" 문구, "dnf/apt와 bit-for-bit 동치" 문구 (§1-1, §4.8-2로 대체)
- "1초 내 종료 + 80 MiB + 5 MiB" 단일 목표 (§1-6 모드별 목표로 대체)
- BLAKE3 Merkle 트리 (단순 `state_hash`로 시작, 델타 전송이 필요해지면 재도입)
