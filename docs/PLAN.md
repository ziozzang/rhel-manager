# RHEL Manager 확장 설계 및 단계별 구현 계획

## 목표 아키텍처
RHEL 물리/가상 호스트 및 컨테이너 환경의 패키지 인벤토리·메타데이터를 중앙에서 수집·관리하고, CVE/CVSS/KEV 분석 → 의존성 영향도(업그레이드/제거) 검토 → 토큰 인증 기반 원격 제어(패치 배포 및 미사용 RPM 제거) → 위변조 탐지 Audit 로그까지 일원화합니다.

## 크레이트별 협업 구조
- `crates/rhel-core`: 공통 도메인 모델(호스트/컨테이너 메타, 토큰, 잡, Audit), JSON 코덱, RPM EVR(`rpmvercmp`), SHA-256
- `crates/rhel-secdb`: RHSA/RHEA · CVE · CVSS · CISA KEV/EPSS 매칭 엔진
- `crates/rhel-graph`: 의존성 DAG, 업그레이드 Blast Radius, **미사용 리프(Leaf) 패키지 탐지 & RPM 제거 안전성 분석**
- `crates/rhel-bundler`: 로컬 `BaseOS`/`AppStream` 인덱싱 및 오프라인 `.tar.gz` 번들러
- `crates/rhel-control` *(신규)*:
  - `auth`: 일회성/TTL Bootstrap Enrollment 토큰 → 호스트/컨테이너별 에이전트 토큰(SHA-256 해시 저장) 발급·검증·폐기
  - `jobs`: 원격 `upgrade` / `remove` 잡 큐 (사전 영향도/보호 패키지 체크, `--dry-run`, 결과 보고)
  - `audit`: Append-only `audit.jsonl` + SHA-256 해시 체인(`prev_hash -> entry_hash`) 위변조 검증
- `crates/rhel-scanner`: 정적 에이전트 CLI (호스트/컨테이너 메타 수집, 등록, 스캔 업로드, 잡 폴링/실행)
- `crates/rhel-server`: REST API + 내장 SPA 대시보드(`web/index.html`)
- `crates/rhel-rpmdb` *(Phase 2 예정)*: `/var/lib/rpm/rpmdb.sqlite` 및 컨테이너 rootfs RPM DB 바이너리 직접 파싱

## 단계별 로드맵

### Phase 1 (현재 구현)
1. **호스트/컨테이너 메타데이터 모델**: `target_type`(`host`/`container`), `machine_id`, `container_id`, `image_ref`, `ip_addrs`, `tags`, `os_version`, `kernel` 저장·조회
2. **에이전트 토큰 인증**: 관리자 Enrollment 토큰 발급 → 에이전트 등록(`POST /api/v1/agents/enroll`) → Bearer 토큰 발급 및 폐기
3. **RPM 제거 & 미사용 패키지 탐지**: 역의존 0 & 실행 서비스 미연결 리프 패키지 자동 탐지, 핵심 시스템 패키지(`glibc`, `systemd`, `rpm`, `openssh-server`) 보호 가드레일, `remove`/`upgrade` 원격 잡 큐
4. **해시 체인 Audit 로그**: 등록·폐기·스캔·잡 승인·실행 결과를 위변조 검증 가능한 해시 체인으로 기록 및 UI 조회

### Phase 2 (다음 단계)
1. `rpmdb.sqlite` 원본 바이너리 업로드 및 서버 측 직접 파싱 (`crates/rhel-rpmdb`)
2. 패치 번들 Ed25519 서명 및 최소 권한 루트 헬퍼(`sudoers`/systemd socket) 분리
3. 호스트/그룹별 동적 가상 Repo 프록시 (`/repo/{token}/BaseOS/repodata/primary.xml`)
4. Canary → Wave 순차 롤아웃 및 실패 시 자동 중단/롤백
