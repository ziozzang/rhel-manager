# rhel-bundler

로컬 오프라인 RPM 저장소(`BaseOS`, `AppStream` 등)를 인덱싱해 대상 패키지와 전이 의존성만 추출하고 `.tar.gz` 패치 번들을 생성하는 크레이트입니다.

## 주요 기능
- `RepoIndex::load`: 각 저장소의 `repodata/primary.xml` 파싱(없을 경우 `*.rpm` 파일명 폴백) 및 동적 리로드 지원
- `RepoIndex::plan_bundle`: 호스트 설치 버전과 비교해 업그레이드/신규 설치가 필요한 최소 RPM 집합 계산
- `RepoIndex::build_tar_gz`: 외부 의존성 없이 순수 Rust로 POSIX `ustar` + RFC 1952 `.tar.gz` 생성 (`rpms/*.rpm`, `manifest.json`, `SHA256SUMS`, `install.sh`)

## 테스트
```bash
cargo test -p rhel-bundler
```

## 서명된 폐쇄망 저장소

`airgap::export`는 `rhel_cas::Repository::generate`가 만든 미니 저장소와 PR #11의 정규 Ed25519 서명 문서를 `.tar.zst`에 기록합니다. `airgap::import`는 반입만 수행합니다. 호스트별 설치 승인은 별도의 서명된 `PatchPlan`과 실제 DNF 사전 대조 결과가 있어야 합니다. 기존 `.tar.gz`의 `install.sh`는 설명을 출력하고 종료 코드 1을 반환합니다.

- 첫 ustar 일반 파일은 4 MiB 이하의 `manifest.json`입니다. PR #11의 `Signed<BundleManifest>` 형식에 키 ID, 위임, 폐기 목록, 생성·만료 시각, 순번, 스냅샷 ID, 블롭별 SHA-256과 바이트 길이 표이 들어갑니다.
- 나머지 일반 파일은 `repo/Packages/<sha256>.rpm`, `repo/repodata/`의 지정된 메타데이터 또는 선택 항목 `repo/modules.yaml`입니다. 스냅샷 ID는 ASCII 도메인 `rhel-manager/repo/v1` 뒤에 NUL, 이어서 경로순 각 항목의 `경로 NUL 소문자 64자리 SHA-256 NUL`을 해시한 SHA-256입니다. 경로, 역할, 삭제·추가도 검증됩니다. 아카이브에는 표준 512바이트 영 블록 두 개가 끝에 옵니다.
- 내보내기는 임시 출력 파일에 수행하고 성공 후 이름을 바꿉니다. `Signer::sign`은 PR #11의 `Document::sign`과 `encode` 결과를 반환합니다. `Verifier::authenticate`는 `decode_bundle` 및 로컬에서 신뢰하는 최신 `TrustedPolicy`로 검증한 본문만 반환합니다. 두 trait을 실제 PR #11로 구현한 시험 어댑터는 `tests/crypto11/tests/roundtrip.rs`에 있습니다.
- `RpmTrust::new`에는 운영자가 신뢰하는 벤더 공개키만 등록한 전용 RPM DB 경로를 넘깁니다. 반입 매체에서 키를 등록하는 경로는 없습니다. EL의 `rpmkeys`로 서명 및 페이로드를 확인하고 불합격 RPM은 비공개 격리 디렉터리에 둡니다. EL의 플랫폼 Python 및 DNF 바인딩으로 스냅샷 내부의 버전·파일 제공 조건을 조회하여 해소되지 않는 요구 사항을 반환합니다.
- `Limits` 기본 상한은 파일 65,536개, 파일당 8 GiB, 전체 본문 128 GiB, 압축 매체 130 GiB입니다. 압축 해제 윈도 상한은 128 MiB입니다. 운영자는 매체와 가용 공간에 맞춰 상한을 낮출 수 있습니다. 반입 중에는 현재 키 정책을 보호하는 잠금을 유지해야 합니다. 발행 직전 시간·서명을 재확인하며 CAS 쓰기 잠금 안에서 최신 영속 순번과 대조합니다. 호스트별 의존성 판정, 계정 인증, 키 배포와 감사 로그 연동은 호출자가 맡습니다.

### 재현

EL 컨테이너에서 `cargo test -p rhel-bundler -p rhel-cas`와 `cargo clippy -p rhel-bundler -p rhel-cas --all-targets --no-deps -- -D warnings`를 실행합니다. 워크스페이스 통합 시 루트 잠금 파일을 갱신해야 합니다.

실제 서명과 설치 시험은 Rocky Linux 9의 일회용 컨테이너에서 수행합니다. 준비 단계에서 `createrepo_c`, `dnf-plugins-core`, `rpm-sign`, Rust 도구와 C 컴파일러를 준비하고 `dnf download --destdir=/tmp/pkgs tzdata which`로 시험 RPM 두 개를 확보합니다. 임시 체크아웃의 `crates/rhel-crypto`에 PR #11 소스를 둡니다. 준비 후 네트워크를 끊고 다음 명령을 실행합니다.

```sh
RHM_RPM_FIXTURES=/tmp/pkgs cargo test --locked --offline \
    --manifest-path crates/rhel-bundler/tests/crypto11/Cargo.toml
```

이 시험은 빈 설치 루트에 Rocky 공식 키를 이용해 설치하고 패키지 DB로 결과를 조회합니다. `which`의 미해결 의존성은 경고가 있어야 합니다. 직접 만든 표준 저장소와 패키지 목록도 대조합니다. `fuzz/`의 `archive`는 압축 입력과 ustar 헤더를 변형하는 독립적인 libFuzzer 대상입니다.
