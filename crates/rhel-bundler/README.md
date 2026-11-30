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
