# rhel-scanner

대상 RHEL 호스트 또는 컨테이너에서 실행되는 정적 단일 바이너리 에이전트 CLI(`rhel-sec-scanner`)입니다.

## 주요 기능
- RHEL 9+ `/var/lib/rpm/rpmdb.sqlite` 직접 파싱 (서브프로세스 없이 순수 Rust 읽기 전용)
- `--rpmdb <경로> --upload-raw-rpmdb`: 원본 `rpmdb.sqlite` 바이너리를 서버(`POST /api/v1/scans/rpmdb`)로 직접 전송
- `--enroll <토큰>`: 호스트/컨테이너 메타(`--target-type`, `--image-ref`, `--tags`) 등록 및 Bearer 토큰 발급
- `--mock-file <JSON>`: 비-RHEL 로컬 테스트 지원

## 테스트
```bash
cargo test -p rhel-scanner
```
