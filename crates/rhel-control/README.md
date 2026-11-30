# rhel-control

에이전트 인증, 원격 패키지 제어 잡 큐, 위변조 탐지 Audit 로그를 담당하는 컨트롤 플레인 크레이트입니다.

## 주요 모듈
- `auth`: 일회성/TTL Bootstrap Enrollment 토큰 발급, 호스트/컨테이너 에이전트 등록, SHA-256 해시 기반 Bearer 토큰 검증 및 폐기
- `jobs`: 원격 `upgrade` / `remove` 잡 큐(`enqueue`, `poll_next`, `report_result`) 및 `--dry-run`/보호 패키지 가드레일
- `audit`: Append-only `audit.jsonl` + SHA-256 해시 체인(`prev_hash -> entry_hash`) 기록 및 무결성 검증(`verify_chain`)

## 테스트
```bash
cargo test -p rhel-control
```
