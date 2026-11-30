# rhel-core

워크스페이스 전체 크레이트가 공유하는 **Zero-Dependency 핵심 라이브러리**입니다.

## 주요 모듈
- `model`: 호스트/컨테이너 메타(`TargetMeta`), 스캔 결과(`HostScan`), Sec-DB(`Advisory`, `CVEInfo`), 의존성 그래프(`DependencyGraph`, `ImpactAnalysis`, `RemovalImpact`), 에이전트/잡/Audit(`AgentRecord`, `PackageJob`, `AuditEntry`) 도메인 모델
- `rpmver`: 표준 RPM `rpmvercmp` 알고리즘 기반 `Epoch:Version-Release` 비교 (`compare_evr`)
- `json`: 외부 크레이트 없는 경량 JSON 파서 및 직렬화기
- `sha256`: FIPS 180-4 순수 Rust SHA-256 해시 유틸리티

## 테스트
```bash
cargo test -p rhel-core
```
