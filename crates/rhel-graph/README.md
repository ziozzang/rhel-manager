# rhel-graph

설치된 RPM의 `Requires`/`Provides`를 해석해 의존성 DAG를 구성하고, 업그레이드 영향도 및 미사용 패키지 제거 안전성을 분석하는 크레이트입니다.

## 주요 기능
- `build_dependency_graph`: 패키지 간 의존성 그래프 생성 및 토폴로지 레이어 계산
- `analyze_impact`: 업그레이드 시 하위 의존 패키지, 상위 역의존(Blast Radius), 재시작 필요 서비스, 권장 설치 순서 산출
- `find_unused_leaf_packages`: 역의존 0 & 실행 서비스 미연결 리프(Leaf) 패키지 자동 탐지
- `analyze_removal_impact`: 핵심 보호 패키지(`glibc`, `systemd`, `rpm` 등) 충돌 및 깨지는 상위 패키지 사전 점검

## 테스트
```bash
cargo test -p rhel-graph
```
