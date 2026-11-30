# rhel-secdb

호스트/컨테이너의 설치 패키지 목록을 로컬 Sec-DB와 대조해 취약점 및 우선순위 리스크를 산출하는 매칭 엔진입니다.

## 주요 기능
- `Matcher::load_from_file`: Sec-DB JSON 로드 (서버 런타임 동적 핫리로드 지원)
- `Matcher::analyze`: `rhel-core::rpmver::compare_evr`로 RHSA/RHEA 영향 버전 비교
- **리스크 스코어링**: CVSS v3.1 + CISA KEV(실제 악용/오남용 가중치) + EPSS 기반 0~100 우선순위 산출

## 테스트
```bash
cargo test -p rhel-secdb
```
