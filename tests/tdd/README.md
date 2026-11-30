# RHEL Manager Python TDD Suite (`tests/tdd`)

외부 패키지(`pip`) 없이 Python 3 표준 라이브러리만으로 실행되는 서버 연동 & 멀티 Repo 의존성 계약 테스트 스위트입니다.

## 실행
```bash
python3 -m unittest discover -s tests/tdd -v
```

## 포함 테스트
- `fixtures.py`: RHEL 9 `rpmdb.sqlite`(바이너리 RPM Header) 및 `rhel-secdb-core` SQLite 3-Layer 스키마 픽스처 생성기
- `test_multi_repo_graph.py`:
  - `rpmdb.sqlite` 원본 테이블 계약 검증
  - `rhel-secdb-core` SQLite 스키마(`cves`, `vuln_status`) 계약 검증
  - 멀티 Repo(`BaseOS` + `AppStream` + `EPEL`) `repomd.xml` → `primary.xml(.gz)` SHA-256 검증, 병합, 교차 저장소 Blast Radius 및 미러 누락 라이브러리 탐지 검증
