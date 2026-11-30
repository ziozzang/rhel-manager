# rhel-secdb-core

압축된 SQLite 기반 Sec-DB(`.sqlite.zst`)의 스키마 정의, 아카이브 압축/해제, 쿼리 및 RPM 버전 비교를 제공하는 코어 라이브러리입니다.

## 주요 모듈
- `db`: SQLite Sec-DB 스키마 초기화 및 연결 관리
- `archive`: `.sqlite.zst` zstd 압축 및 원자적 아카이브 처리
- `query`: 패키지/CVE/Advisory 조회 인터페이스
- `rpmver`: RPM EVR 버전 비교 유틸리티

## 테스트
```bash
cargo test -p rhel-secdb-core
```
