# rhel-rpmdb

`libsqlite3`나 `rpm` 서브프로세스 없이 RHEL 9+ `/var/lib/rpm/rpmdb.sqlite`를 **순수 Rust로 직접 파싱**하는 크레이트입니다.

## 주요 모듈
- `sqlite`: SQLite3 파일 포맷 3 B-Tree(Interior/Leaf + Overflow 페이지) 읽기 전용 파서 — `Packages(hnum, blob)` 테이블에서 바이너리 RPM 헤더 추출
- `header`: 빅엔디안 바이너리 RPM Header 파서 및 테스트용 빌더 (`RPMTAG_NAME/VERSION/RELEASE/EPOCH/ARCH/PROVIDES/REQUIRES` + 버전 비교 플래그 복원)

## 활용
- 호스트 `/var/lib/rpm/rpmdb.sqlite` 비루트 읽기 전용 수집
- 컨테이너 rootfs 내 `rpmdb.sqlite` 오프라인 직접 스캔
- 서버 측 원본 DB 업로드(`POST /api/v1/scans/rpmdb`) 파싱

## 테스트
```bash
cargo test -p rhel-rpmdb
```
