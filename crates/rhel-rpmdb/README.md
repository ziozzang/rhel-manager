# rhel-rpmdb

설치된 패키지의 원본 데이터베이스를 읽어 버전, 파일 목록, 다이제스트, 의존성을 반환한다. Rust 표준 라이브러리와 워크스페이스의 `rhel-core`를 사용한다.

## 입력과 결과

| 공개 API | 입력과 반환값 |
| --- | --- |
| `select_backend` | 호출자가 조사한 SQLite와 BDB의 수정 시각을 받는다. 둘 다 있으면 최신 파일을 고르고 `both_present`를 설정한다. 동률은 SQLite, 후보가 없으면 `None`이다. |
| `read_snapshot` | 변하지 않는 `Read + Seek` DB와 선택적 WAL을 받아 형식을 식별한다. `Snapshot`에는 백엔드, 패키지 목록, 손상된 헤더 수가 있다. |
| `visit_snapshot` | 같은 입력을 한 패키지씩 처리한다. 콜백에서 개별 헤더의 오류 원인을 확인할 수 있다. 최종 반환이 오류면 그동안 받은 행을 폐기한다. 대형 DB에서 메모리를 절약하려면 이 함수를 쓴다. |
| `read_live_sqlite` | 신뢰하는 로컬 경로에서 본 파일과 같은 이름의 `-wal`을 읽기 전용으로 연다. 읽기 전후의 파일 식별자, 길이, 수정 시각과 헤더를 대조한다. 기존 WAL 공간이 재사용될 때는 판독이 멈춘 첫 무효 프레임의 내용도 다시 확인한다. 파일 교체·변경 또는 내용이 있는 롤백 저널이 관측되면 `Error::SnapshotChanged`로 재시도를 요청한다. |
| `parse_header` | RPM 헤더 한 개를 검사해 `Package`를 반환한다. epoch 부재는 `None`, 명시된 0은 `Some(0)`이다. |
| `Snapshot::load_origins` | libdnf4의 `history.sqlite`와 그 WAL을 받아 설치 출처가 확인된 패키지 수를 반환한다. 일치하는 행이 없으면 `repo_id`는 `None`이다. 조회 실패 시 기존 스냅샷을 보존한다. |

`read_snapshot`과 `visit_snapshot`은 파일을 열지 않는다. 컨테이너 경로를 안전하게 여는 일, 후보 경로의 심볼릭 링크 중복 제거, BDB의 안정된 복사본 확보는 호출자가 담당한다. 실행 중인 SQLite의 공개 경로 함수는 동일 로컬 파일시스템에서 일반적인 SQLite 쓰기·체크포인트를 대상으로 한다. 별도로 전달하는 DB와 WAL은 반드시 같은 캡처에서 얻어야 한다.

```rust
use std::io::Cursor;
use rhel_rpmdb::{read_snapshot, Error};

fn installed_names(db: &[u8], wal: Option<&[u8]>) -> Result<Vec<String>, Error> {
    let mut wal = wal.map(Cursor::new);
    let scan = read_snapshot(Cursor::new(db), wal.as_mut().map(|r| r as &mut dyn rhel_rpmdb::ReadSeek))?;
    if scan.bad_blobs != 0 {
        return Err(Error::BadHeaders(scan.bad_blobs));
    }
    Ok(scan.packages.into_iter().map(|p| p.name).collect())
}
```

`files.iter()`는 바이트 단위 디렉터리와 파일명, 설치 상태, 헤더에 기록된 다이제스트를 제공한다. `path()`는 두 경로 조각을 연결한다. 소유자 조회에는 `is_installed()`를 사용한다. 빈 다이제스트는 `None`이며, 알고리즘은 `files.digest_algorithm`에 있다. Provides와 Requires는 원본 순서와 이름·플래그·버전을 유지한다. 기존 `InstalledPackage` 변환은 이전 호출자와 같은 형식으로 의존성을 표시한다. 서명 키 ID는 OpenPGP 서명에 기록된 발급자 정보다. 서명의 암호학적 인증은 별도 절차다.

## 파일 형식과 경계

- SQLite의 테이블 B-tree와 오버플로 체인을 페이지 단위로 읽는다. WAL 프레임의 salt와 누적 체크섬을 확인하고 마지막 유효 커밋까지의 페이지 **위치**를 보관한다. 각 커밋의 크기를 벗어난 페이지와 마지막 커밋 뒤의 불완전한 기록은 버린다. 선언된 DB 크기는 WAL을 반영한 헤더와 커밋 크기로 검사한다. [SQLite 파일 형식](https://www.sqlite.org/fileformat2.html)
- BDB는 Hash v8–10의 버킷과 넘침 페이지를 순회한다. 양쪽 바이트 순서, 인라인 값, 큰 값, 인스턴스 번호 0의 관리 레코드를 처리한다. [RPM의 읽기 전용 BDB 구현](https://github.com/rpm-software-management/rpm/blob/master/lib/backend/bdb_ro.cc)
- RPM 인덱스는 최대 65,535개, 데이터는 최대 268,435,455바이트다. 타입, 정렬, 문자열 종결, 필드 범위, 리전 트레일러, 불변 영역과 설치 시 추가된 영역의 경계를 확인한다. 리전이 없는 구형 헤더도 처리한다. DB 페이지와 WAL 프레임 상한은 각각 1,048,576개다. 숫자와 문자열 배열의 소유 메모리를 확보하기 전에 개수와 범위를 확인한다.
- `bad_blobs > 0`은 일부 패키지 헤더가 손상된 결과다. 페이지 구조나 DB 형식이 깨진 경우 전체 읽기가 오류로 끝난다. 예전 `parse_rpmdb_sqlite_file`도 WAL과 변경 감지를 사용한다. 원본 DB 바이트만 받는 예전 SQLite 함수에는 체크포인트가 끝난 DB를 전달한다.

## 검증 재현

저장소 루트에서 아래 명령을 실행한다. 기본 시험은 커밋된 DB와 기준 출력을 읽는다. Docker, rpm, sqlite3 명령은 기본 시험 실행에 필요하지 않다.

```sh
cargo fmt -p rhel-rpmdb --check
cargo clippy --locked -p rhel-rpmdb --all-targets -- -D warnings
cargo test --locked -p rhel-rpmdb
RPMDB_CASES=250000 cargo test --locked --release -p rhel-rpmdb --test property -- --nocapture
crates/rhel-rpmdb/tests/live.sh
```

`tests/capture.py`는 고정 이미지에서 패키지별 기준 행을 다시 만든다. 각 행에는 NEVRA·소스 RPM·파일 수와 세 개의 SHA-256이 있다. 해시 대상은 원본 순서의 파일 경로와 다이제스트, Provides 튜플, Requires 튜플이다. 기존 6개 DB는 워크스페이스의 `tests/fixtures/rpmdb`, 추가 CentOS 7 DB는 이 크레이트의 `tests/data/centos7`에 있다. `tests/tiny.py`는 작은 SQLite/WAL 변형 시험의 출발 자료를 만든다.

`tests/live.sh`는 musl 시험 바이너리를 만들고 네트워크가 차단된 일회용 UBI 컨테이너 안에서 읽기 전용 마운트, 동시 설치·삭제, BDB 규모 시험을 실행한다. 성능 시험은 `python3 crates/rhel-rpmdb/tests/scale.py /tmp/rpmdb-scale-NEW`로 새 디렉터리에 입력을 만든 뒤 `RPMDB_SCALE_DIR=/tmp/rpmdb-scale-NEW cargo test --locked --release -p rhel-rpmdb --test scale -- --ignored --test-threads=1 --nocapture`로 실행한다. 최대 RSS는 각 시험을 별도 프로세스에서 실행해 측정한다. 이미지별 숫자와 측정 한계는 [검증 결과](RESULT.md)에 있다.
