# rhel-manager — 상세 검토 및 테스트 근거서 (`docs/TEST_BASIS.md` v1.0)

> `ACCEPTANCE.md`의 각 기준이 **왜 그 수준인지**, 그리고 **어떤 테스트 케이스로 확인하는지**의 근거를 적는다.
> 테스트 케이스는 임의로 만들지 않는다. 모든 케이스는 아래 넷 중 하나에서 나와야 한다.

## 0. 근거 등급

| 표기 | 의미 | 이 문서 작성 시 확인 방법 |
|---|---|---|
| **[U]** | 원본 구현의 소스에서 직접 확인 | 아래 커밋을 내려받아 해당 줄을 읽음 |
| **[S]** | 공식 명세·매뉴얼 | SQLite file format, proc(5), openat2(2), SPDX 2.3, purl spec 등 |
| **[C]** | 현재 rhel-manager 코드를 읽거나 실행해 확인 | 커밋 `890e649` |
| **[V]** | 아직 가정. 구현 전에 실측으로 확정해야 함 | 확정되면 등급을 바꾸고 값을 적는다 |

확인에 쓴 원본 커밋: `rpm 7c4768a (2026-11-17)`, `dnf-plugins-core 9dc69c5 (2026-10-30)`, `syft 83a542e (2026-11-27)`.

**[V] 항목은 테스트 케이스의 기대값을 아직 쓸 수 없다는 뜻이다.** 구현 에이전트는 [V]를 만나면 먼저 실측 스크립트를 작성해 값을 확정하고 이 문서를 고친 뒤 테스트를 쓴다.

---

## 1. 버전 비교 (VER)

### 1.1 정본

- 세그먼트 비교: `rpm/rpmio/rpmvercmp.cc`의 `rpmvercmp()` [U]
- EVR 정렬 비교: `rpm/rpmio/rpmver.cc`의 `rpmverCmp()` [U]
- 의존성 범위 겹침: 같은 파일의 `rpmverOverlap()` [U]
- 원본 테스트 벡터: `rpm/tests/rpmvercmp.at` (활성 91개 + 주석 처리 12개) [U]

### 1.2 검토 결과

1. **현재 두 구현(`rhel-core`, `rhel-secdb-core`) 모두 원본 벡터 103개를 통과한다** [C: 이번에 벡터를 추출해 두 구현에 돌려 불일치 0 확인]. 알고리즘 자체는 맞다. 남은 일은 단일화와 회귀 방지다.
2. **비교 함수가 사실 세 종류다.** 지금 코드와 SPEC은 이를 구분하지 않았다.
   - (a) 세그먼트 비교 `rpmvercmp(a, b)`.
   - (b) 정렬용 EVR 비교 `rpmverCmp`: epoch 없음은 `"0"`. 릴리스는 한쪽만 없으면 **없는 쪽이 낮다** [U: `compare_values`].
   - (c) 의존성 매칭 `rpmverOverlap`: 한쪽에 릴리스가 없으면 **릴리스를 비교하지 않는다**. 그리고 릴리스 없는 쪽이 `=` 조건을 가지면 무조건 일치 [U].
   - "설치 버전이 수정 버전보다 낮은가"는 (b), "provides가 requires를 만족하는가"는 (c)다. 섞으면 `Requires: openssl-libs >= 3.0`이 `3.0-1`에 불일치로 나오는 식의 오류가 생긴다.
3. **epoch 비교도 (b)와 (c)가 다르다.** (c)는 양쪽 다 있으면 문자열을 `rpmvercmp`로, 한쪽만 있고 0보다 크면 그쪽이 높다 [U].
4. **비 ASCII 문자는 구분자 취급**이다(`risalnum`이 ASCII 전용) [U: 주석 처리된 벡터 `1.1.α` vs `1.1.β` = 0].
5. **끝에 남은 구분자는 무시**된다: 루프가 구분자를 건너뛴 뒤 양쪽이 모두 끝나면 0 [U].
6. 원본에서 주석 처리된 `1b.fc17` 계열 6개는 현재 원본 알고리즘으로 계산한 값과 우리 구현이 일치한다 [C]. 원본은 이 묶음을 현재 동작의 기록이라고 설명한다. UBI 9 librpm 실측 결과는 아래 Step 1 기록에 있다 [C].

### 1.3 테스트 케이스 도출

| TC | 기준 | 입력 | 기대 | 근거 |
|---|---|---|---|---|
| VER-T01 | VER-02 | `rpmvercmp.at`의 103개 벡터를 파일로 추출해 그대로 사용(원본 갱신 시 재추출) | 전부 일치 | [U] |
| VER-T02 | VER-03 | `1.0.` vs `1.0`, `1.0-` vs `1.0`, `+` vs `_` | 0 | [U] 1.2-5 |
| VER-T03 | VER-03 | `1.a` vs `1.1`, `a` vs `1` | 숫자 쪽이 높음 | [U] "numeric segments are always newer" |
| VER-T04 | VER-03 | `0` vs `00`, `1.0` vs `1.00`, `1.0` vs `1` | 0, 0, 앞이 높음 | [U] 선행 0 제거 후 길이 비교 |
| VER-T05 | VER-03 | 45자리 숫자 vs 그보다 1 큰 수, 같은 길이 사전순 | 길이→사전순 | [U] 정수 변환 금지 주석 |
| VER-T06 | VER-03 | `1.0~` vs `1.0`, `1.0~~` vs `1.0~`, `1.0^` vs `1.0`, `1.0~rc1^git1` vs `1.0~rc1` | 앞이 낮음, 낮음, 높음, 높음 | [U] 벡터 + 틸드·캐럿 분기 |
| VER-T07 | VER-03 | `1.1.α` vs `1.1.β`, `1.1.αα` vs `1.1.α` | 0 | [U] |
| VER-T08 | VER-07 | (b) `1.0` vs `1.0-1` | 뒤가 높음 | [U] `compare_values` |
| VER-T09 | VER-07 | (c) provides `foo = 1.0-1`, requires `foo >= 1.0` / `foo = 1.0` / `foo < 1.0` | 일치 / 일치 / 불일치 | [U] `rpmverOverlap` |
| VER-T10 | VER-07 | (c) epoch: provides `1:1.0`, requires `>= 2.0`(epoch 없음) | 일치 | [U] 한쪽만 epoch>0 |
| VER-T11 | VER-04 | 기준 repo의 패키지명별 전체 버전 목록 정렬 | librpm 정렬과 동일 | 실데이터. 합성 입력이 못 덮는 조합 확인 |
| VER-T12 | VER-05 | 무작위 3쌍의 추이성 | 위반 0 | 정렬에 쓰이므로 순서 공리 필수 |

**수량의 근거:** 50,000건은 알파벳을 `{0-9, a-z, A-Z, ., -, _, +, ~, ^}`로, 길이를 1~24로 두었을 때 2-세그먼트 조합의 종류(숫자/알파/틸드/캐럿/끝 × 양쪽)를 각 수백 회 이상 덮는 최소치로 잡은 값이다 [C: 고정 시드에서 처음 18/18에 도달한 시점은 7,474쌍. ACCEPTANCE의 차분 최소 수량은 유지].

---

## 2. rpmdb 리더 (RPMDB)

### 2.1 정본

- SQLite 백엔드: `rpm/lib/backend/sqlite.cc` [U], SQLite Database File Format 문서 [S]
- BerkeleyDB 읽기 전용 백엔드: `rpm/lib/backend/bdb_ro.cc` [U] — rpm 자신이 libdb 없이 BDB를 읽는 구현이므로 우리 리더의 참조 구현이다
- 헤더 형식과 검증: `rpm/lib/header.cc`의 `hdrblobInit`, `hdrblobVerifyInfo`, `hdrblobVerifyRegion` [U]
- syft가 찾는 경로: `**/{var/lib,usr/share,usr/lib/sysimage}/rpm/{Packages,Packages.db,rpmdb.sqlite}` [U: `syft/pkg/rpm.go`]

### 2.2 검토 결과

1. **WAL 지원은 선택이 아니라 필수다.** rpm은 DB를 열 때 `journal_mode = WAL`, WAL 유지(`SQLITE_FCNTL_PERSIST_WAL`), `wal_autocheckpoint = 10000`페이지로 설정한다 [U: sqlite.cc 171~176행]. 기본 임계값보다 훨씬 높으므로 **최근 설치분이 본 파일에 없고 WAL에만 있는 상태가 정상적으로 오래 지속**될 수 있다. 현재 코드는 WAL을 읽지 않는다 [C].
2. **WAL 프레임 유효성 규칙** [S]: WAL 헤더 32바이트(매직 `0x377f0682`/`0x377f0683`이 체크섬 엔디언을 결정, salt-1/salt-2), 프레임 헤더 24바이트(페이지 번호, 커밋이면 0이 아닌 DB 크기, salt, 누적 체크섬). 헤더와 salt가 다른 프레임은 이전 체크포인트의 잔재이므로 버린다. 마지막 유효 커밋 프레임까지만 적용한다.
3. **테이블 정의** [U]: `Packages(hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)`. `hnum`이 rowid이므로 레코드의 해당 열은 NULL로 저장된다. 현재 코드는 "첫 번째 비어 있지 않은 BLOB 열"을 고르는데 [C], 열 위치(인덱스 1)로 고정하는 편이 정확하다.
4. **헤더 한도** [U: header.cc 134·166행]: 태그 수 `il ≤ 0xFFFF`, 데이터 `dl ≤ 0x0FFFFFFF`(256 MiB). SPEC v1.0의 64 MiB는 **서명 헤더**의 한도(`il ≤ 32`, `dl ≤ 64 MiB`)와 혼동한 값이다. 본 헤더는 원본 한도를 따른다.
5. **헤더 구조** [U]: 인덱스 항목 16바이트(tag, type, offset, count). 타입별 크기·정렬은 `typeSizes`/`typeAlign` 표(INT16=2, INT32=4, INT64=8, 문자열류는 가변). rpmdb에 저장된 블롭은 매직이 없고 첫 항목이 영역 태그(`HEADERIMMUTABLE`)다.
6. **설치 시 추가되는 태그는 불변 영역 밖(뒤쪽 항목)에 있다** [U: 영역 처리 코드]. `INSTALLTIME` 등이 여기 해당하므로 영역 항목 수가 아니라 전체 `il`을 순회해야 한다. 현재 코드는 전체를 순회한다 [C: 올바름].
7. **현재 헤더 파서의 결함** [C]
   - `SOURCERPM(1044)`, 라이선스, 벤더, 서명, 모듈 라벨, 파일 목록 태그를 읽지 않는다. SBOM의 `upstream` 한정자와 Sec-DB의 소스 패키지 매칭에 필요하다.
   - `offset >= store.len()`이면 **조용히 건너뛴다.** 손상을 보고하지 않으므로 RPMDB-08("깨진 블롭 수 보고")을 만족하지 못한다.
   - epoch을 문자열 `"0"` 기본값으로 둔다. "없음"과 "0"이 구분되지 않는다. syft는 epoch 태그가 있을 때만 버전 앞에 `N:`을 붙이고 purl에 `epoch=`을 넣는다 [U: `toELVersion`, `packageURL`]. 구분을 잃으면 SBOM-03을 만족할 수 없다.
8. **현재 SQLite 리더의 결함** [C]
   - DB 파일 전체를 `&[u8]`로 받는다. 실제 호스트의 `rpmdb.sqlite`는 패키지 수에 비례해 수십~수백 MB가 될 수 있어 [V: 기준 호스트에서 실측] 에이전트 RSS 상한(40 MiB)과 양립하지 않는다. 페이지 단위 `Read + Seek` 접근으로 바꿔야 한다.
   - `Vec::with_capacity(payload_len)`: 셀의 payload 길이(신뢰 불가 varint)를 그대로 할당 크기로 쓴다. 조작된 DB 하나로 메모리 고갈이 가능하다.
   - 오버플로 체인에 방문 집합이 없다. 순환하면 `payload_len`에 도달할 때까지 같은 페이지를 반복해 붙인다.
   - `page[hdr_off + n]` 직접 인덱싱 다수. 현재는 페이지 크기 검사 덕에 안전하지만 불변 규칙 3 위반이다.
9. **잠금 확인 방식** [C]: 현재는 `/proc/*/comm`이 `rpm|dnf|dnf5|yum|rpm-ostree`인지로 판단한다. `microdnf`, `packagekitd`, `dnf-automatic`, `rpmkeys`, `rpmdb`가 빠져 있고 이름 기반이라 우회된다. rpm이 실제로 쓰는 `.rpm.lock` 파일 잠금 상태를 조회하는 방식으로 바꾼다 [V: `rpmlock` 구현에서 잠금 종류(fcntl) 확인].
10. **경로 후보**: `/var/lib/rpm`, `/usr/lib/sysimage/rpm`, `/usr/share/rpm`(rpm-ostree·이미지 모드 계열) [U: syft glob]. 심볼릭 링크로 서로 가리키는 경우가 있으므로 실경로 기준으로 중복 제거.
11. **`gpg-pubkey`**: 아키텍처·소스 RPM이 없는 의사 패키지다. syft의 RPM cataloger에는 이를 걸러내는 코드가 없다 [U: 디렉터리 내 검색 결과 없음]. 따라서 SBOM에 포함하되 취약점 매칭 대상에서는 제외한다. UBI 10은 rpm 4.19.1.1에서 3개를 rpmdb에 보관했다 [C].
12. **BerkeleyDB**: `bdb_ro.cc`가 다루는 범위(해시 DB, 바이트 순서 뒤집힘, 오버플로 페이지)를 그대로 테스트 범위로 삼는다 [U]. UBI 8은 Hash v9였다 [C]. 전체 RHEL 8 설치 유형은 별도 확인 대상이다.

### 2.2.1 Container measurements (2026-12-01, linux/amd64)

`tests/oracle/capture.sh` measures the link itself, its resolved path, the RPM
database macro, the main file length in bytes and the installed key headers.
The exact images are in `tests/oracle/images.lock`. Raw observations and RPM
inventories are under `tests/fixtures/rpmdb/<image>/`.

| Image | /var/lib/rpm | Main file | Bytes | RPM headers |
|---|---|---|---:|---:|
| ubi8 | directory | Packages | 11,177,984 | 185 |
| ubi9 | directory | rpmdb.sqlite | 14,622,720 | 188 |
| ubi10 | symlink to `../../usr/lib/sysimage/rpm` | rpmdb.sqlite | 15,110,144 | 176 |
| rockylinux8 | directory | Packages | 8,712,192 | 148 |
| rockylinux9 | directory | rpmdb.sqlite | 6,115,328 | 147 |
| almalinux9 | directory | rpmdb.sqlite | 6,754,304 | 159 |

On UBI 10, `%{_dbpath}` resolves to `/usr/lib/sysimage/rpm` and `%{_keyring}`
expands to `rpmdb`. The database has three `gpg-pubkey` headers. Both EL8
`Packages` files are little-endian Berkeley DB Hash version 9. Reference VM
database sizes and performance ceilings in §2.2-8 and §2.4 still require
separate measurements under the specified workloads.

### 2.3 테스트 케이스 도출

| TC | 기준 | 입력·상황 | 기대 | 근거 |
|---|---|---|---|---|
| RPMDB-T01 | RPMDB-01 | 매트릭스 6종 이미지에서 추출한 실제 DB(저장소에 fixture로 커밋) | `rpm -qa` 출력(이미지 빌드 시 함께 저장)과 diff 0 | 오라클 |
| RPMDB-T02 | RPMDB-03 | `dnf install` 직후, 체크포인트 전 상태로 복사한 DB + WAL | 새 패키지 포함 | [U] 2.2-1 |
| RPMDB-T03 | RPMDB-03 | WAL 뒤쪽에 salt가 다른 옛 프레임이 남은 파일 | 옛 프레임 무시 | [S] 2.2-2 |
| RPMDB-T04 | RPMDB-03 | 마지막 트랜잭션의 커밋 프레임만 잘라낸 WAL | 그 트랜잭션 전체 무시 | [S] 커밋 프레임 규칙 |
| RPMDB-T05 | RPMDB-03 | 프레임 1바이트 변조(체크섬 불일치) | 해당 프레임 이후 무시, `Partial` 아님(정상 동작) | [S] |
| RPMDB-T06 | RPMDB-03 | 길이 0인 WAL(닫을 때 TRUNCATE 체크포인트 후 상태) | 본 파일만으로 정상 | [U] sqlite.cc 215행 |
| RPMDB-T07 | RPMDB-07 | epoch 태그가 없는 패키지 / 0인 패키지 / 1인 패키지 | `has_explicit_epoch` = false / true / true | [U] syft `toELVersion` |
| RPMDB-T08 | RPMDB-07 | `INSTALLTIME`이 영역 밖 항목에 있는 실제 블롭 | 값 추출 | [U] 2.2-6 |
| RPMDB-T09 | RPMDB-08 | `il = 0x10000`, `dl = 0x10000000` | 오류(한도 초과) | [U] 2.2-4 |
| RPMDB-T10 | RPMDB-08 | 항목 offset이 `dl` 밖, INT32 항목의 홀수 offset, 타입 값 10~15, 종결 NUL 없는 문자열, count × 크기가 범위 초과 | 각각 타입 있는 오류 + `bad_blobs` 집계, 나머지 패키지는 정상 반환 | [U] `hdrblobVerifyInfo`의 검사 항목을 하나씩 케이스화 |
| RPMDB-T11 | RPMDB-08 | 셀 payload 길이 varint = 2^40 | 할당 없이 오류 | [C] 2.2-8 |
| RPMDB-T12 | RPMDB-08 | 오버플로 체인이 자기 자신·앞 페이지를 가리킴, B-Tree 자식이 조상을 가리킴 | 오류, 시간·메모리 유한 | [C] 2.2-8 |
| RPMDB-T13 | RPMDB-08 | 페이지 크기 필드 0, 3, 513, 1(=65536), 예약 영역 255 | 앞 셋 오류, 뒤 둘 정상 처리 | [S] 헤더 오프셋 16·20 |
| RPMDB-T14 | RPMDB-08 | `sqlite_schema`가 여러 페이지(내부 노드)인 DB, `Packages` 테이블이 없는 DB | 정상 / 명확한 오류 | [S] |
| RPMDB-T15 | RPMDB-04 | 반복 `dnf install/remove` 중 100회 수집 | panic 0, 결과가 전·후 집합 중 하나 또는 `Partial` | 잠금 없이 읽는 설계의 위험 지점 |
| RPMDB-T16 | RPMDB-05 | 수집 전후 `/var/lib/rpm` 메타데이터 비교, 읽기 전용 마운트 | 변화 0 | rpm이 WAL 유지를 켠 이유가 비특권 읽기 지원 [U 주석] |
| RPMDB-T17 | RPMDB-02 | 세 후보 경로, 서로 심볼릭 링크인 구성 | 한 번만 읽음 | [U] 2.2-10 |
| RPMDB-T18 | RPMDB-01 | `gpg-pubkey` 포함 호스트 | 오라클과 같은 방식으로 포함 | 2.2-11 |
| RPMDB-T19 | RPMDB-09 | 기준 호스트 DB | 2.4 참조 | 2.4 |
| RPMDB-T20 | RPMDB-01 | RHEL 8 BDB: 패키지 200 / 1,500개, 큰 헤더(kernel, 오버플로 페이지 사용) | 오라클 diff 0 | [U] `bdb_ro.cc` 범위 |

### 2.4 수치 기준의 근거

- **성능 상한은 절대값이 아니라 오라클 대비로 확정한다.** 기준 호스트에서 `rpm -qa`(캐시 warm)의 소요 시간과 RSS를 재고, 우리 리더는 "시간 ≤ 1.0배, RSS ≤ 0.5배"를 M으로 둔다. ACCEPTANCE의 150 ms / 30 MiB는 그 측정 전의 잠정값이다 [V].
- **syft 대비 구조적 이점** [U]: syft는 rpmdb 전체를 임시 파일로 복사한 뒤 연다(`parseRpmDB`의 `io.Copy`). 우리는 복사도 임시 파일도 없다. RPMDB-05(쓰기 0)와 SBOM-14(속도)의 근거다.

---

## 3. 프로세스·라이브러리·포트 (PROC)

### 3.1 정본

- `/proc` 파일 형식과 접근 규칙: proc(5) [S]
- 재시작 필요 판정: `dnf-plugins-core/plugins/needs_restarting.py` [U]
- 포트 목록 오라클: `ss` (iproute2)

### 3.2 검토 결과

1. **`dnf needs-restarting`의 실제 판정 방식** [U]: 각 프로세스의 `smaps`에서 `/`로 시작하는 경로를 모으고, ` (deleted)` 접미사와 rpm의 임시 접미사(`;[0-9A-Fa-f]{8,}`)를 떼어낸 뒤, 그 파일을 소유한 패키지의 **설치 시각이 프로세스 시작 시각보다 늦으면** 재시작 대상으로 본다. "삭제됨" 여부로 판정하지 않는다.
   - 따라서 ACCEPTANCE v1.0의 PROC-07("우리 결과가 dnf 결과를 포함")은 방향이 반대였다. dnf 방식은 실행 권한 없는 데이터 파일 매핑이나, 갱신 후 새로 로드한 파일까지 잡으므로 **dnf 결과가 더 넓다.** 기준을 "호스트 프로세스에 대해 우리 결과 ⊆ dnf 결과, 차집합은 전건 분류"로 고친다.
   - 우리 방식이 dnf보다 나은 지점: ① RPM 소유가 아닌 파일도 잡는다 ② 컨테이너 프로세스를 호스트 rpmdb에 잘못 대조하지 않는다(dnf는 구분하지 않는다).
2. **rpm은 교체되는 옛 파일을 `이름;16진수`로 바꾼 뒤 지운다** [U: `presumed_name` 주석]. 그래서 maps에는 `libssl.so.3;6565a1b2 (deleted)` 형태로 보인다. 현재 코드의 `split(';')` 처리는 방향이 맞지만 [C], 정규식 없이 첫 `;`에서 자르므로 경로에 `;`가 있으면 틀린다. dnf와 같은 패턴(끝에 붙은 8자리 이상 16진수)으로 맞춘다.
3. **재부팅 권고 패키지 목록** [U]: `kernel`, `kernel-core`, `kernel-rt`, `glibc`, `linux-firmware`, `systemd`, `dbus`, `dbus-broker`, `dbus-daemon`, `microcode_ctl` (설치 시각이 부팅 시각보다 늦을 때). SPEC v1.0의 목록(`udev` 포함, `dbus-broker`·`kernel-rt` 누락)을 이것으로 교체한다. 부팅 시각은 dnf처럼 `/proc/stat`의 `btime`과 PID 1 시작 시각을 함께 본다 [U].
4. **현재 maps 파서의 결함** [C]
   - `split_whitespace()` 후 `join(" ")`: 경로 안의 연속 공백·탭이 한 칸으로 뭉개진다. 여섯 번째 필드의 시작 위치부터 줄 끝까지를 그대로 써야 한다 [S: 필드 형식].
   - 실행 권한(`x`) 여부를 보지 않는다. 삭제된 `locale-archive`, gconv·폰트·아이콘 캐시 같은 데이터 매핑도 재시작 사유로 잡힌다. 보안상 의미가 있는 것은 실행 매핑이다.
   - 파일 전체를 문자열로 읽는다. JVM처럼 매핑이 수만 줄인 프로세스에서 메모리가 튄다. 줄 단위 스트리밍으로 바꾼다.
   - 컨테이너 프로세스를 구분하지 않는다. 컨테이너 안 경로가 호스트 경로처럼 보고된다.
5. **`/proc/[pid]/stat`의 comm은 괄호·공백을 포함할 수 있다** [S]. 마지막 `)`를 기준으로 잘라야 한다. dnf도 시작 시각을 이 파일에서 읽는다 [U]. comm은 15자로 잘린다.
6. **exe의 ` (deleted)` 접미사는 문자열만으로는 모호하다**(실제 파일명이 그렇게 끝날 수 있다). `/proc/[pid]/exe`를 `stat`해 링크 수가 0인지로 확정한다 [실측 2026-12-01: Rocky 9 컨테이너, 커널 6.12.113에서 실제 접미사 파일의 링크 수 1, unlink 뒤 0 및 접미사 두 번. RHEL 커널별 확인은 [V]. rhel-proc/tools/probe-exe.sh].
7. **현재 cgroup 파서의 결함** [C]
   - `line.split(':').nth(2)`: 경로에 `:`가 있으면 잘린다. 세 조각으로만 나눠야 한다(`hierarchy-ID:controllers:path`) [S].
   - `.scope`를 보지 않는다. 컨테이너와 세션이 여기에 해당한다.
   - cgroup v1에서 컨트롤러별로 경로가 다를 수 있는데 처음 맞는 줄을 쓴다. `name=systemd` 줄을 우선해야 한다.
8. **`/proc/net/tcp` 형식** [S]: 주소는 16진수이며 IPv4는 호스트 바이트 순서의 32비트 값이라 x86에서는 뒤집혀 보인다(`0100007F:1F90` = 127.0.0.1:8080). IPv6는 32비트 워드 4개가 각각 같은 방식이다. 상태 `0A`가 LISTEN이고 `uid`, `inode` 열이 있다. UDP에는 LISTEN이 없으므로 "바인드됐고 상대 주소가 0"인 소켓을 수신 대기로 본다. aarch64는 리틀 엔디언이라 같지만 변환은 아키텍처의 엔디언을 따라야 한다.
9. **`/proc/net`은 읽는 쪽의 네트워크 namespace만 보여준다** [S]. 컨테이너의 포트는 `/proc/<그 컨테이너의 pid>/net/tcp`로 읽는다.
10. **소유 프로세스가 없는 리스닝 소켓이 정상적으로 존재한다**: 커널이 직접 여는 소켓(NFS 등)과, systemd 소켓 활성화로 PID 1이 대신 들고 있는 소켓이다. 후자는 `.socket` 유닛에 귀속해야 한다 [실측 2026-12-01: Rocky 9 systemd 컨테이너에서 dbus.socket의 inode가 PID 1 fd에 보임. fd 링크에는 inode만 있고 systemctl list-sockets의 엔드포인트로 유닛 이름 대조. rhel-proc/tools/probe-systemd.sh].
11. **권한 경계** [S: proc(5)의 ptrace 접근 검사 설명]
    - `exe`, `maps`, `fd`, `root`, `cwd`는 ptrace 읽기 수준 검사를 통과해야 한다. 같은 UID라도 dumpable이 꺼진 프로세스(setuid 실행 파일, `prctl`로 끈 경우)는 읽지 못한다. 그래서 SPEC §4.4의 "같은 UID 프로세스만"도 보장이 아니라 상한이다.
    - `/proc`이 `hidepid` 옵션으로 마운트되면 일반 사용자는 남의 PID 디렉터리 자체를 못 본다. 이때 NonRoot의 프로세스 목록은 `Partial`이다. SPEC §4.4 표의 "프로세스 목록: 전체"는 `hidepid=0`일 때만 참이다.

### 3.3 테스트 케이스 도출

| TC | 기준 | 입력·상황 | 기대 | 근거 |
|---|---|---|---|---|
| PROC-T01 | PROC-02 | comm이 `a) R 1 (b`, 공백 포함, 15자 초과인 프로세스 | 필드 밀림 없음 | [S] 3.2-5 |
| PROC-T02 | PROC-06 | 경로에 연속 공백·탭·`;`·개행(`\012` 이스케이프)이 있는 매핑 | 경로 보존 | [S] 3.2-4 |
| PROC-T03 | PROC-06 | 접미사 `;6565a1b2`(8자리), `;abc`(3자리), 중간에 `;` | 첫째만 제거 | [U] 정규식 |
| PROC-T04 | PROC-06 | 삭제된 매핑 종류별: 실행 권한 있는 `.so`, 실행 권한 없는 `.so` 데이터 세그먼트, `locale-archive`, `/memfd:x`, `/SYSV…`, `/dev/zero`, `/[aio]`, `/dev/shm/…`, JIT 임시 파일 | 첫째만 재시작 사유. 나머지는 사유 아님 | 3.2-4, 오탐 0 요구(PROC-06) |
| PROC-T05 | PROC-06 | 10종 서비스(sshd, nginx, httpd, postgres, python, java, node, 정적 Go, prefork 다중 워커, 장수 셸) 실행 중 `openssl-libs`·`glibc`·`zlib` 갱신 | 해당 라이브러리를 실제로 매핑한 프로세스 전부 탐지 | 실환경 재현 |
| PROC-T06 | PROC-07 | T05 직후 `dnf needs-restarting` | 우리 PID 집합 ⊆ dnf 집합. 차집합 전건을 "데이터 매핑 / 갱신 후 로드 / 기타"로 분류 | [U] 3.2-1 |
| PROC-T07 | PATCH-11 | 3.2-3 목록의 각 패키지를 갱신한 뒤 | `dnf needs-restarting -r`의 종료 코드와 판정 일치 | [U] |
| PROC-T08 | PROC-06 | 실행 파일을 갱신·삭제한 프로세스, 이름이 실제로 ` (deleted)`로 끝나는 실행 파일 | 앞은 `exe_deleted`, 뒤는 아님 | 3.2-6 |
| PROC-T09 | PROC-04 | cgroup v1/v2 각각: 시스템 서비스, 인스턴스 유닛(`foo@a:b.service`), 사용자 서비스(`user@1000.service` 아래), 세션 scope, 컨테이너 scope | `systemctl status <pid>`가 보이는 유닛과 일치 | [C] 3.2-7 |
| PROC-T10 | PROC-08 | `127.0.0.1:8080`, `0.0.0.0:22`, `[::1]:9000`, `[::]:443`(v6only 0/1), 특정 주소 바인드, UDP 53, 연결된 UDP 소켓 | `ss -lntupH`와 집합 일치, 마지막은 제외 | [S] 3.2-8 |
| PROC-T11 | PROC-08 | 컨테이너 3개가 각자 netns에서 같은 포트 80 수신 | 3건, 각각 다른 컨테이너에 귀속 | [S] 3.2-9 |
| PROC-T12 | PROC-09 | prefork 서버(부모+워커 4개가 같은 소켓 보유), fd 전달받은 프로세스 | 보유 PID 전부 나열 | `ss -p` 동작 |
| PROC-T13 | PROC-09 | systemd 소켓 활성화 유닛(아직 서비스 미기동), 커널 소유 소켓 | `.socket` 유닛 귀속 / `pid: None` + 사유 | 3.2-10 |
| PROC-T14 | PRIV-03 | NonRoot로 수집: 같은 UID의 일반 프로세스, 같은 UID의 non-dumpable 프로세스, 타 UID 프로세스 | 읽힘 / 안 읽힘 / 안 읽힘, 모두 `coverage`에 사유별 집계 | [S] 3.2-11 |
| PROC-T15 | PRIV-03 | `/proc`을 `hidepid=2`로 다시 마운트한 뒤 NonRoot 수집 | 프로세스 목록 `Partial`, 종료 코드 3 | [S] 3.2-11 |
| PROC-T16 | PROC-01 | 수집 중 초당 200개 프로세스를 생성·종료, PID 순환 유도 | panic 0, 서로 다른 프로세스의 정보 혼합 0 | `(pid, starttime)` 식별의 이유 |
| PROC-T17 | PROC-12 | 명령줄에 `--password=x`, `-pSecret`, `mysql://u:p@h/`, `TOKEN=…`를 가진 프로세스 | 저장값에 원문 없음 | 수집 데이터가 중앙에 모이므로 필수 |
| PROC-T18 | PROC-13 | 매핑 5만 줄인 JVM 포함 | RSS 상한 유지 | [C] 3.2-4 |

---

## 4. 권한 모델 (PRIV) — 보강

1. **판별의 근거는 `CapEff`가 아니라 실제 시도 결과여야 한다.** capability가 있어도 SELinux, `hidepid`, user namespace 때문에 막힐 수 있고(3.2-11), 반대로 없어도 되는 경우가 있다. `PrivilegeLevel`은 요약 표시일 뿐이고 `coverage`의 영역별 값은 접근 성공·실패 집계로 채운다.
2. **capability는 대상의 user namespace에 대해 평가된다** [S: user_namespaces(7)]. 초기 namespace에서 `CAP_SYS_PTRACE`를 가진 수집기는 rootless 컨테이너의 프로세스도 볼 수 있다. 수집기를 컨테이너 안에서 돌리면 이 전제가 깨진다 → 지원 배포 형태에서 제외하고 탐지 시 경고.
3. **수집기는 호스트의 cgroup·pid namespace에서 실행돼야 한다.** 아니면 `/proc/[pid]/cgroup` 경로가 상대 경로로 보여 컨테이너 식별 패턴이 맞지 않는다 [실측 2026-12-01: Docker private cgroupns에서 PID 1은 /init.scope, 호스트에서는 /system.slice/docker-<64hex>.scope/init.scope. 다른 런타임은 [V].].

| TC | 기준 | 입력·상황 | 기대 | 근거 |
|---|---|---|---|---|
| PRIV-T01 | PRIV-01 | capability는 있으나 SELinux가 `/proc` 접근을 막는 구성 | 수준은 Caps, `coverage`는 `Partial{EACCES}` | 4-1 |
| PRIV-T02 | PRIV-02 | 세 수준 × 매트릭스 | 패키지 목록 동일 | rpmdb는 누구나 읽을 수 있음 [U: WAL 유지 주석] |
| PRIV-T03 | PRIV-05 | NonRoot·Caps 에이전트에 서명이 유효한 실행 계획 전달 | 변경 0, `insufficient_privilege` | 설계 원칙 |
| PRIV-T04 | PRIV-07 | 수집 계정으로 실행기 소켓에 서명 없는·위조 서명 계획 전송 | 거부 | 권한 분리의 실효성 |
| PRIV-T05 | 4-2, 4-3 | 수집기를 컨테이너 안에서 실행 | 경고와 함께 `container_rootfs: None` | 4-2 |

---

## 5. 컨테이너 (CTR)

### 5.1 정본

- 경로 해석 규칙: openat2(2)의 `RESOLVE_IN_ROOT`, `RESOLVE_NO_MAGICLINKS`, proc(5)의 `/proc/[pid]/root` [S]
- cgroup 경로 형태와 런타임 상태 파일: 런타임별 실측 [V] — 버전에 따라 달라지는 영역이라 문서가 아니라 매트릭스에서 수집한 실제 값으로 고정한다

### 5.2 검토 결과

1. **가장 큰 위험: 컨테이너가 수집기를 속여 호스트 파일을 읽게 할 수 있다.** `/proc/[pid]/root/…` 아래를 일반 `open`으로 내려가다 **절대 경로 심볼릭 링크**를 만나면 커널은 그것을 컨테이너의 루트가 아니라 **호출자(수집기)의 루트** 기준으로 해석한다 [S]. 악의적인 컨테이너가 `/var/lib/rpm`을 호스트의 임의 경로를 가리키는 링크로 만들어 두면 루트 권한 수집기가 그 파일을 읽어 서버로 보낼 수 있다.
   - 대책: `/proc/[pid]/root`를 디렉터리 fd로 연 뒤 모든 하위 접근을 `openat2(RESOLVE_IN_ROOT)`로 한다. 커널 5.6 미만에서는 구성요소를 하나씩 `O_NOFOLLOW`로 열고 링크를 직접 풀어 루트 밖으로 못 나가게 한다.
   - RHEL 계열 이미지의 `/var/lib/rpm`이 상대 링크인 정상 사례는 계속 동작해야 한다 [V: ubi9·ubi10에서 링크 형태 확인].
2. **컨테이너 안의 파일은 전부 신뢰할 수 없는 입력이다.** rpmdb 자리에 FIFO, 장치 파일, 수 GB 파일, 응답 없는 네트워크 마운트가 올 수 있다. `O_NONBLOCK`으로 열고 `fstat`으로 일반 파일인지·크기 상한 이내인지 확인한 뒤 읽는다. 컨테이너당 시간 상한을 둔다.
3. **PID 재사용 경합**: 컨테이너가 종료되고 PID가 재사용되면 다른 프로세스의 루트를 읽게 된다. `/proc/[pid]` 디렉터리 fd를 먼저 잡고, 그 fd 기준으로 `stat`(시작 시각)과 `root`를 연다.
4. **식별 패턴은 "ID가 붙은 scope/디렉터리" 형태다** [V: 런타임·cgroup 드라이버별로 수집]. 알려진 형태: `libpod-<64hex>.scope`, `docker-<64hex>.scope` 또는 `/docker/<64hex>`, `crio-<64hex>.scope`, `cri-containerd-<64hex>.scope`, `kubepods…/pod<uid>/…`. **`libpod-conmon-…`, `crio-conmon-…`은 컨테이너가 아니라 호스트 쪽 감시 프로세스**이므로 컨테이너로 분류하면 안 된다.
5. **중복 제거 키를 "rpmdb 전체 해시"로 두면 CTR-13의 성능 기준을 만족하기 어렵다.** 컨테이너 500개 × 수십 MB를 매번 읽게 된다. 1차 키는 값싼 `(크기, mtime, SQLite 헤더 100바이트 해시)`로 두고, 처음 보는 1차 키일 때만 전체를 읽어 확정 해시를 계산한다. SQLite 헤더에는 변경 카운터가 있어 내용이 바뀌면 헤더도 바뀐다 [S: 헤더 오프셋 24].
6. **런타임 상태 파일 경로** [V]: SPEC §4.5-5의 경로들은 버전·설정(`graphroot`, `data-root`)에 따라 달라진다. 고정 경로가 아니라 런타임 설정 파일에서 위치를 읽고, 실패 시 메타만 비운다(CTR-07).

### 5.3 테스트 케이스 도출

| TC | 기준 | 입력·상황 | 기대 | 근거 |
|---|---|---|---|---|
| CTR-T01 | CTR-12 | 컨테이너 안 `/var/lib/rpm` → `/etc`(절대 링크), `/var/lib/rpm/rpmdb.sqlite` → `/etc/shadow`, 중간 구성요소가 `../../..`로 탈출 | 호스트 파일 읽기 0(호스트에 감시용 표식 파일을 두고 내용이 스냅샷에 없음을 확인) | [S] 5.2-1 |
| CTR-T02 | CTR-12 | 위를 `openat2` 경로와 폴백 경로 각각에서 | 동일 | 불변 규칙 5 |
| CTR-T03 | CTR-04 | ubi9·ubi10의 정상 상대 링크 구성 | 패키지 정상 수집 | 5.2-1 |
| CTR-T04 | CTR-10 | rpmdb 자리에 FIFO, `/dev/zero` 링크, 10 GiB 희소 파일, 읽기 지연 FUSE | 멈춤 없음, 컨테이너당 상한 시간 내 `Partial` | 5.2-2 |
| CTR-T05 | CTR-10 | 수집 중 컨테이너 반복 생성·삭제(PID 순환 유도) | 다른 컨테이너·호스트 데이터 혼입 0 | 5.2-3 |
| CTR-T06 | CTR-01·03 | 런타임 4종 × cgroup v1/v2 × 드라이버(systemd/cgroupfs), conmon 프로세스 포함 | 런타임 CLI 목록과 ID 일치, conmon은 호스트 프로세스 | 5.2-4 |
| CTR-T07 | CTR-02 | `podman exec`/`kubectl exec`로 추가된 프로세스, 컨테이너 안에서 `unshare`한 손자 프로세스 | 같은 컨테이너에 귀속 | cgroup 기준 귀속의 이유 |
| CTR-T08 | CTR-08·13 | 같은 이미지 복제본 100개 | 전체 rpmdb 읽기 1회(읽은 바이트 수를 계측) | 5.2-5 |
| CTR-T09 | CTR-08 | 복제본 중 하나에서 `dnf install` | 그 컨테이너만 별도 패키지 집합 | 5.2-5 변경 카운터 |
| CTR-T10 | CTR-07 | 런타임 상태 파일을 깨뜨리거나 알 수 없는 필드 추가, 기본이 아닌 저장 경로 | 컨테이너 누락 0, 메타만 비거나 정상 | 5.2-6 |
| CTR-T11 | CTR-05 | alpine, debian, distroless, scratch(정적 Go 바이너리 하나) | 종류 표기 정확, 마지막은 아티팩트 스캔으로 구성요소 추출 | 지원 범위의 정직한 표시 |
| CTR-T12 | CTR-11 | 수집 전후 컨테이너 파일시스템 변경 여부(overlay upperdir 비교), 컨테이너 내 새 프로세스 여부 | 변화 0 | 관찰 대상 불간섭 |

---

## 6. SBOM

### 6.1 정본

- syft의 RPM 패키지 생성: `syft/pkg/cataloger/redhat/package.go`, `parse_rpm_db.go`, `syft/pkg/url.go` [U]
- SPDX 2.3 명세와 JSON 스키마, purl 명세 [S]
- Red Hat의 purl 관례: Red Hat Product Security의 Security Data Guidelines [S]

### 6.2 검토 결과

1. **이전에 드린 설명을 정정한다.** "syft는 배포판 ID를 namespace로 쓴다"고 했는데, 현재 syft는 **`rhel`을 `redhat`으로 바꿔 쓴다** [U: `packageURL`의 `if namespace == "rhel" … namespace = "redhat"`]. 따라서 RHEL에서는 syft 형식과 Red Hat 관례의 namespace가 이미 같고, 차이는 한정자뿐이다(syft: `upstream`, `distro` / Red Hat: `repository_id`). Rocky·Alma는 각자의 ID가 namespace다.
2. **syft의 purl 구성 규칙** [U]
   - 버전 = `version-release` (epoch은 버전에 넣지 않고 한정자로).
   - 한정자: `arch`(값이 있을 때), `epoch`(**태그가 있을 때만**, 0이어도 있으면 넣음), `upstream`(= SOURCERPM 문자열 전체), 그리고 `distro` = `<ID>-<VERSION_ID>`.
   - 패키지의 표시 버전은 epoch 태그가 있으면 `N:version-release`, 없으면 `version-release` [U: `toELVersion`].
3. **Qualifier order [C]**: `python3 tests/oracle/measure_sbom.py` measured 1,003 RPM purls in the six pinned Syft 1.38.0 goldens. Every query is sorted by key: `arch, distro, epoch, upstream`, omitting absent fields. Check both normalized and serialized Syft purls for this pinned version.
4. **syft가 싣는 RPM 메타** [U]: 이름, 버전, epoch, 아키텍처, 릴리스, SourceRpm, 서명, 벤더, 크기, 모듈 라벨, 파일 목록, Provides, Requires, 라이선스. SBOM-02("누락 0")의 범위는 패키지 집합이고, 이 필드들의 일치는 SBOM-03에 포함한다. 현재 헤더 파서는 이 중 다수를 읽지 않는다(2.2-7).
5. **syft 대비 차별점의 근거** [U]: syft는 rpmdb를 임시 파일로 복사하고, 디렉터리 스캔 시 glob으로 파일시스템을 순회한다. 우리는 알려진 세 경로만 직접 열고 임시 파일을 쓰지 않는다.
6. **SPDX 2.3에서 스키마가 강제하는 것** [S]: `spdxVersion = "SPDX-2.3"`, `dataLicense = "CC0-1.0"`, `SPDXID`는 `SPDXRef-` + 영숫자·`.`·`-`만, `documentNamespace`는 문서마다 고유한 URI, `creationInfo.created`는 UTC 초 단위, 패키지에 `downloadLocation` 필수(모르면 `NOASSERTION`). 패키지 이름을 그대로 SPDXID에 넣을 수 없으므로(`libstdc++`, `gcc-c++`, `_`) 치환 규칙이 필요하다.
7. **Purl encoding [C]**: The same probe scanned a private copy of the UBI 9 libstdc++ header with version `1~2^3+`. Syft 1.38.0 emitted `libstdc%2B%2B@1~2%5E3%2B-17.el9_9`: tilde is literal, caret and plus use uppercase escapes. No host RPM database is accessed.

### 6.3 테스트 케이스 도출

| TC | 기준 | 입력·상황 | 기대 | 근거 |
|---|---|---|---|---|
| SBOM-T01 | SBOM-03 | RHEL 9의 `openssl-libs`(epoch 1), `bash`(epoch 태그 없음), epoch 0이 명시된 패키지 | `…?arch=…&distro=rhel-9.x&epoch=1&upstream=openssl-…src.rpm` / `epoch` 없음 / `epoch=0` | [U] 6.2-2 |
| SBOM-T02 | SBOM-03 | 같은 패키지를 RHEL, Rocky, Alma에서 | namespace `redhat` / `rocky` / `almalinux`(각 os-release의 ID) | [U] 6.2-1 |
| SBOM-T03 | SBOM-06 | `libstdc++`, `gcc-c++`, 버전에 `~`, `^`, `+` 포함 패키지 | purl 왕복 동일, syft 정규화 값과 동일 | [S] 6.2-7 |
| SBOM-T04 | SBOM-01 | 위 이름들 + 255자 이름 | SPDXID가 스키마 패턴 통과, 문서 내 유일 | [S] 6.2-6 |
| SBOM-T05 | SBOM-02 | 매트릭스 6종에서 syft(고정 버전)와 패키지 집합 비교 | 누락 0 | 오라클 |
| SBOM-T06 | SBOM-02 | `gpg-pubkey` 포함 호스트 | syft와 같은 처리 | 2.2-11 |
| SBOM-T07 | SBOM-03 | 표시 버전 문자열 | epoch 유무에 따라 `N:V-R` / `V-R` | [U] `toELVersion` |
| SBOM-T08 | SBOM-07 | `repo_id`를 아는 패키지에 `--purl-style both` | Red Hat VEX 샘플 50건의 purl과 매칭 | [S] Red Hat 가이드 |
| SBOM-T09 | SBOM-05 | 우리 SPDX와 syft SPDX를 각각 Grype에 입력 | 취약점 집합 동일 | 소비자가 실제로 쓰는 필드(purl의 `distro`, `upstream`)가 맞는지의 최종 확인 |
| SBOM-T10 | SBOM-10 | 같은 시스템에서 2회 생성 | `created`·`documentNamespace` 외 바이트 동일 | 결정성 |
| SBOM-T11 | SBOM-12 | NonRoot 수집으로 생성 | 누락 영역이 문서에 명시 | PRIV-10과 같은 원칙 |
| SBOM-T12 | SBOM-14 | 기준 호스트에서 `syft dir:/ -o spdx-json`과 `rhel-agent sbom --target host`의 시간·최대 RSS | 6.4 참조 | 6.4 |

### 6.4 수치 기준의 근거

"5배 빠르고 RSS 절반"은 6.2-5의 구조 차이에서 기대하는 잠정 목표다 [V]. 확정 절차: 기준 호스트에서 syft를 5회 측정해 중앙값을 기록 → 우리 구현의 측정값과 함께 `bench/RESULTS.md`에 남김 → 실제 배율을 보고 기준을 "측정된 배율의 80%"로 고정한다. 비교는 같은 범위끼리 한다(syft에 RPM cataloger만 켠 경우와 기본 설정 두 가지 모두).

---

## 7. 비관리 아티팩트 (ART) — 요약 검토

| 대상 | 정본 | 테스트 케이스의 출처 |
|---|---|---|
| ZIP/JAR | ZIP APPNOTE [S], syft의 Java cataloger 테스트 fixture [U: 저장소 내 `testdata`] | 중앙 디렉터리와 로컬 헤더 불일치, ZIP64, 데이터 디스크립터, 주석에 가짜 EOCD, 중첩 STORED/DEFLATED |
| Go | Go 표준 라이브러리 `debug/buildinfo` [S] | 매직 `\xff Go buildinf:`, 1.18 전후의 두 가지 헤더 형식, strip·PIE·정적 빌드, 매직이 여러 번 나오는 바이너리 |
| Rust | cargo-auditable 형식(`.dep-v0`, zlib JSON) [S] | 섹션 없음, 압축 폭탄, 잘못된 JSON |
| ELF | ELF 명세 [S] | 섹션 헤더 없는 바이너리, 32/64비트, 빅 엔디언, 잘린 파일, `DT_NEEDED` 문자열 테이블 범위 밖 |

검토 결론: 이 영역은 형식 명세보다 **실제 코퍼스**가 테스트의 근거다. ACCEPTANCE ART-02·05·06의 코퍼스(파일 종류와 개수)를 저장소 밖 고정 아카이브로 만들고 해시를 문서에 적는다. 상세 케이스 표는 Step 3 착수 시 이 문서 2~6장과 같은 형식으로 추가한다.

---

## 8. 이후 단계 영역 — 근거 원천과 착수 전 확인 사항

아래 영역은 정본을 지정하고 착수 전에 확정할 [V]를 적는다. 각 Step 시작 시 2~6장과 같은 깊이(검토 결과 + 케이스 표)로 채운다.

| 영역 | 정본 | 착수 전 확정할 것 [V] |
|---|---|---|
| SEC (취약점 매칭) | Red Hat CSAF/VEX 문서와 Security Data Guidelines [S], `dnf updateinfo`, Red Hat OVAL + `oscap` | ① 미수정·수정 안 함 상태가 VEX의 어느 필드(`product_status`인지 `remediations`의 category인지)에 실리는지 실제 문서로 확인. 현재 스키마의 `status` CHECK는 4종뿐이다 [C] ② 제품 ID ↔ CPE ↔ repo 매핑의 다대다 사례 ③ 호환 배포판의 릴리스 태그 변형 목록 |
| PATCH (실행) | `dnf`·`dnf5` 매뉴얼과 실제 출력 [S], `dnf history` DB | ① `--assumeno` 출력의 기계 판독 방법(RHEL 8/9의 dnf4와 10의 dnf5가 다름) ② `history undo`가 실패하는 조건 목록 ③ 2.2-9의 잠금 조회 방법 |
| ROLL (롤아웃) | 이 저장소의 FSM 명세(SPEC §4.10-9) | 불변식을 TLA+ 또는 속성 테스트 모델로 먼저 기술. 케이스는 모델에서 생성 |
| AIR (폐쇄망) | repodata 형식(`createrepo_c` 출력), TUF의 위협 모델 [S] | ① RHEL 8/9/10의 dnf가 요구하는 repodata 최소 구성 ② 모듈 메타데이터 형식 ③ RPM 서명 검증을 rpm 없이 할지 `rpmkeys`에 맡길지 |
| AUTH | 사용할 프록시 제품의 헤더 규격(oauth2-proxy 등) [S] | 실제 배치될 프록시와 헤더 이름, 프록시가 클라이언트가 보낸 같은 이름의 헤더를 지우는지 |
| SRV·AUD·UI | OWASP ASVS [S] | ASVS의 어느 수준을 목표로 할지 결정 후 항목을 기준 ID에 대응 |
| AGT | systemd 유닛 옵션 매뉴얼 [S] | 기준 호스트에서 유휴 RSS·CPU 실측, 동종 에이전트(예: 기존 모니터링 에이전트)의 값과 비교해 상한 확정 |

---

## 9. 수치 기준 확정 절차

ACCEPTANCE.md의 숫자는 세 종류다. 구현 에이전트는 종류에 맞게 다룬다.

| 종류 | 예 | 다루는 법 |
|---|---|---|
| **원본에서 온 값** | 헤더 한도, 재부팅 패키지 목록, purl 구성 | 원본이 바뀌면 따라 바꾼다. 임의 조정 금지 |
| **오라클 대비 값** | "`rpm -qa`보다 느리지 않다", "syft보다 N배 빠르다" | 기준 호스트에서 오라클을 먼저 측정하고 배율로 고정 |
| **잠정 절대값** | RSS 40 MiB, 수집 2초, API p95 300 ms | 첫 구현의 측정값을 기록한 뒤 "측정값 + 여유 20%"와 잠정값 중 엄격한 쪽으로 확정. 확정 전에는 CI에서 경고만 낸다 |

확정된 값은 `bench/RESULTS.md`에 측정 일자·환경·커밋과 함께 적고, ACCEPTANCE.md의 해당 줄에서 그 기록을 가리킨다.

### Step 1 실측 기록 (2026-12-01)

- §1.2-6 [C] UBI 9의 rpm 4.16.1.3-43.el9_9로 원본 103쌍(주석 12쌍 포함)을 대조해 차이 0건을 확인했다. 원본은 해당 묶음을 현 동작의 기록이라고 설명한다. 원본 커밋은 §0에 고정했다.
- §1.3 [C] 고정 시드 0x52504D로 세그먼트 비교 및 토큰 분리 함수의 LLVM 분기 결과를 측정했다. 무작위 100/1,000/10,000/50,000쌍에서 각각 14/18, 17/18, 18/18, 18/18이었다. 같은 시드의 앞부분을 이분 탐색한 결과 7,474번째 쌍에서 처음 18개가 모두 실행됐다. 차분 검사는 ACCEPTANCE의 50,000쌍과 고정 200쌍을 유지한다. 재현은 scripts/dev/measure-branches.sh와 scripts/dev/check-versions.sh를 사용한다.
- §2.2-8·11·12 [C] scripts/dev/extract-rpmdb.sh로 추출한 UBI 8은 Berkeley DB Hash v9(리틀 엔디언, 11,177,984바이트·185패키지), UBI 9는 SQLite(14,622,720바이트·188패키지), UBI 10은 SQLite(15,110,144바이트·176패키지)였다. UBI 10의 rpm 4.19.1.1은 gpg-pubkey를 3개 반환했다. 이미지별 다이제스트는 fixture의 image.txt에 있다. 1,000패키지 기준 호스트 성능은 이 이미지 측정과 별개다.
