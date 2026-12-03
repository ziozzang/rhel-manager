꾸러미 20개와 184개를 검사해 서버의 수신 확인을 받기까지 걸린 시간이 각각 14.0%와 14.5% 줄었습니다.

RPM 데이터베이스에서 연속된 페이지를 64 KiB씩 미리 읽는다. 떨어진 페이지로 이동하면 요청한 페이지만 읽는다. 각 페이지에서 WAL(아직 본 파일에 합치지 않은 변경 기록) 우선 확인, 중복 페이지 차단, 읽기 전후의 파일 세대 검사는 기존 경로를 따른다. 두 시험 이미지의 전체 인벤토리와 취약점 판정은 변경 전후 일치했다.

## 기술 메모

최종 판과 PR #33을 최종 → 기준 → 기준 → 최종 순서로 실행했다. 각 회차는 이미지별 예열 1회 후 7회이며, 첫 줄은 각 빌드에서 예열을 뺀 14개 표본의 중앙값이다. 각 열은 해당 구간에서 독립적으로 계산한 중앙값이다.

| RPM | 수집 전 → 후 (ms) | 수신 확인까지 전 → 후 (ms) | 판정까지 전 → 후 (ms) |
|---:|---:|---:|---:|
| 20 | 13.20 → 11.00 | 17.91 → 15.40 | 18.35 → 15.78 |
| 184 | 24.21 → 19.85 | 31.06 → 26.54 | 33.03 → 28.69 |

최종 비교에서 수집 프로세스의 최대 상주 메모리 관측값은 20개에서 10,492 → 8,784 KiB, 184개에서 9,140 → 10,712 KiB였다. 이는 각 판의 14개 표본 중 최댓값이다. 페이지 판독기가 여는 버퍼의 크기는 DB 한 개당 64 KiB다.

### 변경을 하나씩 측정한 결과

아래 한 칸은 수집 / 수신 확인까지 / 판정까지 걸린 시간(ms)이며 각 수치는 예열 후 7회의 중앙값이다. 수신 확인은 수집 시작부터 상호 TLS 전송과 서버의 저장 응답까지다. 이후에 측정 도구가 저장 본문을 읽어 HTTP 서버와 같은 판정기를 호출한다.

| 실행 순서 | 꾸러미 20개 | 꾸러미 184개 |
|---|---:|---:|
| 기준선 | 21.16 / 26.91 / 27.40 | 31.19 / 41.01 / 43.30 |
| 문자열 묶음 검사 | 16.99 / 22.21 / 22.66 | 28.13 / 35.29 / 37.62 |
| 문자열 + 페이지 묶음 읽기 | 13.57 / 18.31 / 18.75 | 21.32 / 28.56 / 30.79 |
| 문자열 + 페이지, 역순 | 12.28 / 17.02 / 17.45 | 22.48 / 29.17 / 31.32 |
| 문자열, 역순 | 16.99 / 22.42 / 22.87 | 27.79 / 34.99 / 37.22 |
| 기준선, 역순 | 15.29 / 20.11 / 20.56 | 28.05 / 35.71 / 38.02 |
| 페이지 단독, 최종 비교 1 | 12.02 / 16.69 / 17.13 | 21.21 / 27.68 / 29.74 |
| 기준선, 최종 비교 1 | 13.17 / 17.62 / 18.03 | 25.21 / 31.25 / 33.24 |
| 기준선, 최종 비교 2 | 15.19 / 20.29 / 20.75 | 21.21 / 26.38 / 27.90 |
| 페이지 단독, 최종 비교 2 | 9.44 / 13.41 / 13.82 | 18.56 / 25.23 / 27.64 |

기존 PR #33에서 기록한 수신 확인 시간은 21.58 / 44.30 ms였다. 공유 호스트의 부하와 CPU 주파수는 고정하지 않았다. 이번 수치의 비교 범위는 AMD Ryzen 7 8745HS에서 CPU 0 하나와 메모리 1 GiB를 할당한 읽기 전용 UBI 9.1 두 이미지, 로컬 루프백과 tmpfs, 저장소 예제 보안 공지 6개다.

문자열 묶음 검사는 첫 회차에서 빨랐지만 역순 20개에서 수집 시간이 15.29 → 16.99 ms로 늘었다. 동일 DB 복사본으로 순서를 번갈아 실행한 보조 검사에서도 수집기 CPU 시간 중앙값이 20개 14.05 → 15.03 ms, 184개 23.07 → 24.51 ms로 늘어 되돌렸다.

### 파일 접근과 판정 대조

| RPM | DB 읽기 전 → 후 | DB 위치 이동 전 → 후 | 설치 행 / 판정 대상 | 취약 꾸러미 / 발견 조합 / 고유 CVE |
|---:|---:|---:|---:|---:|
| 20 | 1,517 → 143회 | 1,518 → 42회 | 20 / 20 | 1 / 1 / 1 |
| 184 | 2,974 → 596회 | 2,975 → 315회 | 184 / 182 | 4 / 4 / 3 |

매 표본에서 전송 바이트와 저장 바이트, 서버 응답의 SHA-256을 대조했고 손상 헤더는 0개였다. base의 공개키 행 2개는 기존대로 판정 대상에서 빠진다. 각 7회차의 마지막 측정이 끝난 뒤 JSON 최상위의 실행별 두 필드 `scan_id`와 `scanned_at`만 제거했다. 꾸러미·의존성·서비스·호스트 정보 전체와 판정 결과 전체(발견 목록 순서·설치 및 수정 버전·심각도·CVE·위험 점수 포함)를 각각 직렬화해 SHA-256을 비교했다. 모든 판·회차에서 같은 입력의 지문이 일치했다.

| RPM | 전체 인벤토리 SHA-256 | 전체 판정 SHA-256 |
|---:|---|---|
| 20 | `ee08a70d45e5995ec5b4852f840343252cd2ea419d53f7e5c8e04faeec83b74a` | `28cc30ca8f8f65d6dd29c6f7d0b52b97596a759d8530522e6056c8432e33a396` |
| 184 | `dac77117768dfffe24c43871f31a7f00445081817d2c9f71a21ea99dac2e3610` | `79082ef7b690e07014d9d5a42c9a0de59329628dd50df697c3ffaae657eac59e` |

보조 검사에서는 고정한 DB의 복사본을 호스트에서 CPU 0에 고정해 읽었다. 각 판을 22회 교대로 실행해 첫 회를 뺐다. 수집기의 사용자·시스템 CPU 시간 중앙값은 20개 13.05 → 11.04 ms, 184개 22.95 → 20.14 ms였다. 파일별 시스템 호출은 별도 실행에서 `strace -qq -c -P "$db" -e trace=read,lseek "$scanner" --hostname scan-baseline --rpmdb "$db" --out /dev/null`로 셌다.

컨테이너 측정의 원자료 160행(예열 20행 포함)은 [단계별 표본](rpm-inventory-perf-20261203.jsonl)에 있다. 고정한 두 DB의 SHA-256은 각각 `d3099d21bd95f29826e8c5a62fde38692c65bb3f2b35f40854e7e43d1f8bd6e6`, `cee8d1ba70836364a771e8bf71b7ce145d2c5f7204968bc28f7f12a78e061bd1`이고, 보안 자료는 `663d5fd646e303c77a22151ee739c912e08da9d8f4850509435b2971b02ce8f1`이다.

### 봉수에서 확인한 방법과 선택 근거

| 봉수에서 쓴 방법 | 관측한 효과와 이유 | 이번 RHEL 검사에 내린 결정 |
|---|---|---|
| 파일을 조각으로 읽어 해시·문자열 탐색·판정에 함께 쓰고, 이미 끝낸 라이브러리 분석을 재사용 | 이미지 20개 합계 CPU 37.9 → 21.8초, 최대 메모리 113 → 79 MB. 반복 복사·읽기·탐색을 줄인 변경들의 합계다. 각 변경의 단독 기여도는 기록되지 않았다. | RPM 헤더 문자열의 끝을 찾을 때 긴 배열을 묶어서 검사하고, 이어진 SQLite 페이지를 묶어 읽는 두 방법을 따로 시험했다. |
| 컨테이너 사본 수집을 제한된 수로 병렬화하고 같은 이미지의 사본·분석 자료를 재사용 | 사본 받기 16.4 → 8.1초, 전체 27.9 → 21.9초. 서로 독립된 대기를 겹치고 같은 파일의 재전송을 줄였다. | 단일 CPU에서 DB 한 개를 읽는다. 여러 호스트의 동시 처리량은 이 시험에서 측정할 수 없다. 검사 사이의 캐시는 설치 상태와 WAL(아직 본 파일에 합쳐지지 않은 기록)의 세대 확인이 필요해 도입하지 않았다. |
| 받은 tar를 곧바로 디스크에 쓰기 | 최대 메모리 1.06 GB → 411 MB. 전체 사본을 메모리에 모으는 기간이 사라졌다. 경과 시간의 단독 개선치는 없다. | RPM 판독기는 이미 꾸러미 한 행씩 처리한다. 두 인벤토리의 전송 크기는 약 21 KB와 213 KB로, 이 시험에서 대형 tar를 임시 디스크에 쓸 일이 없다. |
| 모든 컨테이너의 결과를 합친 뒤 문서 한 번만 탐색 | 환경 변수의 버전 정리 단계 약 2초 → 수십 ms. 컨테이너마다 같은 전체 문서를 탐색하던 비용을 줄였다. | JSON 판정기는 한 검사에서 설치 이름 색인을 이미 한 번 만든다. 이 표본의 공지는 6개다. 전체 피드에 대한 색인 개편 효과를 이 자료에서 추정할 수 없다. |
| 저장할 항목별로 조회해 설치 상태 목록의 반복 탐색 제거 | 봉수 v1 저장 1,025개 중앙값 229.548 → 140.967 ms. 조회 범위가 필요한 항목으로 줄었다. | 현재 수신 시험은 인벤토리 본문 한 개를 보관하고 예제 JSON으로 별도 판정한다. 서버의 SQLite 보안 자료 질의나 저장 구조는 이 조건에서 비교할 수 없다. |
| 독립된 압축 이미지 층을 작업자에게 나누고 결과 순서 유지 | 여러 코어에서 압축 해제를 겹칠 수 있다. 해당 커밋에는 이 변경만의 시간표가 없다. | 입력이 압축 층이 아닌 RPM DB이고 CPU가 하나다. |
| 두 CPU용 단일 정적 바이너리 배포 | 동적 라이브러리 배포 의존성을 줄였다. 해당 빌드 기록에는 검사 시간 전후 비교가 없다. | PR #33과 같은 GNU release 바이너리를 유지했다. 로더와 C 라이브러리를 바꾸면 판독기 변경만 비교할 수 없다. |

봉수의 근거는 `bongsu2`의 `217663eb`(이미지 읽기와 분석 재사용), `324ee3fd:crates/bongsu-node-mini/RESULT2.md` §3(사본 수집·스트리밍), `8ec9f098`(문서 합치기), `83fd190a`(저장), `07307739`(압축 층), `0669b2af`(정적 빌드)다. `perf/node-mini-memo`의 `0c5827e8`은 동일 바이트라도 파일명에서 얻은 좌표는 경로마다 다시 계산하는 사례다. `bongsu2-fix`는 번호별 독립 체크아웃 모음이고 `bongsu2-integ`는 통합 가지와 unit 가지를 보관한다. 지정된 `bongsu2-w4` 디렉터리는 조사 시 비어 있었다.

RHEL 수집기의 일반 검사와 인증 업로드를 측정했다. `rhel-agent-exec`는 승인된 패치 예행에서만 실행된다. 서명·대상·저장소 확인을 생략하는 변경은 성능 후보에서 제외했다.

### 재현 명령

저장소 루트에서 아래를 실행한다. x86-64 Linux, Rust 1.100.0, Docker, GNU time, patchelf와 libsolv가 필요하다. 네 가지 판에 같은 측정 도구를 넣는다. 실행 시에는 기준선의 서버와 측정 도구를 고정하고 수집기만 교체한다. 경로는 실행할 때 만든 임시 디렉터리다.

```bash
set -eu
root=$PWD
w=$(mktemp -d)
export LIBSOLV_PREFIX=/data/scratch/w/rhm/solv BENCH_CPU=0
micro=registry.access.redhat.com/ubi9/ubi-micro@sha256:9fc815c51e62b33e4ff3225242ca2236ca4d6fcc3474e3b7e3004fea8924f8fd
base=registry.access.redhat.com/ubi9/ubi@sha256:49124e4acd09c98927882760476d617a85f155cb45759aea56b2ab020563c4b8
build() {
    tag=$1
    mkdir -p "$w/$tag/src" "$w/$tag/release/examples"
    git archive "$2" | tar -x -C "$w/$tag/src"
    cp "$root/crates/rhel-server/examples/scan_baseline.rs" \
        "$w/$tag/src/crates/rhel-server/examples/scan_baseline.rs"
    (cd "$w/$tag/src" && CARGO_TARGET_DIR="$w/build" cargo build --locked --release -j 6 \
        -p rhel-scanner -p rhel-server --bin rhel-sec-scanner --bin rhel-node-server --example scan_baseline)
    cp "$w/build/release/rhel-sec-scanner" "$w/$tag/release/"
    if [ "$tag" = before ]; then
        cp "$w/build/release/rhel-node-server" "$w/$tag/release/"
        cp "$w/build/release/examples/scan_baseline" "$w/$tag/release/examples/"
    else
        cp "$w/before/release/rhel-node-server" "$w/$tag/release/"
        cp "$w/before/release/examples/scan_baseline" "$w/$tag/release/examples/"
    fi
}
run() {
    CARGO_TARGET_DIR="$w/$1" bench/run-node-scan.sh "$micro" "$base" > "$w/$2.jsonl"
}
build before 2de2d9a
build strings 4cd74e4
build pages 3730b57
build final 3e1644f
for tag in before strings pages; do run "$tag" "$tag"; done
for tag in pages strings before; do run "$tag" "$tag.repeat"; done
run final final
run before before.finalpair
run before before.finalrepeat
run final final.repeat
```

아래 명령은 예열을 뺀 수신 확인 중앙값을 계산하고 각 실행의 마지막 표본에서 전체 결과 지문을 대조한다.

```bash
python3 - "$w" <<'PY'
import json, pathlib, statistics, sys
w = pathlib.Path(sys.argv[1])
proof = {}
for path in sorted(w.glob("*.jsonl")):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    for n in (20, 184):
        group = [r for r in rows if r["rows"] == n and r["sample"] > 0]
        assert [r["sample"] for r in group] == list(range(1, 8))
        last = group[-1]
        pair = (last["inventory_sha256"], last["assessment_sha256"])
        assert proof.setdefault(n, pair) == pair
        print(path.stem, n, statistics.median(r["through_ack_ms"] for r in group))
PY
```

### 기능 검증

관련 Rust 시험 37건이 통과했다. 기본 실행에서 제외되는 7건 중 페이지 읽기와 직접 관련된 2건은 별도 UBI 9.9 컨테이너에서 실행했다. 읽기 전용 시험은 설치 목록·파일 메타데이터가 유지됨을 확인했다. DNF가 시험 RPM을 설치·제거하는 동안 100회 읽은 결과는 설치 전 목록 49회, 설치 후 목록 34회, 변경을 감지해 재시도를 요청한 경우 17회였다. 중간 상태를 정상 목록으로 반환한 경우는 0회였다. 별도 규모 시험 4건과 UBI 8 대형 해시 버킷 시험은 이번 실행 범위에서 제외했다.

190개 RPM을 설치한 격리 UBI 9.9에서 기준선과 최종 수집기로 서명된 패치 예행을 각각 실행했다. 두 번 모두 시험 취약점 `CVE-2099-10002`를 찾아 동일한 DNF 예행 결과 지문 `4f08d46cb6ca6b046876c5bfc1ad00c372fef7f246643a36dd4afd68495337bf`을 서버에 기록했고 시험 패키지는 버전 1을 유지했다. 호스트와의 네트워크를 끊고 기존 서명 시험 RPM 및 공개키를 읽기 전용으로 마운트했다.

```bash
export LIBSOLV_PREFIX=/data/scratch/w/rhm/solv
umask 077
cargo test --locked --release -j 4 -p rhel-rpmdb -p rhel-rpmdb-files -p rhel-scanner -p rhel-secdb
cargo fmt -p rhel-rpmdb -p rhel-server -- --check
```

격리 환경 안의 시험 진입점은 다음과 같다. 컨테이너와 시험 꾸러미를 준비하는 절차는 [RPM DB 동시 판독 시험](../crates/rhel-rpmdb/tests/live.sh)과 [서명된 패치 예행 시험](../scripts/dev/test-enrollment-dry-run.sh)에 있다. 이번에는 같은 버전의 GNU release 실행파일에 빌더의 로더·공유 라이브러리를 같이 배치했다.

```bash
/measure/live-test --ignored --exact read_only_capture --nocapture
# 별도 프로세스가 시험 RPM을 반복 설치·제거하는 동안 실행
/measure/live-test --ignored --exact concurrent_capture --nocapture
/measure/el-test enrolled_host_previews_only_the_assessed_signed_upgrade --exact --ignored --nocapture
```
