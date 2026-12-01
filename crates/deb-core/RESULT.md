# Debian 패키지 메타데이터 시제품 결과

Debian 12와 Ubuntu 24.04에서 패키지 버전의 순서와 설치 목록이 각 배포판의 기본 도구와 일치했다. 새 Rust 라이브러리 `deb-core`를 독립적으로 빌드해 검사했다. 기존 RHEL 스캐너에 연결하는 단계는 후속 작업이다.

| 실제 컨테이너 시험 (amd64) | Debian 12 | Ubuntu 24.04 |
|---|---:|---:|
| 기준 도구 dpkg 버전 | 1.21.23 | 1.22.6ubuntu6.6 |
| 버전 대조 | 50,000쌍 중 차이 0 | 50,000쌍 중 차이 0 |
| dpkg-query와 설치 목록 대조 | 전체 88행 일치 | 전체 92행 일치 |
| APT의 main 패키지 목록 | 63,440개 항목 | 6,099개 항목 |
| 손상 입력을 포함한 자동 시험 | 7개 통과 | 7개 통과 |

- 버전 비교는 epoch(버전 앞의 세대 번호), 마지막 하이픈 뒤의 배포판 수정 번호, 물결표, 문자 및 긴 숫자 구간을 처리한다. 원래 표기를 보존하므로 `1-00`과 `1`이 동등해도 둘을 구별해 표시할 수 있다. 두 배포판의 dpkg와 같이 epoch의 최댓값은 2,147,483,647이며, 명시적 epoch 뒤의 기존 버전 표기에 쓰인 콜론도 읽는다. [Debian 버전 규칙](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version)
- 각 배포판에서 실제 설치 버전과 APT 목록에 있는 버전에 경계 사례를 섞었다. 25,000개 조합의 양방향에서 작음·같음·큼을 모두 확인해 배포판당 150,000회, 총 300,000회의 dpkg 종료값을 대조했다. 난수 시드는 5612다.
- 설치 목록은 이름, 아키텍처, 원래 버전, 설치 상태, 원본 Source 필드, 적용되는 소스 이름·버전, Multi-Arch(다른 아키텍처와의 동시 설치 방식) 등 8개 필드를 행 단위로 대조했다. 순서만 정렬했고 건수와 중복도 비교했다. 별도 시험은 보류·삭제 예정·부분 설치·설정만 남은 상태와 같은 이름의 다중 아키텍처 패키지를 다룬다.
- APT의 Release에서 배포판 정보와 SHA-256 파일 목록을 읽었다. 두 배포판 모두 압축을 푼 Packages의 바이트 수와 실제 해시가 Release의 기록과 일치했다. InRelease 서명은 검증기가 인증한 원문을 돌려주는 trait만 선언했다. OpenPGP 서명 검증과 Date·Valid-Until 신선도 검사는 호출자가 담당한다. verify_index로 인증된 Release의 크기와 해시를 대조할 수 있다.
- Debian 보안 트래커에서 보관한 자료의 소스 패키지 4,245개, 소스와 취약점 식별자 조합 85,181개, 배포판별 기록 297,450개를 읽었다. 수정 버전 누락·문자열 `0`·실제 버전을 구별한다. DSA(데비안 보안 공지)는 한 공지가 여러 취약점·소스·배포판과 연결될 수 있게 자료형을 정의했다. 설치 패키지의 보안 판정은 후속 작업이다.
- 손상 시험에는 임의 바이트열 10,000개, 정상 입력을 한 바이트씩 자르거나 바꾼 사례, 8 MiB를 넘는 레코드가 들어간다. 두 컨테이너에서 패닉은 0건이었다. 읽기 함수는 레코드의 오류 위치를 돌려주고 다음 레코드를 계속 읽을 수 있다. 호출자는 입력 파일 크기를 관리한다.

## 재현 방법

저장소 루트에서 아래 명령을 실행한다. 버전 대조에는 Docker, Python 3, Rust의 `x86_64-unknown-linux-musl` 대상이 필요하다.

```sh
cd crates/deb-core
cargo fmt -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
docker pull debian:12
docker pull ubuntu:24.04
# 두 배포판의 main/binary-amd64/Packages.xz를 풀어서 아래 경로에 둔다.
# /path/to/indexes/{debian,ubuntu}/{Release,Packages}
python3 tests/differential.py /path/to/indexes
cargo run --locked --release --example probe -- archive /path/to/indexes/debian
cargo run --locked --release --example probe -- archive /path/to/indexes/ubuntu
sha256sum /path/to/indexes/{debian,ubuntu}/Packages
gzip -dc tracker.json.gz | cargo run --locked --release --example probe -- tracker
```

인덱스 경로를 생략하면 각 컨테이너의 설치 버전과 생성한 사례로 50,000쌍씩 대조한다. 같은 입력을 재현하려면 아래 이미지와 파일의 해시를 사용한다. 시험 당시 사용한 배포판 자료의 원본 위치는 다음과 같다. [Debian bookworm](https://deb.debian.org/debian/dists/bookworm/) · [Ubuntu noble](https://archive.ubuntu.com/ubuntu/dists/noble/) · [Debian 보안 트래커](https://security-tracker.debian.org/tracker/data/json)

| SHA-256 식별값 | Debian 12 | Ubuntu 24.04 |
|---|---|---|
| 컨테이너 이미지 digest | `1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75` | `73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8` |
| Release | `abcf5882746e0f68171f41adbb4ac01b74b49d62d203379befb9265804311a4f` | `26758a13cecfaff9ff274d31ea9a4633674a999bd130c09f6ecd66a4b8071184` |
| 압축을 푼 Packages | `515e692f2c4121c6fcec444ef100cc18f79a991910615f3a88c8b7becfc94d2f` | `8f6f71ae839c8cba390a7643fcbbdacddb0bc7d12c1583a2dd80a1f8443a30e5` |
| 버전 쌍 입력 | `83d6b46ae17537e944235249a112f35dfa22f44551df70f264625d299cf604db` | `23000ba53b4d3e65d61ec5f0d762ab56f4533bad40467220d37c6a2f9bb02898` |

압축을 푼 보안 트래커 JSON의 SHA-256은 `f5d1746c042a6f2c2416bbe92f111804a3ab78ba88e28dc078515f9eb2b5795b`다.
