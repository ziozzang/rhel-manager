# CUDA 미러 버전 선택과 설치 가능성 대조

원하는 버전만 보관하면서, 설치에 함께 필요한 패키지를 찾아 주는 Rust 라이브러리를 만들었다. TOML 또는 YAML 파일로 저장소, 패키지 이름, 아키텍처, 제외 조건을 정한다. 특정 버전, 버전 계열, 범위, 최신 N개, 특정 계열의 최신 버전을 고를 수 있다. 각 패키지를 고른 규칙 또는 의존 경로와 설치 계획을 만들지 못한 이유도 제공한다.

## 공개 저장소 시험 결과

2026년 12월 1일에 받은 메타데이터로 Rocky Linux 9의 빈 설치 환경에서 시험했다. 선택 단계는 DNF repoquery와, 설치 계획은 DNF의 의존성 계산 결과와 비교했다. 비교 단위는 저장소, 패키지 이름, epoch, 버전, 릴리스, 아키텍처다.

| 시험 대상 | 선택 및 설치 계획 결과 | DNF 대조 |
|---|---|---|
| CUDA 전체 설치용 패키지 `cuda` | 12.9.0·12.9.1·12.9.2, 13.2.0·13.2.1·13.2.2, 13 계열 최신인 13.5.0까지 7개 선택 | 선택 차이 0개. 7개 모두 양쪽에서 설치 계획 실패 |
| CUDA 런타임 `cuda-cudart-12-9` 12.9.79-1 | 루트를 포함해 16개 | 패키지·버전 차이 0개 |
| CUDA 컴파일러 `cuda-nvcc-13-2` 13.2.86-1 | 루트를 포함해 94개 | 패키지·버전 차이 0개. `dnf install --assumeno`도 94개 제시 |

전체 설치용 패키지는 드라이버나 시각화 도구까지 요구한다. 이번 세 저장소에서는 일부 후보가 요구한 `libvdpau(x86-64)`, `libOpenGL.so.0()(64bit)` 등의 제공자를 찾지 못했다. 미해결 7건은 각각 실패로 보고했다.

성공한 두 계획의 중복을 제거하면 98개다. CUDA에서 8개, UBI BaseOS에서 80개, UBI AppStream에서 10개가 왔다. **이 98개만 담은 저장소**로 DNF를 다시 실행해 두 설치 계획을 모두 재현했다. 예를 들어 런타임이 요구한 설정 패키지는 `/bin/sh`가 필요하고, BaseOS의 `bash`가 그 파일을 제공했다.

## 고정 자료와 추가 검증

공개 저장소가 갱신되어도 같은 시험을 반복할 수 있도록 당시의 primary 파일 3개를 압축 상태 그대로 보관했다. 합계 2,158,337바이트(약 2.06 MiB)다. 각 저장소의 색인에는 primary 항목과 원본 SHA-256 체크섬을 남겼다.

| 출처 | primary에 기록된 패키지 수 |
|---|---:|
| [NVIDIA CUDA RHEL 9 x86_64](https://developer.download.nvidia.com/compute/cuda/repos/rhel9/x86_64/) | 10,568 |
| [Red Hat UBI 9 BaseOS](https://cdn-ubi.redhat.com/content/public/ubi/dist/ubi9/9/x86_64/baseos/os/repodata/repomd.xml) | 571 |
| [Red Hat UBI 9 AppStream](https://cdn-ubi.redhat.com/content/public/ubi/dist/ubi9/9/x86_64/appstream/os/repodata/repomd.xml) | 2,102 |

버전 비교는 속성 시험으로 생성한 50,000쌍과 경계값 256쌍을 배포판의 RPM 라이브러리와 대조해 차이 0건이었다. 누락한 epoch·릴리스, 사전 배포판을 표시하는 `~`, 후속 스냅샷을 표시하는 `^`도 포함했다. 별도 고정 자료로 가상 기능, 파일, 복합 조건, 의존 순환, 대체 제공자, 충돌, 제외, 약한 의존성의 켜기·끄기를 검증했다. Rust 단위·통합·속성 시험과 `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`가 통과했다.

## 적용 범위

- 설치 가능성은 지정한 아키텍처와 메타데이터를 기준으로 각 버전을 따로 계산했다. 실제 RPM 다운로드·설치, 드라이버 로드, 장치 시험은 수행하지 않았다.
- primary에 없는 파일은 제공자를 확인할 수 없다. 파일 전체 목록, 모듈 스트림, 기존 호스트의 설치 상태나 버전 잠금은 이번 계산 범위 밖이다.
- 서버에서 배포판의 `/usr/bin/python3`와 `python3-solv`가 필요하다. 검증 환경은 DNF 4.14.0, libsolv 0.7.24, RPM 4.16.1.3이다. CLI와 서버 연결은 별도 통합 작업이다.

[정책 예시](examples/cuda.toml) · [인터페이스와 시험 재현 명령](README.md)
