# RPM 스냅샷 저장소

`Repository::generate(parent, rpms, modules, created_at)`는 전용 임시 디렉터리에서 실제 RPM을 SHA-256으로 읽고 `createrepo_c`로 primary, filelists, other, repomd를 생성합니다. 선택한 모듈 정의는 결정론적 gzip과 repomd의 modules 항목으로 포함합니다. RPM 파일명·수정 시각·정렬·압축·리비전을 고정합니다. 반입 시 같은 RPM 헤더에서 다시 만든 메타데이터까지 바이트 단위로 대조하므로 생산자와 반입자에는 출력이 호환되는 생성기 버전이 필요합니다.

`Store::open`은 반입 서비스만 쓸 수 있는 단일 로컬 POSIX 파일시스템 경로를 받습니다. `publish`는 신뢰된 호출자용 저장 연산이며 반입은 서명과 RPM 검사를 수행하는 `rhel_bundler::airgap::import`를 사용합니다.

| 경로 | 역할 |
|---|---|
| `pool/<sha256>` | 쓰기 비트를 제거한 실제 블롭 한 벌 |
| `snapshots/<id>/` | 풀의 블롭을 하드링크한 고정 DNF 저장소 |
| `generations/release-*/` | 한 번의 채널 상태, 운영 승격 근거, 마지막 수락 순번·생성 시각 |
| `channels` | 현재 세대를 가리키는 원자 교체 심볼릭 링크 |
| `staging/`, `quarantine/` | 비공개 작업 공간, 벤더 서명에 실패한 RPM |

서비스는 `channels/stage`의 대상을 한 번 읽고 고정된 스냅샷 ID로 클라이언트에 제공합니다. 단일 작성자 파일 잠금, 파일·디렉터리 동기화 및 같은 파일시스템의 이름 교체로 순번과 채널이 함께 보입니다. 게시 직전 자격 검사가 실패하면 기존 채널과 순번을 보존합니다. 프로세스가 강제 종료되면 참조되지 않는 임시 파일·완성 블롭이나 세대가 남을 수 있습니다. 자동 정리는 이번 크레이트에 포함되지 않습니다. 보호된 저장소와 순번 기록을 함께 과거 백업으로 복원할 때는 운영자가 최신 신뢰 체크포인트를 다시 확보해야 합니다.

반입 결과는 dev와 stage를 함께 가리킬 수 있습니다. `promote_stage(expected_dev)`는 명시한 dev가 여전히 현재인지 확인합니다. `promote_prod(StageEvidence)`는 현재 stage의 ID·운영자·시험 호스트 수·성공 수를 보존하며 기존 prod를 undo로 유지합니다. 운영자 권한 확인과 승격에 필요한 최소 성공률은 통합하는 서비스에서 적용합니다.
