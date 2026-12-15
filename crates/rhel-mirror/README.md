# rhel-mirror: 공개 및 구독 RPM 저장소 사본 만들기

인터넷이 막힌 RHEL 9 서버와 rhel-manager 분석이 패키지와 보안 자료를 내부 저장소에서 받을 수 있게, RPM 저장소와 취약점 피드를 로컬 디스크나 NAS에 복사하는 명령입니다. 대상은 공개 RPM 저장소(Docker CE, NVIDIA CUDA, NVIDIA DOCA-OFED, NVIDIA Container Toolkit, EPEL 9, Kubernetes, PostgreSQL, Temurin JDK, NodeSource Node.js), Red Hat 구독 저장소(RHEL 9 짝수 버전·최신판·EUS), 그리고 오프라인 취약점 분석용 보안 피드(Red Hat CSAF·VEX·OVAL, CISA KEV, EPSS, Google OSV, Go VulnDB, GitHub GHSA)입니다.

## 하는 일

1. 원본 저장소의 `repodata/repomd.xml`과 거기에 적힌 메타데이터를 받습니다. 문서마다 체크섬(파일이 바뀌지 않았는지 확인하는 값)을 확인합니다.
2. 저장소마다 정한 정책에 따라 받을 패키지를 고릅니다.
   - `all`: 전부 받습니다.
   - `latest` (`count`, `overrides`): 패키지마다 최신 N개만 남깁니다. 보안 패치가 나오면 이전 판은 빠집니다.
     - 모듈 패키지(예: nodejs 18/20/22 스트림)는 스트림마다 따로 남깁니다.
     - 최신 패키지가 정확히 요구하는 옛 판은 함께 남깁니다.
     - `{"names": "kernel*", "count": 3}`처럼 이름별로 개수를 다르게 정할 수 있습니다.
   - `cuda-latest` (`major`, `drivers`): 지정한 CUDA 메이저(예: 13)의 가장 새 판과, 그 판을 설치하는 데 필요한 같은 저장소의 패키지를 받습니다. `drivers`를 주면 드라이버 계열(515~620)마다 최신판과, RHEL 9 각 버전용 미리 빌드된 커널 모듈을 함께 남깁니다.
   - 소스 패키지(`src`)와 CUDA 디버그 패키지는 받지 않습니다.
3. RPM을 `<파일>.part`에 받습니다. 저장소에서 다시 읽어 체크섬이 맞을 때만 이름을 바꿉니다. 이어받기와 재시도를 하고, NAS 연결이 끊겨도 깨진 파일이 정상 파일로 남지 않습니다.
4. 같은 패키지는 한 번만 저장합니다. RPM은 `<dest>/pool/<알고리즘>/<앞 2자리>/<체크섬>.rpm`에 한 번 두고, 그 파일을 쓰는 저장소마다 하드링크로 연결합니다. RHEL 9, 9.2~9.8, EUS처럼 겹치는 저장소에서 공간이 크게 줄어듭니다. 하드링크가 안 되는 저장소면 복사로 대신합니다.
5. 모든 패키지가 확인된 뒤에 메타데이터를 공개합니다.
   - 전부 받은 저장소는 원본 `repodata`를 그대로 둡니다. 공급사 서명도 그대로 남습니다.
   - 일부만 받은 저장소는 다음처럼 처리합니다.
     - `primary`·`filelists`·`other`·`modules.yaml`은 남긴 패키지만 적도록 새로 씁니다.
     - 보안 공지(`updateinfo`), 패키지 그룹(`comps`), `productid`는 그대로 복사합니다.
     - SQLite·zchunk 사본은 넣지 않습니다.
   - RPM 하나하나의 공급사 서명은 바뀌지 않으므로 `gpgcheck=1`로 확인할 수 있습니다.
6. 증분 갱신: 원본 메타데이터와 정책이 지난 실행과 같으면 그 저장소는 몇 초 만에 건너뜁니다.
   - 저장소에 `"prune": true`를 주거나 `--prune`을 쓰면, 정책에서 빠진 RPM을 지웁니다. 그 뒤 아무 저장소도 쓰지 않는 pool 파일도 지웁니다.
   - 다른 실행이 막 받은 파일은 1시간 동안 지우지 않습니다.

## Red Hat 구독

`"auth": "redhat"` 저장소는 `cdn.redhat.com`에 계정 인증서로 접속합니다. `redhat` 설정에 구독 할당(allocation) UUID를 주면 도구가 다음을 알아서 합니다.

1. `~/env`의 `REDHAT_API` 오프라인 토큰을 짧게 쓰는 접속 토큰으로 바꿉니다.
2. 할당의 매니페스트를 내보내 인증서와 키를 꺼냅니다.
3. 꺼낸 인증서와 키를 `~/.config/rhel-manager/redhat`(권한 0600, NAS 밖)에 저장합니다.

인증서는 만료 14일 전까지 다시 쓰고, 그 뒤에는 저절로 새로 받습니다. Red Hat CA(`certs/redhat-uep.pem`)와 RHEL 공개 서명 키(`keys/RPM-GPG-KEY-redhat-release`)는 공개 자료라서 함께 들어 있습니다. 토큰·인증서·키는 출력하거나 기록하지 않습니다.

## 사용법

```sh
cargo build --release -p rhel-mirror
# 무엇을 얼마나 받을지 확인만 (목록 파일도 쓰기)
./target/release/rhel-mirror -c data/config/mirror-rhel9-public.json --dry-run --write-lists /tmp/lists
# 실제로 받기 (다시 실행하면 바뀐 것만 받음)
./target/release/rhel-mirror -c data/config/mirror-rhel9-public.json
./target/release/rhel-mirror -c data/config/mirror-rhel9-subscription.json
./target/release/rhel-mirror -c data/config/mirror-rhel9-security-feeds.json
./target/release/rhel-mirror -c data/config/mirror-rhel9-runtimes.json
# 특정 저장소만, 바뀌지 않았어도 다시 확인
./target/release/rhel-mirror -c data/config/mirror-rhel9-public.json --repo docker-ce-el9-x86_64 --force
```

저장소 하나에서 고른 양이 `max_total_gib`을 넘으면 아무것도 받지 않고 멈춥니다.

## 결과 폴더

```
<dest>/repos/<id>/                # dnf baseurl (RPM과 repodata/)
<dest>/security-feeds/<id>/       # 오프라인 보안 피드 원본과 SHA256SUMS
<dest>/runtimes/<id>/             # Node.js(nvm/fnm)·Python(pyenv)·Go 공식 릴리스
<dest>/pool/sha256/xx/<hash>.rpm  # 같은 패키지를 한 번만 저장
<dest>/client/<id>.repo           # 클라이언트용 저장소 정의 예시
<dest>/keys/<id>.gpg              # 공급사 GPG 공개키
<dest>/state/<id>.report.json     # 실행 결과(개수, 크기, 받은 양, 정리한 수, 실패)
<dest>/state/<id>.packages.txt    # 남긴 패키지 목록 (체크섬, 크기, 위치)
<dest>/state/<id>.verified.json   # 이미 확인한 파일 (다음 실행 때 다시 읽지 않음)
<dest>/state/<id>.published.json  # 마지막으로 공개한 원본 메타데이터 (증분 판단용)
```

확인: `scripts/dev/verify-mirror-rocky9.sh`는 Rocky Linux 9 컨테이너(RHEL 9과 같은 패키지로 다시 빌드한 배포판)에서 다음을 시험합니다.

- 이 사본만으로 Docker CE, CUDA, 드라이버, cuDNN, NCCL, TensorRT, DCGM, Temurin 8/21/25, Node.js의 설치 의존성이 풀리는지
- 서명 확인을 켠 채 실제로 설치되는지
