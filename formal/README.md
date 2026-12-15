# `rhel-manager` Lean 4 형식 명세 및 기계 검증 보고서

이 디렉터리는 `rhel-manager`의 자동 스트림 패치, 취약점 분석, 상태 머신, 성능 최적화 및 위변조 방지 감사 로그가 설계 의도대로 동작함을 **Lean 4 (`v4.36.0`, Mathlib 미사용 순수 표준 라이브러리)**로 수학적으로 모델링하고 기계 검증한 결과물입니다.

모든 정리는 미완성 증명(`sorry`/`admit`), 안전하지 않은 선언(`unsafe`), 임의의 전역 공리(`axiom`) 없이 100% 기계 검증을 통과했습니다. 암호학적 가정(SHA-256 충돌 저항성, 제네시스 해시 역상 저항성, Ed25519 위조 불가능성)은 전역 공리가 아니라 각 정리의 명시적 가설로 두고 검증했습니다.

---

## 1. 모듈별 검증 요약 (이해하기 쉬운 설명)

### ① 신뢰 전달 및 실행 안전성 (`RhelManager/TrustDelivery.lean`)
중앙 제어 서버가 서명한 패치 계획과 패키지 파일이 신뢰할 수 없는 네트워크나 캐시를 거쳐 관리 노드에 적용될 때, 위변조·재사용·치명적 시스템 패키지 삭제가 원천 차단됨을 증명했습니다.

| 정리 이름 | 검증 내용 (핵심 보장) | 대응 Rust 설계·모듈 |
|---|---|---|
| `authenticated_execution_soundness` | 평문 HTTP가 아니고, 고정된 공개키(`pinnedPubKey`)로 Ed25519 서명이 검증되었으며(위조 불가능성 가정 하에 실제 제어 서버가 발행한 계획), 대상 호스트·스냅샷 일치, 유효기간(`now < expiresAt`) 내, 사전 검증 해시(`preflightHash`) 일치 조건을 모두 통과한 계획만 실행됩니다. | `rhel-agent-exec/src/executor.rs`, `rhel-crypto/src/verify.rs` |
| `replay_resistance` | 한 번 실행 완료된 계획 ID(`planId`)는 이후 어떤 시점·경로로 다시 들어와도 재실행될 수 없습니다. | `rhel-agent-exec/src/executor.rs` (`result-<plan_id>`) |
| `stream_blob_integrity` | 네트워크나 중간 캐시가 손상·변조된 바이트를 보내더라도, SHA-256 충돌 저항성 하에서 노드가 수락한 파일 내용은 항상 중앙 NAS/CAS 원본과 1바이트도 다르지 않습니다. | `stream-upgrade-architecture.md` §1~2, `rhel-cas` |
| `protected_package_preservation` | 초기 상태에서 설치된 핵심 보호 패키지(`glibc`, `rpm`, `dnf`, `libdnf`, `systemd`, `kernel*`, `rhel-agent*`, `rhel-manager*`)는 서버가 잘못된 또는 악의적인 삭제·다운그레이드 계획을 보내더라도 임의의 실행 경로 전체에 걸쳐 항상 설치 상태를 유지합니다. | `rhel-agent-exec/src/plan.rs` (`validate`) |
| `preflight_exact_change_set` | `dnf_preflight_hash`의 정규 직렬화가 단사(1:1 대응)임을 증명하고 SHA-256 충돌 저항성을 결합해, 실제 커밋되는 패키지 변경 집합이 서명된 계획의 변경 집합과 정확히 일치함을 보였습니다. | `rhel-agent-exec/src/plan.rs` (`preflight_hash`), `dnf4.py` |

### ② 취약점 분석 정합성 및 인덱스 최적화 동치성 (`RhelManager/VulnerabilitySoundness.lean`)
5,000대 이상의 호스트에서 속도를 높이기 위한 역인덱스·중복 제거 최적화와 증분 갱신이, 단순 전수 비교 방식과 **수학적으로 완전히 동일한 결과**를 냄을 증명했습니다.

| 정리 이름 | 검증 내용 (핵심 보장) | 대응 Rust 설계·모듈 |
|---|---|---|
| `indexed_eval_equiv_naive` | 패키지명 기반 역인덱스(`buildAdvIndex`)와 전체 함대 고유 패키지 튜플 메모이제이션(`indexedFleetEval`) 결과가 모든 호스트·권고 DB·예외·시각에 대해 전수 비교(`naiveFleetEval`)와 목록 수준까지 완전히 같습니다. | `rhel-secdb/src/lib.rs`, 대규모 스캔 최적화 설계 |
| `incremental_update_equiv_full` | 호스트의 일부 패키지(`Δ`)만 패치된 경우 변경되지 않은 비커널 패키지 결과를 재사용하고 `Δ`와 커널 패키지만 다시 계산해도 전체 재스캔과 같은 취약점 집합을 얻습니다. | 증분 스캔 갱신 설계 |
| `multikernel_no_shadowing` | `(name, evr, arch, moduleStream, cpeProfile)` 전체 튜플로 색인하고 실행 중 커널(`runningKernel`)을 추적하면, 취약한 실행 커널 옆에 최신 보안 커널이 추가 설치되더라도 취약점이 사라진(`Fixed`) 것으로 가려지지 않고 `pendingReboot` 상태로 유지되며, 재부팅 및 구커널 정리 후에만 해소됩니다. | `rhel-secdb/src/lib.rs` (다중 커널 섀도잉 방지) |
| `exception_expiry_reexposure` | 위험 수용 예외(`RiskException`)의 만료 시각이 지나면(`expiresAt ≤ now`) 예외가 즉시 무효화되어 숨어 있던 취약점이 다시 활성 결과에 노출됩니다. | 위험 수용 예외 만료 정책 |
| `track_disjoint_exhaustive` | 활성 미러에서 패치 가능한 Track A와 미수정/미지원 EUS인 Track B가 모든 취약점 결과를 중복 없이(서로소) 빠짐없이(완전 분할) 나눕니다. | Track A / Track B 분류 체계 |
| `kev_priority_monotonicity` | CISA KEV(실제 악용 취약점) 여부가 체크된 항목은 동일한 비-KEV 항목보다 숫자 위험 점수(`riskScore`)와 정렬 우선순위(`priorityLt`) 모두에서 항상 엄격히 높습니다. | `rhel-secdb/src/lib.rs` (`compute_risk_score`, `sort_findings`) |

### ③ 폐루프 상태 머신 · 원자적 롤백 · 수렴성 (`RhelManager/ClosedLoopStateMachine.lean`)
자동 패치와 OS 마이너 업그레이드, 다중 설정 변경의 전체 수명 주기에서 승인 게이트, 장애 시 정확한 원상 복구, 배포 반경 제한 및 반복 수렴을 증명했습니다.

| 정리 이름 | 검증 내용 (핵심 보장) | 대응 설계·요구사항 |
|---|---|---|
| `high_risk_or_stale_never_auto_approved` | 재부팅·커널·GPU 드라이버·서비스 재시작·패키지 삭제·강제 교체(`allow_erasing`)·OS 업그레이드 중 하나라도 해당하거나, 마지막 스캔이 오래된(`maxFreshness < scanAge`) 작업은 운영자의 명시적 승인 없이 `Approved` 및 이후 실행 단계에 절대 도달할 수 없습니다. | `stream-upgrade-architecture.md` §1, §5 |
| `config_rollback_exact_restoration` | `n`개의 설정 파일 변경 중 앞의 `k`개(`k ≤ n`)를 적용한 뒤 문법 검증이 실패해 롤백하면(동일 파일 중복 수정, 신규 파일 생성 포함), 역순(LIFO) 백업 저널 재생만으로 호스트의 모든 파일 경로가 트랜잭션 이전 상태 `fs₀`와 정확히 일치하게 복원됩니다. | `stream-upgrade-architecture.md` §4.3 (`config_apply`) |
| `os_minor_upgrade_no_split_brain` | `os_minor_upgrade`가 스트리밍, 사전 검증, `distro-sync`, 사후 확인 중 어느 단계에서 실패하더라도 롤백 핸들러가 `activeReleasever`를 원래 버전(`oldReleasever`)으로 복구해 버전-저장소 불일치(예: 9.2 호스트가 9.4 저장소를 가리키는 split-brain)를 남기지 않습니다. | `stream-upgrade-architecture.md` §4.1 |
| `canary_halt_bounds_blast_radius` | 카나리아/웨이브 배포 중 실패 수가 임계치를 넘어 중단(`halted = true`)되면, 그 이후 어떤 실행 경로에서도 더 높은 웨이브(`w' > currentWave`)의 호스트가 추가 배포되지 않습니다. | `stream-upgrade-architecture.md` §3.3 ④ (Canary→Wave) |
| `closed_loop_remediation_convergence` | Track A 취약 패키지를 수정 버전 이상으로 업그레이드하면(다른 패키지 버전 퇴행 없음) 해당 취약점이 해소되고 미해결 Track A 건수가 엄격하게 감소(`count_after < count_before`)해 폐루프 패치가 유한 단계 내 수렴합니다. | 폐루프 패치 루프 종료성 |

### ④ 스트리밍 캐시 · 대역폭 제어 · 감사 체인 (`RhelManager/StreamCachePerformance.lean`)
대규모 패키지 배포 시 NAS 병목과 서버 메모리 폭주를 막는 캐시·스트리머·대역폭 제한기와 감사 로그 무결성을 증명했습니다.

| 정리 이름 | 검증 내용 (핵심 보장) | 대응 Rust 설계·모듈 |
|---|---|---|
| `lru_cache_capacity_and_coherence` | 서버 로컬 NVMe 핫 캐시는 임의의 fetch 시퀀스에서도 총 사용 용량이 상한(`capacity`)을 절대 넘지 않으며, 캐시된 모든 항목이 불변 NAS 풀의 SHA-256 원본과 일치합니다. | `stream-upgrade-architecture.md` §3.3 ① |
| `wave_smb_amplification_bound` | 웨이브 배포 집합 `B`의 고유 크기 합이 캐시 용량 이하일 때 `N`대 호스트가 모두 `B`를 요청해도 NAS SMB 누적 읽기량은 최대 1회분(`totalUniqueSize B`) 이하(`O(1)`, `1/N` 절감)이며, 이미 캐시가 예열된 경우 추가 SMB 읽기가 0바이트입니다. | `stream-upgrade-architecture.md` §3.1, §3.3 ① (SMB Hairpin 제거) |
| `streaming_heap_independent_of_file_size` | 동시 스트림 수 `C`와 고정 청크 버퍼 `K`가 주어지면, 전송하는 RPM 크기가 57 KiB이든 2.95 GiB이든 스트리밍 버퍼 메모리는 항상 `C * K` 이하로 고정됩니다. | `stream-upgrade-architecture.md` §3.3 ② |
| `token_bucket_egress_bound` | 토큰 버킷 전송 제한기를 통과한 누적 송신 바이트는 시간 `elapsed` 동안 항상 `initialTokens + rate * elapsed` 이하이며 버스트 상한(`burst`)을 넘지 않습니다. | `stream-upgrade-architecture.md` §3.3 ④ (180 MB/s · 50 MB/s 캡) |
| `audit_chain_tamper_detection` | SHA-256 충돌 저항성과 제네시스 해시(`0000...0000`)의 역상 저항성 하에서, 같은 최종 헤드 해시를 공유하며 체인 검증을 통과한 두 감사 로그는 모든 항목이 완전히 동일합니다(단 1건의 변조·삭제·삽입·절단·순서 변경도 해시 불일치로 탐지). | `crates/rhel-control/src/audit.rs` |

---

## 2. 형식화를 통해 발견한 Rust 구현 보완 과제 (설계 제약)

형식 명세와 증명 과정에서 실제 Rust 코드의 경계 조건 6가지를 확인했으며, 후속 구현/패치에 반드시 반영해야 합니다.

1. **보호 패키지의 `Upgraded` 단독 허용 보강 (`crates/rhel-agent-exec/src/plan.rs` 181-185행)**  
   현행 `PatchPlan::validate`는 `glibc`, `systemd`, `rpm`, `dnf`, `rhel-agent*` 등에 대해 `Install`, `Upgrade` 뿐 아니라 `Upgraded`도 조건 없이 허용합니다. 만약 서명 계획의 `changes`에 `Upgraded(glibc-old)`만 있고 같은 이름의 `Install` 또는 `Upgrade`가 빠져 있으면 `executor.rs`(357-363행)의 기대 패키지 집합에서 `glibc`가 사라질 수 있습니다. **`Upgraded`가 보호 패키지에 포함될 때는 동일 패키지명의 `Install`/`Upgrade`가 함께 존재하는지 검증하는 쌍(pairing) 조건**을 `plan.rs`에 추가해야 합니다.
2. **다중 버전 패키지(`kernel`) 이름 덮어쓰기 제거 (`crates/rhel-secdb/src/lib.rs` 225, 364행)**  
   현행 `analyze_json`과 `analyze_sqlite`는 `HashMap<&str, &InstalledPackage>`로 패키지 이름(`pkg.name`)만을 키로 사용해, 여러 커널이 함께 설치될 때 나중 항목이 앞선 커널을 덮어쓰는 섀도잉(shadowing) 문제가 있습니다. **튜플 전체 `(name, evr, arch, module_stream, cpe)`를 키로 사용하고 `scan.kernel`과 대조해 `PendingReboot` 상태를 분리**해야 합니다.
3. **`compute_risk_score`의 `cvss == 0.0` 분기 KEV 반영 (`crates/rhel-secdb/src/lib.rs` 505-511행)**  
   현행 코드에서 `cvss == 0.0`이면 `score`를 `35.0` 또는 `20.0`으로 덮어써 KEV 가산(`+22.0`)이 숫자 점수에서 사라집니다. `sort_findings`는 `has_kev`를 1차 키로 써서 순서는 유지되지만, API/UI에 노출되는 `risk_score`의 KEV 단조성을 지키려면 `cvss == 0.0` 분기에서도 KEV 가산점을 유지해야 합니다.
4. **증분 호스트 재평가 시 커널 패키지 포함 (`incrementalHostUpdate`)**  
   패치된 패키지 `Δ`만 증분 평가할 때, `Δ`에 새 커널이 추가되면 기존에 설치된 구버전 커널의 상태가 `ActiveVulnerable`에서 `PendingReboot`로 전이해야 하므로 **증분 업데이트 대상에 호스트의 커널 패키지를 항상 포함**해야 전체 평가와 일치합니다.
5. **설정 다중 파일 백업의 LIFO 스택 기록 및 역순 복원 (`config_apply`)**  
   동일 설정 파일이 한 트랜잭션 안에서 여러 번 수정되거나 새 파일이 생성되는 경우까지 100% 정확히 복원하려면, **수정 직전의 파일 상태(`Option<Bytes>`, 없으면 `None`)를 수정 순서대로 기록하고 롤백 시 정확히 역순(LIFO)으로 재생**해야 합니다(`None`은 파일 삭제).
6. **감사 로그 꼬리 절단 방지를 위한 외부 헤드 해시 대조 (`crates/rhel-control/src/audit.rs`)**  
   `verify_chain()`만으로는 로그 끝부분을 통째로 잘라내는(truncation) 공격을 잡을 수 없으므로, **별도 저장소·영수증에 기록된 마지막 `entry_hash`와 `verify_chain()` 결과를 함께 대조**해야 완전한 위변조 탐지가 성립합니다.

---

## 기술 메모

- **검증 환경**: Lean `4.36.0` / Lake `5.0.0`, 오프라인 로컬 툴체인(`leanprover/lean4:v4.36.0`), 외부 의존성 없음(`Init`/`Std`만 사용).
- **프로젝트 구성**:
  - [lean-toolchain](./lean-toolchain) · [lakefile.toml](./lakefile.toml) · [RhelManager.lean](./RhelManager.lean)
  - [RhelManager/TrustDelivery.lean](./RhelManager/TrustDelivery.lean)
  - [RhelManager/VulnerabilitySoundness.lean](./RhelManager/VulnerabilitySoundness.lean)
  - [RhelManager/ClosedLoopStateMachine.lean](./RhelManager/ClosedLoopStateMachine.lean)
  - [RhelManager/StreamCachePerformance.lean](./RhelManager/StreamCachePerformance.lean)
  - [RhelManager/VerifyAxioms.lean](./RhelManager/VerifyAxioms.lean)
- **검증 명령 및 결과**:
  - `lake build`: 12개 빌드 작업 모두 오류·경고 0건으로 성공.
  - `lake env lean RhelManager/VerifyAxioms.lean`: 22개 검증 정리 전부 표준 공리(`propext`, `Classical.choice`, `Quot.sound` 중 일부 또는 전부)만 사용함을 확인.
  - `LEAN_PATH=".lake/build/lib/lean" leanchecker RhelManager`: 커널 독립 타입 체커 통과.
  - `grep -rnE '\b(sorry|admit|unsafe)\b|^axiom\b' RhelManager/`: 일치 0건.
