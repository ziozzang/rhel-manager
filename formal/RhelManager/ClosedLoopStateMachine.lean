/-
  RhelManager/ClosedLoopStateMachine.lean

  Formal model and machine-checked proofs for:
  1. `high_risk_or_stale_never_auto_approved`: Full closed-loop lifecycle
     (`Queued → Approved → Streaming → Preflight → Applying → Configuring → Verifying → Completed | RolledBack | Failed`);
     plans with high-risk triggers (reboot, kernel, GPU, service restart, package removal,
     allow_erasing, OS upgrade) OR stale host scans (`scanAge > maxFreshness`) can NEVER
     reach `Approved` or any execution stage without explicit operator approval.
  2. `config_rollback_exact_restoration`: Multi-file inductive proof that for ANY sequence of
     `n` config edits, failing validation after applying any prefix `k ≤ n` and replaying the
     LIFO backup journal restores the host filesystem map to the exact pre-transaction state
     (modified files restored, newly created files deleted).
  3. `os_minor_upgrade_no_split_brain`: Failing `os_minor_upgrade` during streaming,
     preflight, `distro-sync`, or post-upgrade verification triggers rollback restoring
     `activeReleasever = oldReleasever` (eliminating split-brain 9.2 host / 9.4 repo state).
  4. `canary_halt_bounds_blast_radius`: Multi-step `RolloutReachable` trace theorem proving
     that once failure rate exceeds threshold (`halted = true`), no host in any strictly
     higher wave `w' > currentWave` is ever dispatched.
  5. `closed_loop_remediation_convergence`: Upgrading a vulnerable package to `fixedEvr`
     (with no version regression on other packages) strictly resolves the targeted Track A
     finding and strictly decreases the count of unresolved Track A findings
     (`count_after < count_before`), proving loop termination.

  All proofs are 100% complete and machine-checked with zero placeholders,
  zero incomplete obligations, and zero custom postulates.
-/

import RhelManager.VulnerabilitySoundness

namespace RhelManager.ClosedLoopStateMachine

open RhelManager.VulnerabilitySoundness

/-! ## 1. Closed-Loop Lifecycle State Machine & Risk Gate -/

inductive JobStage where
  | queued
  | approved
  | streaming
  | preflight
  | applying
  | configuring
  | verifying
  | completed
  | rolledBack
  | failed
  deriving DecidableEq, Repr

def JobStage.isPostApproval : JobStage → Bool
  | .queued => false
  | _ => true

structure RiskTriggers where
  rebootRequired : Bool
  kernelUpdate : Bool
  gpuDriver : Bool
  serviceRestart : Bool
  pkgRemoval : Bool
  allowErasing : Bool
  osUpgrade : Bool
  deriving DecidableEq, Repr

def hasHighRiskTrigger (r : RiskTriggers) : Bool :=
  r.rebootRequired || r.kernelUpdate || r.gpuDriver ||
  r.serviceRestart || r.pkgRemoval || r.allowErasing || r.osUpgrade

inductive RiskClass where
  | lowRiskAuto
  | approvalRequired
  deriving DecidableEq, Repr

def classifyRisk (r : RiskTriggers) (scanAge maxFreshness : Nat) : RiskClass :=
  if hasHighRiskTrigger r || decide (maxFreshness < scanAge) then
    .approvalRequired
  else
    .lowRiskAuto

structure JobState where
  stage : JobStage
  triggers : RiskTriggers
  scanAge : Nat
  maxFreshness : Nat
  operatorApproved : Bool
  deriving DecidableEq, Repr

inductive JobAction where
  | autoApprove
  | operatorApprove
  | beginStream
  | enterPreflight
  | preflightFail
  | enterApply
  | applyFailRollback
  | enterConfig
  | configFailRollback
  | enterVerify
  | verifySuccess
  | verifyFailRollback
  deriving DecidableEq, Repr

inductive JobStep : JobState → JobAction → JobState → Prop where
  | autoApprove (s : JobState) :
      s.stage = .queued →
      classifyRisk s.triggers s.scanAge s.maxFreshness = .lowRiskAuto →
      JobStep s .autoApprove { s with stage := .approved }
  | operatorApprove (s : JobState) :
      s.stage = .queued →
      JobStep s .operatorApprove { s with stage := .approved, operatorApproved := true }
  | beginStream (s : JobState) :
      s.stage = .approved →
      JobStep s .beginStream { s with stage := .streaming }
  | enterPreflight (s : JobState) :
      s.stage = .streaming →
      JobStep s .enterPreflight { s with stage := .preflight }
  | preflightFail (s : JobState) :
      s.stage = .preflight →
      JobStep s .preflightFail { s with stage := .failed }
  | enterApply (s : JobState) :
      s.stage = .preflight →
      JobStep s .enterApply { s with stage := .applying }
  | applyFailRollback (s : JobState) :
      s.stage = .applying →
      JobStep s .applyFailRollback { s with stage := .rolledBack }
  | enterConfig (s : JobState) :
      s.stage = .applying →
      JobStep s .enterConfig { s with stage := .configuring }
  | configFailRollback (s : JobState) :
      s.stage = .configuring →
      JobStep s .configFailRollback { s with stage := .rolledBack }
  | enterVerify (s : JobState) :
      s.stage = .configuring →
      JobStep s .enterVerify { s with stage := .verifying }
  | verifySuccess (s : JobState) :
      s.stage = .verifying →
      JobStep s .verifySuccess { s with stage := .completed }
  | verifyFailRollback (s : JobState) :
      s.stage = .verifying →
      JobStep s .verifyFailRollback { s with stage := .rolledBack }

inductive JobReachable : JobState → JobState → Prop where
  | refl (s : JobState) : JobReachable s s
  | step {s₁ s₂ s₃ : JobState} {act : JobAction} :
      JobReachable s₁ s₂ →
      JobStep s₂ act s₃ →
      JobReachable s₁ s₃

/--
  Theorem 1 (`high_risk_or_stale_never_auto_approved`):
  Across ANY multi-step closed-loop trace starting in `.queued` without operator approval,
  if the plan has ANY high-risk trigger OR a stale host scan (`scanAge > maxFreshness`),
  it can NEVER reach `.approved` or any downstream execution/completion stage without
  explicit operator approval (`operatorApproved = true`).
-/
theorem high_risk_or_stale_never_auto_approved
    (s₀ s : JobState)
    (h_init_queued : s₀.stage = .queued)
    (h_high_or_stale : hasHighRiskTrigger s₀.triggers = true ∨ s₀.maxFreshness < s₀.scanAge)
    (h_reach : JobReachable s₀ s) :
    (s.stage.isPostApproval = true → s.operatorApproved = true) ∧
    (s.operatorApproved = false → s.stage = .queued) := by
  have h_inv : s.triggers = s₀.triggers ∧ s.scanAge = s₀.scanAge ∧
      s.maxFreshness = s₀.maxFreshness ∧
      ((s.stage.isPostApproval = true → s.operatorApproved = true) ∧
       (s.operatorApproved = false → s.stage = .queued)) := by
    induction h_reach with
    | refl =>
      refine ⟨rfl, rfl, rfl, ?_, fun _ => h_init_queued⟩
      intro hpost
      simp [h_init_queued, JobStage.isPostApproval] at hpost
    | step _ hstep ih =>
      rcases ih with ⟨ih_trig, ih_age, ih_max, ih_post, ih_unapp⟩
      cases hstep with
      | autoApprove hs hclass =>
        exfalso
        unfold classifyRisk at hclass
        rw [ih_trig, ih_age, ih_max] at hclass
        cases h_high_or_stale with
        | inl hr => simp [hr] at hclass
        | inr hs_stale =>
          have hd : decide (s₀.maxFreshness < s₀.scanAge) = true := decide_eq_true hs_stale
          simp [hd] at hclass
      | operatorApprove hs =>
        refine ⟨ih_trig, ih_age, ih_max, fun _ => rfl, fun hfalse => by simp at hfalse⟩
      | beginStream hs =>
        have hop := ih_post (by simp [hs, JobStage.isPostApproval])
        exact ⟨ih_trig, ih_age, ih_max, fun _ => hop, fun hfalse => by dsimp at hfalse; rw [hop] at hfalse; contradiction⟩
      | enterPreflight hs =>
        have hop := ih_post (by simp [hs, JobStage.isPostApproval])
        exact ⟨ih_trig, ih_age, ih_max, fun _ => hop, fun hfalse => by dsimp at hfalse; rw [hop] at hfalse; contradiction⟩
      | preflightFail hs =>
        have hop := ih_post (by simp [hs, JobStage.isPostApproval])
        exact ⟨ih_trig, ih_age, ih_max, fun _ => hop, fun hfalse => by dsimp at hfalse; rw [hop] at hfalse; contradiction⟩
      | enterApply hs =>
        have hop := ih_post (by simp [hs, JobStage.isPostApproval])
        exact ⟨ih_trig, ih_age, ih_max, fun _ => hop, fun hfalse => by dsimp at hfalse; rw [hop] at hfalse; contradiction⟩
      | applyFailRollback hs =>
        have hop := ih_post (by simp [hs, JobStage.isPostApproval])
        exact ⟨ih_trig, ih_age, ih_max, fun _ => hop, fun hfalse => by dsimp at hfalse; rw [hop] at hfalse; contradiction⟩
      | enterConfig hs =>
        have hop := ih_post (by simp [hs, JobStage.isPostApproval])
        exact ⟨ih_trig, ih_age, ih_max, fun _ => hop, fun hfalse => by dsimp at hfalse; rw [hop] at hfalse; contradiction⟩
      | configFailRollback hs =>
        have hop := ih_post (by simp [hs, JobStage.isPostApproval])
        exact ⟨ih_trig, ih_age, ih_max, fun _ => hop, fun hfalse => by dsimp at hfalse; rw [hop] at hfalse; contradiction⟩
      | enterVerify hs =>
        have hop := ih_post (by simp [hs, JobStage.isPostApproval])
        exact ⟨ih_trig, ih_age, ih_max, fun _ => hop, fun hfalse => by dsimp at hfalse; rw [hop] at hfalse; contradiction⟩
      | verifySuccess hs =>
        have hop := ih_post (by simp [hs, JobStage.isPostApproval])
        exact ⟨ih_trig, ih_age, ih_max, fun _ => hop, fun hfalse => by dsimp at hfalse; rw [hop] at hfalse; contradiction⟩
      | verifyFailRollback hs =>
        have hop := ih_post (by simp [hs, JobStage.isPostApproval])
        exact ⟨ih_trig, ih_age, ih_max, fun _ => hop, fun hfalse => by dsimp at hfalse; rw [hop] at hfalse; contradiction⟩
  exact h_inv.2.2.2

/-! ## 2. Declarative Multi-File `config_apply` & Exact Rollback Restoration -/

abbrev FsPath := String
abbrev FileContent := String
abbrev FsMap := FsPath → Option FileContent

structure ConfigEdit where
  path : FsPath
  content : FileContent
  deriving DecidableEq, Repr

structure BackupEntry where
  path : FsPath
  prev : Option FileContent
  deriving DecidableEq, Repr

def writeFs (fs : FsMap) (p : FsPath) (v : Option FileContent) : FsMap :=
  fun q => if q == p then v else fs q

/-- Apply edits accumulating a LIFO backup journal (most recent change at head). -/
def applyEditsAcc (fs : FsMap) (journal : List BackupEntry) :
    List ConfigEdit → FsMap × List BackupEntry
  | [] => (fs, journal)
  | e :: rest =>
    let b : BackupEntry := { path := e.path, prev := fs e.path }
    let fs' := writeFs fs e.path (some e.content)
    applyEditsAcc fs' (b :: journal) rest

def replayJournal (fs : FsMap) (journal : List BackupEntry) : FsMap :=
  journal.foldl (fun cur b => writeFs cur b.path b.prev) fs

theorem writeFs_overwrite_cancel (fs : FsMap) (p : FsPath) (v : Option FileContent) :
    writeFs (writeFs fs p v) p (fs p) = fs := by
  funext q
  unfold writeFs
  by_cases hqp : q == p
  · have heq : q = p := beq_iff_eq.mp hqp
    subst heq
    simp
  · simp [hqp]

theorem applyEditsAcc_replay_invariant (edits : List ConfigEdit) :
    ∀ (fs : FsMap) (journal : List BackupEntry) (fs₀ : FsMap),
      replayJournal fs journal = fs₀ →
      let res := applyEditsAcc fs journal edits
      replayJournal res.1 res.2 = fs₀ := by
  induction edits with
  | nil =>
    intro fs journal fs₀ hrep
    exact hrep
  | cons e rest ih =>
    intro fs journal fs₀ hrep
    simp only [applyEditsAcc]
    apply ih
    unfold replayJournal
    rw [List.foldl_cons]
    dsimp only
    rw [writeFs_overwrite_cancel]
    exact hrep

/--
  Theorem 2 (`config_rollback_exact_restoration`):
  For ANY list of `n` config edits and ANY prefix length `k ≤ n` applied before validation
  fails (including duplicate paths, modified files, and newly created files), replaying the
  backup journal in reverse restores the host filesystem map to the EXACT pre-transaction
  state `fs₀` on every path.
-/
theorem config_rollback_exact_restoration
    (fs₀ : FsMap) (edits : List ConfigEdit) (k : Nat) :
    let applied := applyEditsAcc fs₀ [] (edits.take k)
    ∀ p : FsPath, replayJournal applied.1 applied.2 p = fs₀ p := by
  dsimp only
  intro p
  have h := applyEditsAcc_replay_invariant (edits.take k) fs₀ [] fs₀ rfl
  exact congrFun h p

/-! ## 3. OS Minor Upgrade (`releasever` + `distro-sync`) No Split-Brain -/

inductive OsUpgradePhase where
  | idle
  | streaming
  | preflight
  | distroSync
  | verifying
  | completed
  | rolledBack
  deriving DecidableEq, Repr

structure OsUpgradeState where
  phase : OsUpgradePhase
  oldReleasever : String
  targetReleasever : String
  activeReleasever : String
  deriving DecidableEq, Repr

inductive OsUpgradeEvent where
  | startStream
  | streamOk
  | streamFail
  | preflightOk
  | preflightFail
  | distroSyncOk
  | distroSyncFail
  | verifyOk
  | verifyFail
  deriving DecidableEq, Repr

inductive OsUpgradeStep : OsUpgradeState → OsUpgradeEvent → OsUpgradeState → Prop where
  | startStream (s : OsUpgradeState) :
      s.phase = .idle →
      OsUpgradeStep s .startStream { s with phase := .streaming }
  | streamOk (s : OsUpgradeState) :
      s.phase = .streaming →
      OsUpgradeStep s .streamOk { s with phase := .preflight }
  | streamFail (s : OsUpgradeState) :
      s.phase = .streaming →
      OsUpgradeStep s .streamFail { s with phase := .rolledBack, activeReleasever := s.oldReleasever }
  | preflightOk (s : OsUpgradeState) :
      s.phase = .preflight →
      -- Atomic transition of `/etc/dnf/vars/releasever` right as `distro-sync` begins
      OsUpgradeStep s .preflightOk
        { s with phase := .distroSync, activeReleasever := s.targetReleasever }
  | preflightFail (s : OsUpgradeState) :
      s.phase = .preflight →
      OsUpgradeStep s .preflightFail { s with phase := .rolledBack, activeReleasever := s.oldReleasever }
  | distroSyncOk (s : OsUpgradeState) :
      s.phase = .distroSync →
      OsUpgradeStep s .distroSyncOk { s with phase := .verifying }
  | distroSyncFail (s : OsUpgradeState) :
      s.phase = .distroSync →
      OsUpgradeStep s .distroSyncFail { s with phase := .rolledBack, activeReleasever := s.oldReleasever }
  | verifyOk (s : OsUpgradeState) :
      s.phase = .verifying →
      OsUpgradeStep s .verifyOk { s with phase := .completed }
  | verifyFail (s : OsUpgradeState) :
      s.phase = .verifying →
      OsUpgradeStep s .verifyFail { s with phase := .rolledBack, activeReleasever := s.oldReleasever }

inductive OsUpgradeReachable : OsUpgradeState → OsUpgradeState → Prop where
  | refl (s : OsUpgradeState) : OsUpgradeReachable s s
  | step {s₁ s₂ s₃ : OsUpgradeState} {ev : OsUpgradeEvent} :
      OsUpgradeReachable s₁ s₂ →
      OsUpgradeStep s₂ ev s₃ →
      OsUpgradeReachable s₁ s₃

/--
  Theorem 3 (`os_minor_upgrade_no_split_brain`):
  Across ANY reachable trace of `os_minor_upgrade` starting with
  `activeReleasever = oldReleasever`:
  (a) If the upgrade fails and enters `.rolledBack` (whether at streaming, preflight,
      `distro-sync`, or post-upgrade verification), `s.activeReleasever = s₀.oldReleasever`.
  (b) Even stronger: ONLY `.distroSync`, `.verifying`, or `.completed` can ever observe
      `targetReleasever`; all other phases (`.idle`, `.streaming`, `.preflight`, `.rolledBack`)
      strictly have `activeReleasever = oldReleasever` (zero split-brain!).
-/
theorem os_minor_upgrade_no_split_brain
    (s₀ s : OsUpgradeState)
    (h_init_rel : s₀.activeReleasever = s₀.oldReleasever)
    (h_reach : OsUpgradeReachable s₀ s) :
    s.oldReleasever = s₀.oldReleasever ∧
    ((s.phase = .idle ∨ s.phase = .streaming ∨ s.phase = .preflight ∨ s.phase = .rolledBack) →
      s.activeReleasever = s₀.oldReleasever) := by
  induction h_reach with
  | refl =>
    refine ⟨rfl, fun _ => h_init_rel⟩
  | step _ hstep ih =>
    rcases ih with ⟨ih_old, ih_rel⟩
    cases hstep with
    | startStream hs =>
      refine ⟨ih_old, fun _ => ih_rel (Or.inl hs)⟩
    | streamOk hs =>
      refine ⟨ih_old, fun _ => ih_rel (Or.inr (Or.inl hs))⟩
    | streamFail =>
      refine ⟨ih_old, fun _ => ih_old⟩
    | preflightOk =>
      refine ⟨ih_old, ?_⟩
      intro hph
      rcases hph with h | h | h | h <;> simp at h
    | preflightFail =>
      refine ⟨ih_old, fun _ => ih_old⟩
    | distroSyncOk =>
      refine ⟨ih_old, ?_⟩
      intro hph
      rcases hph with h | h | h | h <;> simp at h
    | distroSyncFail =>
      refine ⟨ih_old, fun _ => ih_old⟩
    | verifyOk =>
      refine ⟨ih_old, ?_⟩
      intro hph
      rcases hph with h | h | h | h <;> simp at h
    | verifyFail =>
      refine ⟨ih_old, fun _ => ih_old⟩

/-! ## 4. Canary → Wave Rollout Controller & Blast-Radius Halt Gate -/

structure RolloutState where
  currentWave : Nat
  dispatched : List (String × Nat)
  succeededInWave : Nat
  failedInWave : Nat
  maxFailureThreshold : Nat
  halted : Bool
  deriving DecidableEq, Repr

inductive RolloutAction where
  | dispatch (hostId : String) (wave : Nat)
  | recordSuccess
  | recordFailure
  | advanceWave
  deriving DecidableEq, Repr

inductive RolloutStep : RolloutState → RolloutAction → RolloutState → Prop where
  | dispatch (s : RolloutState) (hostId : String) (w : Nat) :
      s.halted = false →
      w = s.currentWave →
      RolloutStep s (.dispatch hostId w) { s with dispatched := (hostId, w) :: s.dispatched }
  | recordSuccess (s : RolloutState) :
      s.halted = false →
      RolloutStep s .recordSuccess { s with succeededInWave := s.succeededInWave + 1 }
  | recordFailure (s : RolloutState) :
      s.halted = false →
      RolloutStep s .recordFailure
        { s with
          failedInWave := s.failedInWave + 1
          halted := decide (s.maxFailureThreshold < s.failedInWave + 1) }
  | advanceWave (s : RolloutState) :
      s.halted = false →
      s.failedInWave ≤ s.maxFailureThreshold →
      RolloutStep s .advanceWave
        { s with
          currentWave := s.currentWave + 1
          succeededInWave := 0
          failedInWave := 0 }

inductive RolloutReachable : RolloutState → RolloutState → Prop where
  | refl (s : RolloutState) : RolloutReachable s s
  | step {s₁ s₂ s₃ : RolloutState} {act : RolloutAction} :
      RolloutReachable s₁ s₂ →
      RolloutStep s₂ act s₃ →
      RolloutReachable s₁ s₃

theorem rollout_wave_monotone_and_bounded
    (s₀ s : RolloutState)
    (h_init : ∀ hw ∈ s₀.dispatched, hw.2 ≤ s₀.currentWave)
    (h_reach : RolloutReachable s₀ s) :
    s₀.currentWave ≤ s.currentWave ∧ ∀ hw ∈ s.dispatched, hw.2 ≤ s.currentWave := by
  induction h_reach with
  | refl => exact ⟨Nat.le_refl _, h_init⟩
  | step _ hstep ih =>
    rcases ih with ⟨ih_le, ih_disp⟩
    cases hstep with
    | dispatch _ _ _ hw =>
      refine ⟨ih_le, fun x hx => ?_⟩
      cases hx with
      | head => simp [hw]
      | tail _ hmem => exact ih_disp x hmem
    | recordSuccess => exact ⟨ih_le, ih_disp⟩
    | recordFailure => exact ⟨ih_le, ih_disp⟩
    | advanceWave =>
      refine ⟨by dsimp; omega, fun x hx => ?_⟩
      exact Nat.le_trans (ih_disp x hx) (Nat.le_succ _)

/--
  Theorem 4 (`canary_halt_bounds_blast_radius`):
  Multi-step trace theorem: once a wave exceeds the failure threshold (`s.halted = true`),
  NO future reachable state `s'` can ever advance waves, dispatch additional hosts, or
  contain any host dispatched in a strictly higher wave `w' > s.currentWave`.
-/
theorem canary_halt_bounds_blast_radius
    (s₀ s s' : RolloutState)
    (h_init : ∀ hw ∈ s₀.dispatched, hw.2 ≤ s₀.currentWave)
    (h_reach₀ : RolloutReachable s₀ s)
    (h_halted : s.halted = true)
    (h_reach' : RolloutReachable s s') :
    s'.halted = true ∧
    s'.currentWave = s.currentWave ∧
    s'.dispatched = s.dispatched ∧
    (∀ host w, (host, w) ∈ s'.dispatched → w ≤ s.currentWave) := by
  have h_inv : s'.halted = true ∧ s'.currentWave = s.currentWave ∧ s'.dispatched = s.dispatched := by
    induction h_reach' with
    | refl => exact ⟨h_halted, rfl, rfl⟩
    | step _ hstep ih =>
      rcases ih with ⟨ih_h, _, _⟩
      cases hstep with
      | dispatch _ _ hnh _ => simp [ih_h] at hnh
      | recordSuccess hnh => simp [ih_h] at hnh
      | recordFailure hnh => simp [ih_h] at hnh
      | advanceWave hnh _ => simp [ih_h] at hnh
  have h_bound := (rollout_wave_monotone_and_bounded s₀ s h_init h_reach₀).2
  refine ⟨h_inv.1, h_inv.2.1, h_inv.2.2, fun host w hmem => ?_⟩
  rw [h_inv.2.2] at hmem
  exact h_bound (host, w) hmem

/-! ## 5. Closed-Loop Remediation Convergence (`count_after < count_before`) -/

theorem Evr.lt_of_le_lt (a b c : Evr)
    (hab : Evr.le a b = true) (hbc : Evr.lt b c = true) : Evr.lt a c = true := by
  unfold Evr.le at hab
  simp only [Bool.or_eq_true, beq_iff_eq] at hab
  cases hab with
  | inl heq => subst heq; exact hbc
  | inr hlt => exact Evr.lt_trans a b c hlt hbc

def activeTrackAFindings (h : HostState) (db : List Advisory)
    (excs : List RiskException) (now : Nat) : List Finding :=
  (evalHost h db excs now).filter (fun f => f.track == .trackA)

def pkgTrackAFindings (h : HostState) (p : PkgTuple) (db : List Advisory)
    (excs : List RiskException) (now : Nat) : List Finding :=
  (evalPkgAdvs h p db excs now).filter (fun f => f.track == .trackA)

theorem activeTrackAFindings_length_sum (h : HostState) (db : List Advisory)
    (excs : List RiskException) (now : Nat) :
    (activeTrackAFindings h db excs now).length =
      (h.packages.map (fun p => (pkgTrackAFindings h p db excs now).length)).sum := by
  unfold activeTrackAFindings pkgTrackAFindings evalHost
  induction h.packages with
  | nil => simp
  | cons p ps ih =>
    simp only [List.flatMap_cons, List.filter_append, List.length_append, List.map_cons, List.sum_cons]
    rw [ih]

theorem list_filter_length_le_of_imp {α : Type} (p q : α → Bool) (xs : List α)
    (himp : ∀ x ∈ xs, p x = true → q x = true) :
    (xs.filter p).length ≤ (xs.filter q).length := by
  induction xs with
  | nil => simp
  | cons x xs ih =>
    have ih' := ih (fun y hy => himp y (List.mem_cons_of_mem x hy))
    simp only [List.filter_cons]
    by_cases hpx : p x = true
    · have hqx : q x = true := himp x List.mem_cons_self hpx
      simp [hpx, hqx]
      omega
    · have hpxf : p x = false := Bool.eq_false_iff.mpr hpx
      simp only [hpxf, Bool.false_eq_true, ↓reduceIte]
      cases q x <;> simp <;> omega

theorem list_filter_length_lt_of_imp_witness {α : Type} (p q : α → Bool) (xs : List α)
    (w : α) (hw : w ∈ xs) (hpw : p w = false) (hqw : q w = true)
    (himp : ∀ x ∈ xs, p x = true → q x = true) :
    (xs.filter p).length < (xs.filter q).length := by
  induction xs with
  | nil => cases hw
  | cons x xs ih =>
    simp only [List.filter_cons]
    cases hw with
    | head =>
      simp only [hpw, Bool.false_eq_true, ↓reduceIte, hqw, List.length_cons]
      have hle := list_filter_length_le_of_imp p q xs
        (fun y hy => himp y (List.mem_cons_of_mem w hy))
      omega
    | tail _ hw_tail =>
      have ih' := ih hw_tail (fun y hy => himp y (List.mem_cons_of_mem x hy))
      by_cases hpx : p x = true
      · have hqx : q x = true := himp x List.mem_cons_self hpx
        simp [hpx, hqx]
        omega
      · have hpxf : p x = false := Bool.eq_false_iff.mpr hpx
        simp only [hpxf, Bool.false_eq_true, ↓reduceIte]
        cases q x <;> simp <;> omega

theorem map_sum_le_of_pointwise {α : Type} (xs : List α) (f g : α → Nat)
    (hle : ∀ x ∈ xs, f x ≤ g x) :
    (xs.map f).sum ≤ (xs.map g).sum := by
  induction xs with
  | nil => simp
  | cons x xs ih =>
    simp only [List.map_cons, List.sum_cons]
    have h1 := hle x List.mem_cons_self
    have h2 := ih (fun y hy => hle y (List.mem_cons_of_mem x hy))
    omega

theorem map_sum_lt_of_pointwise_witness {α : Type} (xs : List α) (f g : α → Nat)
    (w : α) (hw : w ∈ xs) (hlt : f w < g w)
    (hle : ∀ x ∈ xs, f x ≤ g x) :
    (xs.map f).sum < (xs.map g).sum := by
  induction xs with
  | nil => cases hw
  | cons x xs ih =>
    simp only [List.map_cons, List.sum_cons]
    cases hw with
    | head =>
      have h2 := map_sum_le_of_pointwise xs f g (fun y hy => hle y (List.mem_cons_of_mem w hy))
      omega
    | tail _ hwt =>
      have h1 := hle x List.mem_cons_self
      have h2 := ih hwt (fun y hy => hle y (List.mem_cons_of_mem x hy))
      omega

theorem pkgTrackAFindings_length_eq (h : HostState) (p : PkgTuple) (db : List Advisory)
    (excs : List RiskException) (now : Nat) :
    (pkgTrackAFindings h p db excs now).length =
      (db.filter (fun adv =>
        tupleMatchesAdv p adv &&
        !isActiveException now h.hostId p.name adv.advId excs &&
        (trackOf adv == .trackA))).length := by
  unfold pkgTrackAFindings evalPkgAdvs
  induction db with
  | nil => simp
  | cons adv rest ih =>
    simp only [List.filter_cons]
    by_cases hm : (tupleMatchesAdv p adv && !isActiveException now h.hostId p.name adv.advId excs) = true
    · simp only [hm, ↓reduceIte, List.map_cons, List.filter_cons, mkFinding]
      cases htr : (trackOf adv == .trackA) <;> simp_all
    · have hmf : (tupleMatchesAdv p adv && !isActiveException now h.hostId p.name adv.advId excs) = false :=
        Bool.eq_false_iff.mpr hm
      simp only [hmf, Bool.false_eq_true, ↓reduceIte, Bool.false_and]
      exact ih

/--
  Theorem 5 (`closed_loop_remediation_convergence`):
  When a Track A vulnerability `(p, adv_target)` with `adv_target.fixedEvr = some fixEvr`
  is remediated by upgrading packages via `upgradeFn` (where `p` reaches at least `fixEvr`
  and no package regresses in version or changes `(name, arch, moduleStream, cpeProfile)`),
  the post-patch evaluation strictly resolves `adv_target` on the upgraded package AND
  strictly decreases the count of unresolved Track A findings (`count_after < count_before`),
  providing a strict termination measure for closed-loop remediation.
-/
theorem closed_loop_remediation_convergence
    (h : HostState) (p : PkgTuple) (adv_target : Advisory) (fixEvr : Evr)
    (db : List Advisory) (excs : List RiskException) (now : Nat)
    (upgradeFn : PkgTuple → PkgTuple)
    (h_p_in : p ∈ h.packages)
    (h_adv_in : adv_target ∈ db)
    (h_adv_trackA : trackOf adv_target = .trackA)
    (h_adv_fix : adv_target.fixedEvr = some fixEvr)
    (h_p_vuln : tupleMatchesAdv p adv_target = true)
    (h_no_exc : isActiveException now h.hostId p.name adv_target.advId excs = false)
    (h_no_regression : ∀ q ∈ h.packages,
      (upgradeFn q).name = q.name ∧
      (upgradeFn q).arch = q.arch ∧
      (upgradeFn q).cpeProfile = q.cpeProfile ∧
      (upgradeFn q).moduleStream = q.moduleStream ∧
      Evr.le q.evr (upgradeFn q).evr = true)
    (h_target_fixed : Evr.le fixEvr (upgradeFn p).evr = true) :
    let h' : HostState := { h with packages := h.packages.map upgradeFn }
    (tupleMatchesAdv (upgradeFn p) adv_target = false) ∧
    (activeTrackAFindings h' db excs now).length < (activeTrackAFindings h db excs now).length := by
  refine ⟨?_, ?_⟩
  · unfold tupleMatchesAdv
    rw [h_adv_fix]
    simp [Evr.not_lt_of_le fixEvr (upgradeFn p).evr h_target_fixed]
  · rw [activeTrackAFindings_length_sum, activeTrackAFindings_length_sum]
    simp only [List.map_map]
    have h_pointwise_le : ∀ q ∈ h.packages,
        (pkgTrackAFindings { h with packages := h.packages.map upgradeFn } (upgradeFn q) db excs now).length ≤
        (pkgTrackAFindings h q db excs now).length := by
      intro q hq
      rw [pkgTrackAFindings_length_eq, pkgTrackAFindings_length_eq]
      apply list_filter_length_le_of_imp
      intro adv _ hcond
      simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hcond ⊢
      rcases hcond with ⟨⟨hm', hexc'⟩, htr⟩
      have hreg := h_no_regression q hq
      refine ⟨⟨?_, ?_⟩, htr⟩
      · unfold tupleMatchesAdv at hm' ⊢
        simp only [Bool.and_eq_true, beq_iff_eq] at hm' ⊢
        refine ⟨⟨⟨by rw [← hreg.1, hm'.1.1.1], by rw [← hreg.2.2.1, hm'.1.1.2]⟩,
                 by rw [← hreg.2.2.2.1, hm'.1.2]⟩, ?_⟩
        cases hfix : adv.fixedEvr with
        | none =>
          simp [trackOf, hfix] at htr
        | some f =>
          rw [hfix] at hm'
          exact Evr.lt_of_le_lt q.evr (upgradeFn q).evr f hreg.2.2.2.2 hm'.2
      · simpa [hreg.1] using hexc'
    have h_witness_lt :
        (pkgTrackAFindings { h with packages := h.packages.map upgradeFn } (upgradeFn p) db excs now).length <
        (pkgTrackAFindings h p db excs now).length := by
      rw [pkgTrackAFindings_length_eq, pkgTrackAFindings_length_eq]
      apply list_filter_length_lt_of_imp_witness _ _ db adv_target h_adv_in
      · have hnot : tupleMatchesAdv (upgradeFn p) adv_target = false := by
          unfold tupleMatchesAdv
          rw [h_adv_fix]
          simp [Evr.not_lt_of_le fixEvr (upgradeFn p).evr h_target_fixed]
        simp [hnot]
      · simp [h_p_vuln, h_no_exc, h_adv_trackA]
      · intro adv _ hcond
        simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hcond ⊢
        rcases hcond with ⟨⟨hm', hexc'⟩, htr⟩
        have hreg := h_no_regression p h_p_in
        refine ⟨⟨?_, ?_⟩, htr⟩
        · unfold tupleMatchesAdv at hm' ⊢
          simp only [Bool.and_eq_true, beq_iff_eq] at hm' ⊢
          refine ⟨⟨⟨by rw [← hreg.1, hm'.1.1.1], by rw [← hreg.2.2.1, hm'.1.1.2]⟩,
                   by rw [← hreg.2.2.2.1, hm'.1.2]⟩, ?_⟩
          cases hfix : adv.fixedEvr with
          | none =>
            simp [trackOf, hfix] at htr
          | some f =>
            rw [hfix] at hm'
            exact Evr.lt_of_le_lt p.evr (upgradeFn p).evr f hreg.2.2.2.2 hm'.2
        · simpa [hreg.1] using hexc'
    exact map_sum_lt_of_pointwise_witness h.packages
      (fun x => (pkgTrackAFindings { h with packages := h.packages.map upgradeFn } (upgradeFn x) db excs now).length)
      (fun x => (pkgTrackAFindings h x db excs now).length)
      p h_p_in h_witness_lt h_pointwise_le

end RhelManager.ClosedLoopStateMachine
