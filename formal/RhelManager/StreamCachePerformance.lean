/-
  RhelManager/StreamCachePerformance.lean

  Formal model and machine-checked proofs for:
  1. `lru_cache_capacity_and_coherence`: Across ANY reachable sequence of NVMe cache
     fetch requests (with `blob.size ≤ capacity`), total cached bytes NEVER exceed `capacity`,
     digests remain deduplicated, and every cached entry matches the immutable NAS pool.
  2. `wave_smb_amplification_bound`: For a wave of `N` hosts requesting a shared patch set `B`
     with `totalUniqueSize B ≤ capacity` (starting from empty or any wave-ordered warm
     cache), total NAS SMB bytes read across ALL `N` hosts is bounded by `totalUniqueSize B`
     (O(1) in `N`, proving `1/N` SMB hairpin reduction), and 0 bytes if `B` is already warm.
  3. `streaming_heap_independent_of_file_size`: With `C` concurrent streams and fixed buffer `K`,
     peak streaming buffer memory is `≤ C * K` regardless of blob sizes (57 KiB .. 2.95 GiB).
  4. `token_bucket_egress_bound`: Over any sequence of time refills and emissions, cumulative
     emitted bytes satisfy `emitted ≤ initialTokens + rate * elapsed` (and `tokens ≤ burst`).
  5. `audit_chain_tamper_detection`: Under SHA-256 collision resistance and genesis preimage
     resistance, any two valid audit chains sharing the same head hash are identically equal
     (detecting any modification, deletion, insertion, truncation, or reordering).

  All proofs are 100% complete and machine-checked with zero placeholders,
  zero incomplete obligations, and zero custom postulates.
-/

import RhelManager.TrustDelivery

namespace RhelManager.StreamCachePerformance

open RhelManager.TrustDelivery

/-! ## 1. NAS Immutable Pool & Server Local NVMe LRU Cache -/

structure Blob where
  data : Bytes
  deriving DecidableEq, Repr

def Blob.size (b : Blob) : Nat := b.data.length

abbrev NasPool := Digest → Option Blob

structure CacheEntry where
  digest : Digest
  blob : Blob
  deriving DecidableEq, Repr

/-- NVMe LRU Cache: `entries` ordered LRU-first (`head` = oldest, `last` = MRU). -/
structure CacheState where
  capacity : Nat
  entries : List CacheEntry
  smbBytesRead : Nat
  cacheHits : Nat
  cacheMisses : Nat
  deriving DecidableEq, Repr

def totalCachedBytes (entries : List CacheEntry) : Nat :=
  (entries.map (·.blob.size)).sum

def nodupDigests (entries : List CacheEntry) : Prop :=
  (entries.map (·.digest)).Nodup

def evictToFit (limit : Nat) : List CacheEntry → List CacheEntry
  | [] => []
  | e :: es =>
    if totalCachedBytes (e :: es) ≤ limit then e :: es
    else evictToFit limit es

theorem totalCachedBytes_evictToFit_le (limit : Nat) (es : List CacheEntry) :
    totalCachedBytes (evictToFit limit es) ≤ limit := by
  induction es with
  | nil => simp [evictToFit, totalCachedBytes]
  | cons e es ih =>
    unfold evictToFit
    by_cases hle : totalCachedBytes (e :: es) ≤ limit
    · simp [hle]
    · simp [hle, ih]

theorem mem_evictToFit (limit : Nat) (es : List CacheEntry) :
    ∀ x ∈ evictToFit limit es, x ∈ es := by
  induction es with
  | nil => intro x hx; simp [evictToFit] at hx
  | cons e es ih =>
    intro x hx
    unfold evictToFit at hx
    by_cases hle : totalCachedBytes (e :: es) ≤ limit
    · simp only [hle, ↓reduceIte] at hx
      exact hx
    · simp only [hle, ↓reduceIte] at hx
      exact List.mem_cons_of_mem e (ih x hx)

theorem nodup_filter_map {α β : Type} (p : α → Bool) (f : α → β) (xs : List α)
    (h : (xs.map f).Nodup) : ((xs.filter p).map f).Nodup := by
  induction xs with
  | nil => simp
  | cons x xs ih =>
    simp only [List.map_cons, List.nodup_cons] at h
    have ih' := ih h.2
    simp only [List.filter_cons]
    by_cases hp : p x = true
    · simp only [hp, ↓reduceIte, List.map_cons, List.nodup_cons]
      refine ⟨?_, ih'⟩
      intro hmem
      rw [List.mem_map] at hmem
      obtain ⟨y, hy, hfy⟩ := hmem
      rw [List.mem_filter] at hy
      exact h.1 (hfy ▸ List.mem_map.mpr ⟨y, hy.1, rfl⟩)
    · simp [hp, ih']

theorem nodupDigests_evictToFit (limit : Nat) (es : List CacheEntry)
    (h : nodupDigests es) : nodupDigests (evictToFit limit es) := by
  induction es with
  | nil => simpa [evictToFit] using h
  | cons e es ih =>
    unfold evictToFit
    by_cases hle : totalCachedBytes (e :: es) ≤ limit
    · simp [hle, h]
    · simp only [hle, ↓reduceIte]
      unfold nodupDigests at h
      simp only [List.map_cons, List.nodup_cons] at h
      exact ih h.2

def promoteEntry (entry : CacheEntry) (entries : List CacheEntry) : List CacheEntry :=
  entries.filter (fun x => x.digest != entry.digest) ++ [entry]

theorem totalCachedBytes_append (a b : List CacheEntry) :
    totalCachedBytes (a ++ b) = totalCachedBytes a + totalCachedBytes b := by
  simp [totalCachedBytes, List.map_append, List.sum_append]

theorem totalCachedBytes_filter_add_eq (entry : CacheEntry) (entries : List CacheEntry)
    (hmem : entry ∈ entries) (hnodup : nodupDigests entries) :
    totalCachedBytes (entries.filter (fun x => x.digest != entry.digest)) + entry.blob.size =
      totalCachedBytes entries := by
  induction entries with
  | nil => cases hmem
  | cons x xs ih =>
    unfold nodupDigests at hnodup
    simp only [List.map_cons, List.nodup_cons] at hnodup
    simp only [List.filter_cons]
    by_cases hxe : x.digest = entry.digest
    · have hneq : (x.digest != entry.digest) = false := by simp [hxe]
      simp only [hneq, Bool.false_eq_true, ↓reduceIte]
      have h_eq_entry : x = entry := by
        cases hmem with
        | head => rfl
        | tail _ htail =>
          exfalso
          exact hnodup.1 (hxe ▸ List.mem_map.mpr ⟨entry, htail, rfl⟩)
      subst h_eq_entry
      have h_all_ne : xs.filter (fun y => y.digest != x.digest) = xs := by
        rw [List.filter_eq_self]
        intro y hy
        have hne : y.digest ≠ x.digest := fun h => hnodup.1 (h ▸ List.mem_map.mpr ⟨y, hy, rfl⟩)
        exact bne_iff_ne.mpr hne
      rw [h_all_ne]
      simp [totalCachedBytes]
      omega
    · have hne : (x.digest != entry.digest) = true := bne_iff_ne.mpr hxe
      simp only [hne, ↓reduceIte]
      have hmem_xs : entry ∈ xs := by
        cases hmem with
        | head => exact absurd rfl hxe
        | tail _ h => exact h
      have ih' := ih hmem_xs hnodup.2
      simp only [totalCachedBytes, List.map_cons, List.sum_cons] at ih' ⊢
      omega

theorem nodupDigests_promoteEntry (entry : CacheEntry) (entries : List CacheEntry)
    (h : nodupDigests entries) : nodupDigests (promoteEntry entry entries) := by
  unfold nodupDigests promoteEntry
  rw [List.map_append, List.nodup_append]
  refine ⟨nodup_filter_map _ _ entries h, ?_, ?_⟩
  · simp only [List.map_cons, List.map_nil, List.nodup_cons, List.not_mem_nil, not_false_eq_true,
      List.nodup_nil, and_self]
  intro d₁ hd₁ d₂ hd₂ heq
  simp only [List.map_cons, List.map_nil, List.mem_singleton] at hd₂
  subst hd₂
  rw [List.mem_map] at hd₁
  obtain ⟨x, hx, hxd⟩ := hd₁
  rw [List.mem_filter] at hx
  simp only [bne_iff_ne, ne_eq] at hx
  exact hx.2 (hxd.trans heq)

theorem find_digest_mem {entries : List CacheEntry} {d : Digest} {entry : CacheEntry}
    (h : entries.find? (fun x => x.digest == d) = some entry) :
    entry ∈ entries ∧ entry.digest = d := by
  have h1 := List.mem_of_find?_eq_some h
  have h2 := List.find?_some h
  exact ⟨h1, beq_iff_eq.mp h2⟩

theorem find_digest_none_not_mem {entries : List CacheEntry} {d : Digest}
    (h : entries.find? (fun x => x.digest == d) = none) :
    d ∉ entries.map (·.digest) := by
  intro hmem
  rw [List.mem_map] at hmem
  obtain ⟨x, hx, rfl⟩ := hmem
  have := List.find?_eq_none.mp h x hx
  simp at this

inductive CacheStep (pool : NasPool) : CacheState → Digest → CacheState → Prop where
  | fetchHit (s : CacheState) (d : Digest) (entry : CacheEntry) :
      s.entries.find? (fun x => x.digest == d) = some entry →
      CacheStep pool s d
        { s with
          entries := promoteEntry entry s.entries
          cacheHits := s.cacheHits + 1 }
  | fetchMiss (s : CacheState) (d : Digest) (b : Blob) :
      s.entries.find? (fun x => x.digest == d) = none →
      pool d = some b →
      b.size ≤ s.capacity →
      CacheStep pool s d
        { s with
          entries := evictToFit (s.capacity - b.size) s.entries ++ [{ digest := d, blob := b }]
          smbBytesRead := s.smbBytesRead + b.size
          cacheMisses := s.cacheMisses + 1 }

inductive CacheReachable (pool : NasPool) : CacheState → CacheState → Prop where
  | refl (s : CacheState) : CacheReachable pool s s
  | step {s₁ s₂ s₃ : CacheState} {d : Digest} :
      CacheReachable pool s₁ s₂ →
      CacheStep pool s₂ d s₃ →
      CacheReachable pool s₁ s₃

def CacheValid (pool : NasPool) (sha256 : Bytes → Digest) (s : CacheState) : Prop :=
  totalCachedBytes s.entries ≤ s.capacity ∧
  nodupDigests s.entries ∧
  ∀ e ∈ s.entries, pool e.digest = some e.blob ∧ sha256 e.blob.data = e.digest

theorem CacheStep_preserves_valid (pool : NasPool) (sha256 : Bytes → Digest)
    (h_pool_sha : ∀ d b, pool d = some b → sha256 b.data = d)
    {s s' : CacheState} {d : Digest}
    (hval : CacheValid pool sha256 s) (hstep : CacheStep pool s d s') :
    CacheValid pool sha256 s' ∧ s'.capacity = s.capacity ∧ s.smbBytesRead ≤ s'.smbBytesRead := by
  rcases hval with ⟨ih_cap, ih_nodup, ih_coh⟩
  cases hstep with
  | fetchHit entry hfind =>
    have ⟨hmem, _⟩ := find_digest_mem hfind
    refine ⟨⟨?_, nodupDigests_promoteEntry entry _ ih_nodup, ?_⟩, rfl, Nat.le_refl _⟩
    · unfold promoteEntry
      rw [totalCachedBytes_append]
      have hsum := totalCachedBytes_filter_add_eq entry _ hmem ih_nodup
      unfold totalCachedBytes at ih_cap hsum ⊢
      simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil,
        Nat.add_zero] at hsum ⊢
      omega
    · intro e he
      unfold promoteEntry at he
      rw [List.mem_append, List.mem_filter, List.mem_singleton] at he
      rcases he with ⟨he_mem, _⟩ | rfl
      · exact ih_coh e he_mem
      · exact ih_coh e hmem
  | fetchMiss b hnone hpool hle =>
    refine ⟨⟨?_, ?_, ?_⟩, rfl, Nat.le_add_right _ _⟩
    · rw [totalCachedBytes_append]
      have hev := totalCachedBytes_evictToFit_le (s.capacity - b.size) s.entries
      simp only [totalCachedBytes, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil,
        Nat.add_zero] at hev ⊢
      omega
    · unfold nodupDigests
      rw [List.map_append, List.nodup_append]
      refine ⟨nodupDigests_evictToFit _ _ ih_nodup, ?_, ?_⟩
      · simp only [List.map_cons, List.map_nil, List.nodup_cons, List.not_mem_nil,
          not_false_eq_true, List.nodup_nil, and_self]
      intro d₁ hd₁ d₂ hd₂ heq
      simp only [List.map_cons, List.map_nil, List.mem_singleton] at hd₂
      subst hd₂
      rw [List.mem_map] at hd₁
      obtain ⟨x, hx, hxd⟩ := hd₁
      have hx_orig := mem_evictToFit _ _ x hx
      have hnot := find_digest_none_not_mem hnone
      exact hnot ((hxd.trans heq) ▸ List.mem_map.mpr ⟨x, hx_orig, rfl⟩)
    · intro e he
      rw [List.mem_append, List.mem_singleton] at he
      cases he with
      | inl he_ev => exact ih_coh e (mem_evictToFit _ _ e he_ev)
      | inr he_new =>
        subst he_new
        exact ⟨hpool, h_pool_sha _ b hpool⟩

/--
  Theorem 1 (`lru_cache_capacity_and_coherence`):
  Across ANY reachable trace of cache fetches from a valid initial cache state:
  (a) Total cached bytes NEVER exceed `capacity`.
  (b) Cache digests have no duplicates (`nodupDigests`).
  (c) Every entry in the NVMe cache equals the exact immutable blob in the NAS pool
      with matching SHA-256 digest (zero stale-cache coherence bugs).
-/
theorem lru_cache_capacity_and_coherence
    (pool : NasPool) (sha256 : Bytes → Digest)
    (h_pool_sha : ∀ d b, pool d = some b → sha256 b.data = d)
    (s₀ s : CacheState)
    (h_init : CacheValid pool sha256 s₀)
    (h_reach : CacheReachable pool s₀ s) :
    CacheValid pool sha256 s := by
  induction h_reach with
  | refl => exact h_init
  | step _ hstep ih => exact (CacheStep_preserves_valid pool sha256 h_pool_sha ih hstep).1

/-! ## 2. Wave SMB Amplification Bound (`O(1)` NAS reads across `N` hosts) -/

def blobSize (pool : NasPool) (d : Digest) : Nat :=
  match pool d with
  | some b => b.size
  | none => 0

def dedupDigests : List Digest → List Digest
  | [] => []
  | d :: ds =>
    let rest := dedupDigests ds
    if d ∈ rest then rest else d :: rest

theorem mem_dedupDigests (ds : List Digest) :
    ∀ d, d ∈ dedupDigests ds ↔ d ∈ ds := by
  induction ds with
  | nil => intro d; simp [dedupDigests]
  | cons d ds ih =>
    intro x
    unfold dedupDigests
    by_cases hd : d ∈ dedupDigests ds
    · simp only [hd, ↓reduceIte, ih, List.mem_cons]
      have hd' := (ih d).mp hd
      constructor
      · intro hx; exact Or.inr hx
      · intro hx; rcases hx with rfl | hx <;> assumption
    · simp only [hd, ↓reduceIte, List.mem_cons, ih]

theorem nodup_dedupDigests (ds : List Digest) : (dedupDigests ds).Nodup := by
  induction ds with
  | nil => simp [dedupDigests]
  | cons d ds ih =>
    unfold dedupDigests
    by_cases hd : d ∈ dedupDigests ds
    · simp [hd, ih]
    · simp [hd, ih]

def totalUniqueSize (pool : NasPool) (ds : List Digest) : Nat :=
  ((dedupDigests ds).map (blobSize pool)).sum

def missingWaveBytes (pool : NasPool) (uniqueB : List Digest) (entries : List CacheEntry) : Nat :=
  ((uniqueB.filter (fun d => !entries.any (fun e => e.digest == d))).map (blobSize pool)).sum

theorem sum_filter_split_mem {α : Type} [DecidableEq α] (xs : List α)
    (hnodup : xs.Nodup) (p : α → Bool) (f : α → Nat) (d : α)
    (hd : d ∈ xs) (hpd : p d = true) :
    ((xs.filter p).map f).sum =
      f d + ((xs.filter (fun x => p x && x != d)).map f).sum := by
  induction xs with
  | nil => cases hd
  | cons x xs ih =>
    simp only [List.nodup_cons] at hnodup
    simp only [List.filter_cons]
    cases hd with
    | head =>
      simp only [hpd, Bool.true_and, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
        List.map_cons, List.sum_cons]
      have h_eq : xs.filter (fun y => p y && y != d) = xs.filter p := by
        apply List.filter_congr
        intro y hy
        have hne : y ≠ d := fun heq => hnodup.1 (heq ▸ hy)
        simp [bne_iff_ne.mpr hne]
      rw [h_eq]
    | tail _ hdt =>
      have hxd : x ≠ d := fun heq => hnodup.1 (heq ▸ hdt)
      have hbne : (x != d) = true := bne_iff_ne.mpr hxd
      have ih' := ih hnodup.2 hdt
      by_cases hpx : p x = true
      · simp only [hpx, hbne, Bool.and_true, ↓reduceIte, List.map_cons, List.sum_cons]
        omega
      · have hpxf : p x = false := Bool.eq_false_iff.mpr hpx
        simp only [hpxf, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
        exact ih'

theorem missingWaveBytes_cons_fresh (pool : NasPool) (uniqueB : List Digest)
    (hnodup : uniqueB.Nodup) (e : CacheEntry) (rest : List CacheEntry)
    (he_in : e.digest ∈ uniqueB)
    (he_fresh : e.digest ∉ rest.map (·.digest))
    (he_pool : pool e.digest = some e.blob) :
    missingWaveBytes pool uniqueB rest =
      e.blob.size + missingWaveBytes pool uniqueB (e :: rest) := by
  unfold missingWaveBytes
  have hp : (!rest.any (fun x => x.digest == e.digest)) = true := by
    cases hany : rest.any (fun x => x.digest == e.digest)
    · rfl
    · rw [List.any_eq_true] at hany
      obtain ⟨x, hx, hxd⟩ := hany
      exact absurd ((beq_iff_eq.mp hxd) ▸ List.mem_map.mpr ⟨x, hx, rfl⟩) he_fresh
  have hsplit := sum_filter_split_mem uniqueB hnodup
    (fun d => !rest.any (fun x => x.digest == d)) (blobSize pool) e.digest he_in hp
  have hcongr : uniqueB.filter (fun d => !rest.any (fun x => x.digest == d) && d != e.digest) =
      uniqueB.filter (fun d => !(e :: rest).any (fun x => x.digest == d)) := by
    apply List.filter_congr
    intro d _
    simp only [List.any_cons, Bool.not_or]
    by_cases hde : e.digest = d
    · subst hde; simp
    · have h1 : (e.digest == d) = false := beq_false_of_ne hde
      have h2 : (d != e.digest) = true := bne_iff_ne.mpr (Ne.symm hde)
      simp [h1, h2, Bool.and_comm]
  rw [hcongr] at hsplit
  have hsz : blobSize pool e.digest = e.blob.size := by simp [blobSize, he_pool]
  rw [hsz] at hsplit
  exact hsplit

theorem totalCachedBytes_plus_missing_eq (pool : NasPool) (uniqueB : List Digest)
    (hnodupB : uniqueB.Nodup) (inB : List CacheEntry)
    (hnodup : nodupDigests inB)
    (hcoh : ∀ e ∈ inB, pool e.digest = some e.blob)
    (hsub : ∀ e ∈ inB, e.digest ∈ uniqueB) :
    totalCachedBytes inB + missingWaveBytes pool uniqueB inB =
      (uniqueB.map (blobSize pool)).sum := by
  induction inB with
  | nil =>
    have hft : uniqueB.filter (fun _ => true) = uniqueB := List.filter_eq_self.mpr (fun _ _ => rfl)
    simp [totalCachedBytes, missingWaveBytes, hft]
  | cons e rest ih =>
    unfold nodupDigests at hnodup
    simp only [List.map_cons, List.nodup_cons] at hnodup
    have ih' := ih hnodup.2 (fun x hx => hcoh x (List.mem_cons_of_mem e hx))
      (fun x hx => hsub x (List.mem_cons_of_mem e hx))
    have hcons := missingWaveBytes_cons_fresh pool uniqueB hnodupB e rest
      (hsub e List.mem_cons_self) hnodup.1 (hcoh e List.mem_cons_self)
    simp only [totalCachedBytes, List.map_cons, List.sum_cons] at ih' ⊢
    omega

/-- Invariant: `nonB` (older unrelated entries) precede `inB` (entries belonging to `B`). -/
def WaveOrdered (B : List Digest) (entries : List CacheEntry) : Prop :=
  ∃ nonB inB : List CacheEntry,
    entries = nonB ++ inB ∧
    (∀ e ∈ nonB, e.digest ∉ B) ∧
    (∀ e ∈ inB, e.digest ∈ B)

theorem evictToFit_preserves_waveOrdered (limit : Nat)
    (nonB inB : List CacheEntry)
    (hinB_le : totalCachedBytes inB ≤ limit) :
    ∃ nonB', nonB' ⊆ nonB ∧ evictToFit limit (nonB ++ inB) = nonB' ++ inB := by
  induction nonB with
  | nil =>
    refine ⟨[], List.nil_subset _, ?_⟩
    simp only [List.nil_append]
    cases inB with
    | nil => simp [evictToFit]
    | cons x xs =>
      unfold evictToFit
      simp [hinB_le]
  | cons x xs ih =>
    simp only [List.cons_append]
    unfold evictToFit
    by_cases hle : totalCachedBytes (x :: (xs ++ inB)) ≤ limit
    · refine ⟨x :: xs, List.Subset.refl _, ?_⟩
      simp [hle]
    · obtain ⟨nonB', hsub, heq⟩ := ih
      refine ⟨nonB', List.Subset.trans hsub (List.subset_cons_self _ _), ?_⟩
      simp [hle, heq]

theorem missingWaveBytes_waveOrdered_eq (pool : NasPool) (B : List Digest)
    (nonB inB : List CacheEntry)
    (hnonB : ∀ e ∈ nonB, e.digest ∉ B) :
    missingWaveBytes pool (dedupDigests B) (nonB ++ inB) =
      missingWaveBytes pool (dedupDigests B) inB := by
  unfold missingWaveBytes
  congr 2
  apply List.filter_congr
  intro d hd
  have hdB : d ∈ B := (mem_dedupDigests B d).mp hd
  simp only [List.any_append]
  have hnone : nonB.any (fun e => e.digest == d) = false := by
    cases hany : nonB.any (fun e => e.digest == d)
    · rfl
    · rw [List.any_eq_true] at hany
      obtain ⟨e, he, hde⟩ := hany
      have heq : e.digest = d := beq_iff_eq.mp hde
      exact absurd (heq ▸ hdB) (hnonB e he)
  simp [hnone]

theorem missingWaveBytes_promote_eq (pool : NasPool) (B : List Digest)
    (entries : List CacheEntry) (entry : CacheEntry)
    (hmem : entry ∈ entries) :
    missingWaveBytes pool (dedupDigests B) (promoteEntry entry entries) =
      missingWaveBytes pool (dedupDigests B) entries := by
  unfold missingWaveBytes promoteEntry
  congr 2
  apply List.filter_congr
  intro d _
  congr 1
  rw [List.any_append]
  cases hany : entries.any (fun e => e.digest == d)
  · have h1 : (entries.filter (fun x => x.digest != entry.digest)).any (fun e => e.digest == d) = false := by
      cases hany2 : (entries.filter (fun x => x.digest != entry.digest)).any (fun e => e.digest == d)
      · rfl
      · rw [List.any_eq_true] at hany2
        obtain ⟨x, hx, hxd⟩ := hany2
        rw [List.mem_filter] at hx
        have : entries.any (fun e => e.digest == d) = true := List.any_eq_true.mpr ⟨x, hx.1, hxd⟩
        rw [this] at hany; contradiction
    have h2 : ([entry].any (fun e => e.digest == d)) = false := by
      cases hany3 : [entry].any (fun e => e.digest == d)
      · rfl
      · rw [List.any_eq_true] at hany3
        obtain ⟨x, hx, hxd⟩ := hany3
        simp only [List.mem_singleton] at hx
        rw [hx] at hxd
        have : entries.any (fun e => e.digest == d) = true := List.any_eq_true.mpr ⟨entry, hmem, hxd⟩
        rw [this] at hany; contradiction
    simp [h1, h2]
  · rw [List.any_eq_true] at hany
    obtain ⟨x, hx, hxd⟩ := hany
    by_cases hxe : x.digest = entry.digest
    · have h2 : ([entry].any (fun e => e.digest == d)) = true := by
        rw [List.any_eq_true]
        refine ⟨entry, List.mem_singleton.mpr rfl, ?_⟩
        simpa [← hxe] using hxd
      simp [h2]
    · have h1 : (entries.filter (fun y => y.digest != entry.digest)).any (fun e => e.digest == d) = true := by
        rw [List.any_eq_true]
        refine ⟨x, List.mem_filter.mpr ⟨hx, bne_iff_ne.mpr hxe⟩, hxd⟩
      simp [h1]

theorem nodupDigests_append_right {a b : List CacheEntry}
    (h : nodupDigests (a ++ b)) : nodupDigests b := by
  unfold nodupDigests at h ⊢
  rw [List.map_append] at h
  exact (List.nodup_append.mp h).2.1

/-- Reachability restricted to fetching digests from wave batch `B`. -/
inductive WaveReachable (pool : NasPool) (B : List Digest) : CacheState → CacheState → Prop where
  | refl (s : CacheState) : WaveReachable pool B s s
  | step {s₁ s₂ s₃ : CacheState} {d : Digest} :
      WaveReachable pool B s₁ s₂ →
      d ∈ B →
      CacheStep pool s₂ d s₃ →
      WaveReachable pool B s₁ s₃

/--
  Theorem 2 (`wave_smb_amplification_bound`):
  For ANY wave of requests drawn from a shared patch set `B` with `totalUniqueSize pool B ≤ cap`
  (representing `N` hosts each fetching `B` — i.e., `N * B.length` total requests):
  (a) Starting from an empty cache (or any `WaveOrdered B` cache, e.g., previous-wave entries),
      total NAS SMB bytes read across ALL `N` hosts is **`≤ s₀.smbBytesRead + totalUniqueSize pool B`**
      (strictly `O(1)` in `N`, proving `1/N` SMB reduction vs naive `N * totalSize B`).
  (b) If all blobs in `B` are already warm in cache (`missingWaveBytes = 0`), **0** additional SMB
      bytes are read (`s.smbBytesRead = s₀.smbBytesRead`).
-/
theorem sum_filter_le {α : Type} (xs : List α) (p : α → Bool) (f : α → Nat) :
    ((xs.filter p).map f).sum ≤ (xs.map f).sum := by
  induction xs with
  | nil => simp
  | cons x xs ih =>
    simp only [List.filter_cons, List.map_cons, List.sum_cons]
    cases p x <;> simp <;> omega

theorem missingWaveBytes_append_singleton_comm (pool : NasPool) (B : List Digest)
    (inB : List CacheEntry) (entry : CacheEntry) :
    missingWaveBytes pool (dedupDigests B) (inB ++ [entry]) =
      missingWaveBytes pool (dedupDigests B) (entry :: inB) := by
  unfold missingWaveBytes
  congr 2
  apply List.filter_congr
  intro x _
  simp [List.any_append, Bool.or_comm]

theorem wave_miss_inB_le (pool : NasPool) (sha256 : Bytes → Digest)
    (B : List Digest) (s : CacheState) (d : Digest) (b : Blob)
    (nonB inB : List CacheEntry)
    (ih_val : CacheValid pool sha256 s)
    (h_B_fits : totalUniqueSize pool B ≤ s.capacity)
    (heq : s.entries = nonB ++ inB)
    (hinB : ∀ e ∈ inB, e.digest ∈ B)
    (hdB : d ∈ B)
    (hnone : s.entries.find? (fun x => x.digest == d) = none)
    (hpool : pool d = some b) :
    d ∈ dedupDigests B ∧
    d ∉ inB.map (·.digest) ∧
    totalCachedBytes inB ≤ s.capacity - b.size ∧
    missingWaveBytes pool (dedupDigests B) inB =
      b.size + missingWaveBytes pool (dedupDigests B) ({ digest := d, blob := b } :: inB) := by
  have hd_uniq : d ∈ dedupDigests B := (mem_dedupDigests B d).mpr hdB
  have hd_not_in : d ∉ inB.map (·.digest) := by
    have hnot := find_digest_none_not_mem hnone
    intro hm
    apply hnot
    rw [heq, List.map_append, List.mem_append]
    exact Or.inr hm
  have hnodup_inB : nodupDigests inB := by
    have hnd := ih_val.2.1
    unfold nodupDigests at hnd
    rw [heq] at hnd
    exact nodupDigests_append_right hnd
  have hcoh_inB : ∀ e ∈ inB, pool e.digest = some e.blob := by
    intro e he
    have hmem : e ∈ nonB ++ inB := List.mem_append_right nonB he
    rw [← heq] at hmem
    exact (ih_val.2.2 e hmem).1
  have hsub_inB : ∀ e ∈ inB, e.digest ∈ dedupDigests B :=
    fun e he => (mem_dedupDigests B e.digest).mpr (hinB e he)
  have hsum := totalCachedBytes_plus_missing_eq pool (dedupDigests B)
    (nodup_dedupDigests B) inB hnodup_inB hcoh_inB hsub_inB
  have hmiss_eq := missingWaveBytes_cons_fresh pool (dedupDigests B) (nodup_dedupDigests B)
    { digest := d, blob := b } inB hd_uniq hd_not_in hpool
  have hinB_le : totalCachedBytes inB ≤ s.capacity - b.size := by
    unfold totalUniqueSize at h_B_fits
    dsimp only at hmiss_eq
    omega
  exact ⟨hd_uniq, hd_not_in, hinB_le, hmiss_eq⟩

theorem waveStep_preserves_inv
    (pool : NasPool) (sha256 : Bytes → Digest)
    (h_pool_sha : ∀ d b, pool d = some b → sha256 b.data = d)
    (B : List Digest) (cap₀ smb₀ miss₀ : Nat)
    (h_B_fits : totalUniqueSize pool B ≤ cap₀)
    (s s' : CacheState) (d_req : Digest)
    (ih_val : CacheValid pool sha256 s)
    (ih_ord : WaveOrdered B s.entries)
    (ih_cap : s.capacity = cap₀)
    (ih_mono : smb₀ ≤ s.smbBytesRead)
    (ih_pot : s.smbBytesRead + missingWaveBytes pool (dedupDigests B) s.entries ≤ smb₀ + miss₀)
    (hdB : d_req ∈ B)
    (hstep : CacheStep pool s d_req s') :
    CacheValid pool sha256 s' ∧ WaveOrdered B s'.entries ∧
    s'.capacity = cap₀ ∧ smb₀ ≤ s'.smbBytesRead ∧
    s'.smbBytesRead + missingWaveBytes pool (dedupDigests B) s'.entries ≤ smb₀ + miss₀ := by
  have hstep_res := CacheStep_preserves_valid pool sha256 h_pool_sha ih_val hstep
  refine ⟨hstep_res.1, ?_, hstep_res.2.1.trans ih_cap, Nat.le_trans ih_mono hstep_res.2.2, ?_⟩
  · obtain ⟨nonB, inB, heq, hnonB, hinB⟩ := ih_ord
    cases hstep with
    | fetchHit entry hfind =>
      have ⟨hmem, hdig⟩ := find_digest_mem hfind
      have hnonB_filt : nonB.filter (fun x => x.digest != entry.digest) = nonB := by
        rw [List.filter_eq_self]
        intro x hx
        have hne : x.digest ≠ entry.digest := fun h => hnonB x hx (h ▸ hdig ▸ hdB)
        exact bne_iff_ne.mpr hne
      unfold promoteEntry
      rw [heq, List.filter_append, List.append_assoc, hnonB_filt]
      refine ⟨nonB, inB.filter (fun x => x.digest != entry.digest) ++ [entry], rfl, hnonB, ?_⟩
      intro e he
      rw [List.mem_append, List.mem_filter, List.mem_singleton] at he
      rcases he with ⟨he_in, _⟩ | rfl
      · exact hinB e he_in
      · exact hdig ▸ hdB
    | fetchMiss b hnone hpool hle =>
      have hB_cur : totalUniqueSize pool B ≤ s.capacity := by rw [ih_cap]; exact h_B_fits
      obtain ⟨_, _, hinB_le, _⟩ := wave_miss_inB_le pool sha256 B s d_req b nonB inB
        ih_val hB_cur heq hinB hdB hnone hpool
      rw [heq]
      obtain ⟨nonB', hsub_nonB, hev⟩ := evictToFit_preserves_waveOrdered (s.capacity - b.size) nonB inB hinB_le
      rw [hev, List.append_assoc]
      refine ⟨nonB', inB ++ [{ digest := d_req, blob := b }], rfl,
        fun e he => hnonB e (hsub_nonB he), fun e he => ?_⟩
      rw [List.mem_append, List.mem_singleton] at he
      cases he with
      | inl h1 => exact hinB e h1
      | inr h2 => subst h2; exact hdB
  · cases hstep with
    | fetchHit entry hfind =>
      have ⟨hmem, _⟩ := find_digest_mem hfind
      dsimp
      rw [missingWaveBytes_promote_eq pool B _ entry hmem]
      exact ih_pot
    | fetchMiss b hnone hpool hle =>
      obtain ⟨nonB, inB, heq, hnonB, hinB⟩ := ih_ord
      have hB_cur : totalUniqueSize pool B ≤ s.capacity := by rw [ih_cap]; exact h_B_fits
      obtain ⟨_, _, hinB_le, hmiss_eq⟩ := wave_miss_inB_le pool sha256 B s d_req b nonB inB
        ih_val hB_cur heq hinB hdB hnone hpool
      obtain ⟨nonB', hsub_nonB, hev⟩ := evictToFit_preserves_waveOrdered (s.capacity - b.size) nonB inB hinB_le
      have hmw := missingWaveBytes_waveOrdered_eq pool B nonB'
        (inB ++ [{ digest := d_req, blob := b }])
        (fun e he => hnonB e (hsub_nonB he))
      dsimp
      rw [heq, hev, List.append_assoc, hmw]
      rw [missingWaveBytes_append_singleton_comm]
      have hprev_miss : missingWaveBytes pool (dedupDigests B) s.entries =
          missingWaveBytes pool (dedupDigests B) inB := by
        rw [heq]
        exact missingWaveBytes_waveOrdered_eq pool B nonB inB hnonB
      omega

theorem wave_smb_amplification_bound
    (pool : NasPool) (sha256 : Bytes → Digest)
    (h_pool_sha : ∀ d b, pool d = some b → sha256 b.data = d)
    (B : List Digest) (s₀ s : CacheState)
    (h_init_valid : CacheValid pool sha256 s₀)
    (h_B_fits : totalUniqueSize pool B ≤ s₀.capacity)
    (h_wave_ord : WaveOrdered B s₀.entries)
    (h_wave_reqs : WaveReachable pool B s₀ s) :
    s₀.smbBytesRead ≤ s.smbBytesRead ∧
    s.smbBytesRead + missingWaveBytes pool (dedupDigests B) s.entries ≤
      s₀.smbBytesRead + missingWaveBytes pool (dedupDigests B) s₀.entries ∧
    s.smbBytesRead ≤ s₀.smbBytesRead + totalUniqueSize pool B ∧
    (missingWaveBytes pool (dedupDigests B) s₀.entries = 0 → s.smbBytesRead = s₀.smbBytesRead) := by
  have h_inv : CacheValid pool sha256 s ∧ WaveOrdered B s.entries ∧
      s.capacity = s₀.capacity ∧ s₀.smbBytesRead ≤ s.smbBytesRead ∧
      s.smbBytesRead + missingWaveBytes pool (dedupDigests B) s.entries ≤
        s₀.smbBytesRead + missingWaveBytes pool (dedupDigests B) s₀.entries := by
    induction h_wave_reqs with
    | refl => exact ⟨h_init_valid, h_wave_ord, rfl, Nat.le_refl _, Nat.le_refl _⟩
    | step _ hdB hstep ih =>
      exact waveStep_preserves_inv pool sha256 h_pool_sha B s₀.capacity s₀.smbBytesRead
        (missingWaveBytes pool (dedupDigests B) s₀.entries) h_B_fits _ _ _
        ih.1 ih.2.1 ih.2.2.1 ih.2.2.2.1 ih.2.2.2.2 hdB hstep
  rcases h_inv with ⟨_, _, _, hmono, hpot⟩
  have hmiss_le : missingWaveBytes pool (dedupDigests B) s₀.entries ≤ totalUniqueSize pool B := by
    unfold missingWaveBytes totalUniqueSize
    exact sum_filter_le (dedupDigests B) _ _
  refine ⟨hmono, hpot, by omega, fun hz => by omega⟩

/-! ## 3. Fixed-Buffer Zero-Copy Streamer (`≤ C * K` Heap Independent of File Size) -/

structure ActiveStream where
  digest : Digest
  totalSize : Nat
  bytesSent : Nat
  deriving DecidableEq, Repr

structure StreamerState where
  maxConcurrent : Nat
  chunkBytes : Nat
  active : List ActiveStream
  deriving DecidableEq, Repr

def streamerBufferBytes (s : StreamerState) : Nat :=
  s.active.length * s.chunkBytes

inductive StreamStep : StreamerState → StreamerState → Prop where
  | openStream (s : StreamerState) (d : Digest) (totalSz : Nat) :
      s.active.length < s.maxConcurrent →
      StreamStep s { s with active := { digest := d, totalSize := totalSz, bytesSent := 0 } :: s.active }
  | advanceChunk (s : StreamerState) :
      StreamStep s
        { s with
          active := s.active.map (fun st =>
            { st with bytesSent := min st.totalSize (st.bytesSent + s.chunkBytes) }) }
  | closeCompleted (s : StreamerState) :
      StreamStep s { s with active := s.active.filter (fun st => st.bytesSent < st.totalSize) }

inductive StreamReachable : StreamerState → StreamerState → Prop where
  | refl (s : StreamerState) : StreamReachable s s
  | step {s₁ s₂ s₃ : StreamerState} :
      StreamReachable s₁ s₂ →
      StreamStep s₂ s₃ →
      StreamReachable s₁ s₃

/--
  Theorem 3 (`streaming_heap_independent_of_file_size`):
  Across ANY sequence of stream opens (for arbitrary blob sizes: 57 KiB, 49.3 MiB,
  2.95 GiB, etc.), chunk transmissions, and closes, active stream count never exceeds `C`
  and total allocated streaming buffer memory is bounded by `C * K`, independent of
  every `totalSize`.
-/
theorem streaming_heap_independent_of_file_size
    (s₀ s : StreamerState)
    (h_init : s₀.active.length ≤ s₀.maxConcurrent)
    (h_reach : StreamReachable s₀ s) :
    s.active.length ≤ s₀.maxConcurrent ∧
    s.maxConcurrent = s₀.maxConcurrent ∧
    s.chunkBytes = s₀.chunkBytes ∧
    streamerBufferBytes s ≤ s₀.maxConcurrent * s₀.chunkBytes := by
  have h_inv : s.active.length ≤ s₀.maxConcurrent ∧
      s.maxConcurrent = s₀.maxConcurrent ∧ s.chunkBytes = s₀.chunkBytes := by
    induction h_reach with
    | refl => exact ⟨h_init, rfl, rfl⟩
    | step _ hstep ih =>
      rcases ih with ⟨ih_len, ih_max, ih_chunk⟩
      cases hstep with
      | openStream d sz hlt =>
        refine ⟨by simp [List.length_cons]; omega, ih_max, ih_chunk⟩
      | advanceChunk =>
        refine ⟨by simp [List.length_map, ih_len], ih_max, ih_chunk⟩
      | closeCompleted =>
        refine ⟨Nat.le_trans (List.length_filter_le _ _) ih_len, ih_max, ih_chunk⟩
  rcases h_inv with ⟨hlen, hmax, hchunk⟩
  refine ⟨hlen, hmax, hchunk, ?_⟩
  unfold streamerBufferBytes
  rw [hchunk]
  exact Nat.mul_le_mul_right s₀.chunkBytes hlen

/-! ## 4. Token-Bucket Bandwidth Shaper (`emitted ≤ init + rate * elapsed`) -/

structure TokenBucket where
  rate : Nat
  burst : Nat
  tokens : Nat
  emitted : Nat
  elapsed : Nat
  deriving DecidableEq, Repr

inductive BucketAction where
  | refill (dt : Nat)
  | emit (bytes : Nat)
  deriving DecidableEq, Repr

inductive BucketStep : TokenBucket → BucketAction → TokenBucket → Prop where
  | refill (s : TokenBucket) (dt : Nat) :
      BucketStep s (.refill dt)
        { s with
          tokens := min s.burst (s.tokens + s.rate * dt)
          elapsed := s.elapsed + dt }
  | emit (s : TokenBucket) (bytes : Nat) :
      bytes ≤ s.tokens →
      BucketStep s (.emit bytes)
        { s with
          tokens := s.tokens - bytes
          emitted := s.emitted + bytes }

inductive BucketReachable : TokenBucket → TokenBucket → Prop where
  | refl (s : TokenBucket) : BucketReachable s s
  | step {s₁ s₂ s₃ : TokenBucket} {act : BucketAction} :
      BucketReachable s₁ s₂ →
      BucketStep s₂ act s₃ →
      BucketReachable s₁ s₃

/--
  Theorem 4 (`token_bucket_egress_bound`):
  Across ANY reachable sequence of time advances (`refill dt`) and egress transmissions
  (`emit bytes`), tokens never exceed `burst` and cumulative emitted bytes satisfy
  `s.emitted ≤ s₀.tokens + s₀.rate * s.elapsed`.
-/
theorem bucketStep_preserves_inv (rate₀ burst₀ tok₀ : Nat) (s s' : TokenBucket)
    (act : BucketAction)
    (ih_rate : s.rate = rate₀) (ih_burst : s.burst = burst₀)
    (ih_tok : s.tokens ≤ burst₀)
    (ih_bound : s.tokens + s.emitted ≤ tok₀ + rate₀ * s.elapsed)
    (hstep : BucketStep s act s') :
    s'.rate = rate₀ ∧ s'.burst = burst₀ ∧ s'.tokens ≤ burst₀ ∧
    s'.tokens + s'.emitted ≤ tok₀ + rate₀ * s'.elapsed := by
  cases hstep with
  | refill dt =>
    refine ⟨ih_rate, ih_burst, ?_, ?_⟩
    · dsimp; rw [ih_burst]; exact Nat.min_le_left _ _
    · dsimp
      have hmin : min s.burst (s.tokens + s.rate * dt) ≤ s.tokens + s.rate * dt :=
        Nat.min_le_right _ _
      rw [ih_rate] at hmin ⊢
      rw [Nat.mul_add]
      omega
  | emit bytes hle =>
    refine ⟨ih_rate, ih_burst, ?_, ?_⟩
    · dsimp; omega
    · dsimp; omega

theorem token_bucket_egress_bound
    (s₀ s : TokenBucket)
    (h_init_burst : s₀.tokens ≤ s₀.burst)
    (h_init_emitted : s₀.emitted = 0)
    (h_init_elapsed : s₀.elapsed = 0)
    (h_reach : BucketReachable s₀ s) :
    s.tokens ≤ s₀.burst ∧
    s.tokens + s.emitted ≤ s₀.tokens + s₀.rate * s.elapsed ∧
    s.emitted ≤ s₀.tokens + s₀.rate * s.elapsed := by
  have h_inv : s.rate = s₀.rate ∧ s.burst = s₀.burst ∧ s.tokens ≤ s₀.burst ∧
      s.tokens + s.emitted ≤ s₀.tokens + s₀.rate * s.elapsed := by
    induction h_reach with
    | refl =>
      refine ⟨rfl, rfl, h_init_burst, ?_⟩
      simp [h_init_emitted, h_init_elapsed]
    | step _ hstep ih =>
      exact bucketStep_preserves_inv s₀.rate s₀.burst s₀.tokens _ _ _
        ih.1 ih.2.1 ih.2.2.1 ih.2.2.2 hstep
  rcases h_inv with ⟨_, _, htok, hbound⟩
  exact ⟨htok, hbound, by omega⟩

/-! ## 5. SHA-256 Hash-Chained Audit Log (`audit.rs` Tamper Detection) -/

structure AuditPayload where
  seq : Nat
  timestamp : Nat
  actor : String
  action : String
  target : String
  status : String
  detail : String
  deriving DecidableEq, Repr

structure AuditEntry where
  payload : AuditPayload
  prevHash : Digest
  entryHash : Digest
  deriving DecidableEq, Repr

def encodeAuditMaterial (prev : Digest) (p : AuditPayload) : Bytes :=
  encodeStr prev.hex ++
  encodeNat p.seq ++
  encodeNat p.timestamp ++
  encodeStr p.actor ++
  encodeStr p.action ++
  encodeStr p.target ++
  encodeStr p.status ++
  encodeStr p.detail

theorem encodeAuditMaterial_inj (prev₁ prev₂ : Digest) (p₁ p₂ : AuditPayload)
    (h : encodeAuditMaterial prev₁ p₁ = encodeAuditMaterial prev₂ p₂) :
    prev₁ = prev₂ ∧ p₁ = p₂ := by
  unfold encodeAuditMaterial at h
  simp only [List.append_assoc] at h
  obtain ⟨hprev, r1⟩ := encodeStr_append_inj prev₁.hex prev₂.hex _ _ h
  obtain ⟨hseq, r2⟩ := encodeNat_append_inj p₁.seq p₂.seq _ _ r1
  obtain ⟨hts, r3⟩ := encodeNat_append_inj p₁.timestamp p₂.timestamp _ _ r2
  obtain ⟨hact, r4⟩ := encodeStr_append_inj p₁.actor p₂.actor _ _ r3
  obtain ⟨ha, r5⟩ := encodeStr_append_inj p₁.action p₂.action _ _ r4
  obtain ⟨htgt, r6⟩ := encodeStr_append_inj p₁.target p₂.target _ _ r5
  obtain ⟨hst, r7⟩ := encodeStr_append_inj p₁.status p₂.status _ _ r6
  obtain ⟨hdet, _⟩ := encodeStr_append_inj p₁.detail p₂.detail [] [] (by simpa using r7)
  rcases prev₁ with ⟨ph1⟩; rcases prev₂ with ⟨ph2⟩
  rcases p₁ with ⟨s1, t1, ac1, a1, tg1, st1, d1⟩
  rcases p₂ with ⟨s2, t2, ac2, a2, tg2, st2, d2⟩
  simp only at hprev hseq hts hact ha htgt hst hdet
  subst hprev; subst hseq; subst hts; subst hact; subst ha; subst htgt; subst hst; subst hdet
  exact ⟨rfl, rfl⟩

def computeEntryHash (h : Bytes → Digest) (prev : Digest) (p : AuditPayload) : Digest :=
  h (encodeAuditMaterial prev p)

def verifyChainFrom (h : Bytes → Digest) (expectedPrev : Digest) : List AuditEntry → Bool
  | [] => true
  | e :: es =>
    (e.prevHash == expectedPrev) &&
    (e.entryHash == computeEntryHash h expectedPrev e.payload) &&
    verifyChainFrom h e.entryHash es

def chainHeadFrom (init : Digest) : List AuditEntry → Digest
  | [] => init
  | e :: es => chainHeadFrom e.entryHash es

def NoPreimage (h : Bytes → Digest) (target : Digest) : Prop :=
  ∀ b : Bytes, h b ≠ target

theorem verifyChainFrom_append (h : Bytes → Digest) (init : Digest)
    (initEs : List AuditEntry) (last : AuditEntry) :
    verifyChainFrom h init (initEs ++ [last]) = true ↔
      verifyChainFrom h init initEs = true ∧
      last.prevHash = chainHeadFrom init initEs ∧
      last.entryHash = computeEntryHash h last.prevHash last.payload := by
  induction initEs generalizing init with
  | nil =>
    simp only [List.nil_append, verifyChainFrom, chainHeadFrom, Bool.and_eq_true, beq_iff_eq,
      and_true, true_and]
    constructor
    · rintro ⟨h1, h2⟩
      exact ⟨h1, by rw [h1]; exact h2⟩
    · rintro ⟨h1, h2⟩
      exact ⟨h1, by rw [← h1]; exact h2⟩
  | cons e es ih =>
    simp only [List.cons_append, verifyChainFrom, chainHeadFrom, Bool.and_eq_true]
    rw [ih e.entryHash]
    constructor
    · rintro ⟨⟨h1, h2⟩, h3, h4, h5⟩
      exact ⟨⟨⟨h1, h2⟩, h3⟩, h4, h5⟩
    · rintro ⟨⟨⟨h1, h2⟩, h3⟩, h4, h5⟩
      exact ⟨⟨h1, h2⟩, h3, h4, h5⟩

theorem chainHeadFrom_append (init : Digest) (initEs : List AuditEntry) (last : AuditEntry) :
    chainHeadFrom init (initEs ++ [last]) = last.entryHash := by
  induction initEs generalizing init with
  | nil => rfl
  | cons e es ih =>
    simp only [List.cons_append, chainHeadFrom]
    exact ih e.entryHash

theorem audit_chain_tamper_detection_rev
    (h : Bytes → Digest) (genesis : Digest)
    (h_coll : CollisionResistant h)
    (h_genesis_nopre : NoPreimage h genesis)
    (r₁ r₂ : List AuditEntry) :
    verifyChainFrom h genesis r₁.reverse = true →
    verifyChainFrom h genesis r₂.reverse = true →
    chainHeadFrom genesis r₁.reverse = chainHeadFrom genesis r₂.reverse →
    r₁ = r₂ := by
  induction r₁ generalizing r₂ with
  | nil =>
    intro _ hv₂ hhead
    cases r₂ with
    | nil => rfl
    | cons last₂ rest₂ =>
      exfalso
      simp only [List.reverse_cons] at hv₂ hhead
      have hv2 := (verifyChainFrom_append h genesis rest₂.reverse last₂).mp hv₂
      rw [chainHeadFrom.eq_def, chainHeadFrom_append, hv2.2.2] at hhead
      exact h_genesis_nopre (encodeAuditMaterial last₂.prevHash last₂.payload) hhead.symm
  | cons last₁ rest₁ ih =>
    intro hv₁ hv₂ hhead
    cases r₂ with
    | nil =>
      exfalso
      simp only [List.reverse_cons] at hv₁ hhead
      have hv1 := (verifyChainFrom_append h genesis rest₁.reverse last₁).mp hv₁
      rw [chainHeadFrom_append, chainHeadFrom.eq_def, hv1.2.2] at hhead
      exact h_genesis_nopre (encodeAuditMaterial last₁.prevHash last₁.payload) hhead
    | cons last₂ rest₂ =>
      simp only [List.reverse_cons] at hv₁ hv₂ hhead
      have hv1 := (verifyChainFrom_append h genesis rest₁.reverse last₁).mp hv₁
      have hv2 := (verifyChainFrom_append h genesis rest₂.reverse last₂).mp hv₂
      rw [chainHeadFrom_append, chainHeadFrom_append] at hhead
      have hhash : computeEntryHash h last₁.prevHash last₁.payload =
          computeEntryHash h last₂.prevHash last₂.payload := by
        rw [← hv1.2.2, ← hv2.2.2, hhead]
      have henc : encodeAuditMaterial last₁.prevHash last₁.payload =
          encodeAuditMaterial last₂.prevHash last₂.payload :=
        h_coll _ _ hhash
      obtain ⟨hprev_eq, hpay_eq⟩ := encodeAuditMaterial_inj _ _ _ _ henc
      have hlast_eq : last₁ = last₂ := by
        rcases last₁; rcases last₂
        simp only at hprev_eq hpay_eq hhead
        subst hprev_eq; subst hpay_eq; subst hhead
        rfl
      have hinit_head : chainHeadFrom genesis rest₁.reverse = chainHeadFrom genesis rest₂.reverse := by
        rw [← hv1.2.1, ← hv2.2.1, hprev_eq]
      have hrest_eq := ih rest₂ hv1.1 hv2.1 hinit_head
      subst hlast_eq; subst hrest_eq; rfl

/--
  Theorem 5 (`audit_chain_tamper_detection`):
  Under SHA-256 collision resistance and preimage resistance of `genesis`,
  any two verified audit chains sharing the same head hash are identically equal.
  Modifying, deleting, inserting, truncating, or reordering ANY entry changes
  the head hash (and is cryptographically detected).
-/
theorem audit_chain_tamper_detection
    (h : Bytes → Digest) (genesis : Digest)
    (h_coll : CollisionResistant h)
    (h_genesis_nopre : NoPreimage h genesis)
    (entries₁ entries₂ : List AuditEntry)
    (hv₁ : verifyChainFrom h genesis entries₁ = true)
    (hv₂ : verifyChainFrom h genesis entries₂ = true)
    (hhead : chainHeadFrom genesis entries₁ = chainHeadFrom genesis entries₂) :
    entries₁ = entries₂ := by
  have hrev := audit_chain_tamper_detection_rev h genesis h_coll h_genesis_nopre
    entries₁.reverse entries₂.reverse
    (by simpa [List.reverse_reverse] using hv₁)
    (by simpa [List.reverse_reverse] using hv₂)
    (by simpa [List.reverse_reverse] using hhead)
  calc
    entries₁ = entries₁.reverse.reverse := (List.reverse_reverse entries₁).symm
    _ = entries₂.reverse.reverse := by rw [hrev]
    _ = entries₂ := List.reverse_reverse entries₂

end RhelManager.StreamCachePerformance
