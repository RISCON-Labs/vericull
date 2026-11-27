; z3_invariants.smt2 - Universal SMT-LIB2 proofs and falsified-axiom negative controls for Vericull v4.0.0 (Phase 6)
; SPDX-License-Identifier: MIT OR Apache-2.0
; Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
;
; Every theorem proves the negation unsatisfiable (unsat).
; Immediately following each theorem, a paired falsified-axiom negative control (NC_Z3_*)
; relaxes one guard or boundary and must return sat, demonstrating that every proof is non-vacuous.

; ============================================================================
; Proof 1: N3_has_bytes_no_wrap (all 2^96 uint32 triples)
; ============================================================================
(echo "PROOF:N3_has_bytes_no_wrap")
(push)
(declare-const len (_ BitVec 32))
(declare-const pos (_ BitVec 32))
(declare-const n   (_ BitVec 32))
(define-fun has_bytes ((l (_ BitVec 32)) (p (_ BitVec 32)) (k (_ BitVec 32))) Bool
  (and (bvule p l) (bvuge (bvsub l p) k)))
(define-fun exact_in_bounds ((l (_ BitVec 32)) (p (_ BitVec 32)) (k (_ BitVec 32))) Bool
  (and (bvule p l)
       (bvule (bvadd ((_ zero_extend 32) p) ((_ zero_extend 32) k))
              ((_ zero_extend 32) l))))
(assert (not (= (has_bytes len pos n) (exact_in_bounds len pos n))))
(check-sat)
(pop)

(echo "NC:NC_Z3_1_has_bytes_wrap")
(push)
(declare-const len (_ BitVec 32))
(declare-const pos (_ BitVec 32))
(declare-const n   (_ BitVec 32))
(define-fun buggy_has_bytes ((l (_ BitVec 32)) (p (_ BitVec 32)) (k (_ BitVec 32))) Bool
  (bvule (bvadd p k) l))
(define-fun exact_in_bounds ((l (_ BitVec 32)) (p (_ BitVec 32)) (k (_ BitVec 32))) Bool
  (and (bvule p l)
       (bvule (bvadd ((_ zero_extend 32) p) ((_ zero_extend 32) k))
              ((_ zero_extend 32) l))))
(assert (not (= (buggy_has_bytes len pos n) (exact_in_bounds len pos n))))
(check-sat)
(pop)

; ============================================================================
; Proof 2: VC_R02_action_partition (3-band router thresholds partition all reals)
; ============================================================================
(echo "PROOF:VC_R02_action_partition")
(push)
(declare-const p Real)
(define-fun is_cull ((x Real)) Bool (< x (/ 30.0 100.0)))
(define-fun is_quar ((x Real)) Bool (and (>= x (/ 30.0 100.0)) (< x (/ 70.0 100.0))))
(define-fun is_esc  ((x Real)) Bool (>= x (/ 70.0 100.0)))
(assert (not (and
  (or (is_cull p) (is_quar p) (is_esc p))
  (not (and (is_cull p) (is_quar p)))
  (not (and (is_cull p) (is_esc p)))
  (not (and (is_quar p) (is_esc p))))))
(check-sat)
(pop)

(echo "NC:NC_Z3_2_action_gap_at_030")
(push)
(declare-const p Real)
(define-fun is_cull ((x Real)) Bool (< x (/ 30.0 100.0)))
(define-fun buggy_quar ((x Real)) Bool (and (> x (/ 30.0 100.0)) (< x (/ 70.0 100.0))))
(define-fun is_esc  ((x Real)) Bool (>= x (/ 70.0 100.0)))
(assert (not (or (is_cull p) (buggy_quar p) (is_esc p))))
(check-sat)
(pop)

; ============================================================================
; Proof 3: VC_R04_wilson_quorum_guards (EXACT real/rational Wilson 95% model)
; Scope note (M-01 / LIM-07): Proves the exact rational mathematical specification.
; Production ABI uses IEEE-754 binary32 (wilson_ci95_f32 / stage_quorum),
; differing on 110 of 199,994 nearest-boundary pairs for n in 4..100000.
; ============================================================================
(echo "PROOF:VC_R04_wilson_quorum_guards")
(push)
(declare-const k Int)
(declare-const n Int)
(define-fun z2 () Real (* (/ 1959964.0 1000000.0) (/ 1959964.0 1000000.0)))
(define-fun wilson_ge_half ((kk Int) (nn Int)) Bool
  (and (> nn 0)
       (> (* 2 kk) nn)
       (>= (* (to_real nn) (to_real (* (- (* 2 kk) nn) (- (* 2 kk) nn))))
           (* z2 (+ (to_real (* 4 (* kk (- nn kk)))) (* (to_real nn) z2))))))
(define-fun closed_form_ge_half ((kk Int) (nn Int)) Bool
  (and (> nn 0)
       (> (* 2 kk) nn)
       (>= (to_real (* (- (* 2 kk) nn) (- (* 2 kk) nn))) (* (to_real nn) z2))))
(define-fun quorum_met ((kk Int) (nn Int)) Bool
  (and (>= nn 4) (>= kk 0) (<= kk nn) (wilson_ge_half kk nn)))
(assert (or
  (and (> n 0) (>= k 0) (<= k n) (not (= (wilson_ge_half k n) (closed_form_ge_half k n))))
  (and (or (< n 4) (> k n) (<= k 0)) (quorum_met k n))
  (quorum_met 3 4)
  (not (quorum_met 4 4))))
(check-sat)
(pop)

(echo "NC:NC_Z3_3_wilson_drop_k_le_n_guard")
(push)
(declare-const k Int)
(declare-const n Int)
(define-fun z2 () Real (* (/ 1959964.0 1000000.0) (/ 1959964.0 1000000.0)))
(define-fun wilson_ge_half ((kk Int) (nn Int)) Bool
  (and (> nn 0)
       (> (* 2 kk) nn)
       (>= (* (to_real nn) (to_real (* (- (* 2 kk) nn) (- (* 2 kk) nn))))
           (* z2 (+ (to_real (* 4 (* kk (- nn kk)))) (* (to_real nn) z2))))))
(define-fun buggy_quorum ((kk Int) (nn Int)) Bool
  (and (>= nn 4) (>= kk 0) (wilson_ge_half kk nn)))
(assert (and (> k n) (buggy_quorum k n)))
(check-sat)
(pop)

; ============================================================================
; Proof 4: N8_microdollar_exact_int64 (normalized <= 12 int digits, <= 6 frac digits)
; ============================================================================
(echo "PROOF:N8_microdollar_exact_int64")
(push)
(declare-const i1 Int)
(declare-const f1 Int)
(declare-const i2 Int)
(declare-const f2 Int)
(define-fun in_domain ((ip Int) (fp Int)) Bool
  (and (<= 0 ip) (< ip 1000000000000) (<= 0 fp) (< fp 1000000)))
(define-fun micro ((ip Int) (fp Int)) Int
  (+ (* ip 1000000) fp))
(assert (in_domain i1 f1))
(assert (in_domain i2 f2))
(assert (not (and
  (<= 0 (micro i1 f1))
  (<= (micro i1 f1) 999999999999999999)
  (< (micro i1 f1) 9223372036854775807)
  (= (< (micro i1 f1) (micro i2 f2))
     (or (< i1 i2) (and (= i1 i2) (< f1 f2)))))))
(check-sat)
(pop)

(echo "NC:NC_Z3_4_microdollar_13_digits_overflows_int64")
(push)
(declare-const i1 Int)
(declare-const f1 Int)
(assert (and (<= 0 i1) (< i1 10000000000000) (<= 0 f1) (< f1 1000000)))
(assert (> (+ (* i1 1000000) f1) 9223372036854775807))
(check-sat)
(pop)

; ============================================================================
; Proof 5: N5_lang_isolation (untrusted claim_hint can never select TEXT=7)
; ============================================================================
(echo "PROOF:N5_lang_isolation")
(push)
(declare-const trusted (_ BitVec 32))
(declare-const hint    (_ BitVec 32))
(define-fun claim_hint_lang ((h (_ BitVec 32))) (_ BitVec 32)
  (ite (bvule h #x00000006) h #x00000000))
(define-fun effective_lang ((m (_ BitVec 32)) (h (_ BitVec 32))) (_ BitVec 32)
  (let ((tm (ite (bvule m #x00000007) m #x00000000)))
    (ite (= tm #x00000000) (claim_hint_lang h) tm)))
(define-fun eff () (_ BitVec 32) (effective_lang trusted hint))
(assert (not (and
  (bvule eff #x00000007)
  (= (= eff #x00000007) (= trusted #x00000007)))))
(check-sat)
(pop)

(echo "NC:NC_Z3_5_lang_isolation_broken")
(push)
(declare-const trusted (_ BitVec 32))
(declare-const hint    (_ BitVec 32))
(define-fun buggy_claim_hint ((h (_ BitVec 32))) (_ BitVec 32)
  (ite (bvule h #x00000007) h #x00000000))
(define-fun buggy_eff ((m (_ BitVec 32)) (h (_ BitVec 32))) (_ BitVec 32)
  (let ((tm (ite (bvule m #x00000007) m #x00000000)))
    (ite (= tm #x00000000) (buggy_claim_hint h) tm)))
(assert (and (not (= trusted #x00000007)) (= (buggy_eff trusted hint) #x00000007)))
(check-sat)
(pop)

; ============================================================================
; Proof 6: VC_R02_tree_acyclic_depth_bound (explicit 32-edge walk in N <= 32 DAG)
; Proves directly from 32 explicit edges v_0 -> v_1 -> ... -> v_32 that in any
; directed graph of N nodes (1 <= N <= 32) admitting a bounded topological rank
; 0 <= rank(u) < N with strict edge increase rank(v_i) < rank(v_{i+1}), no
; 32-edge walk can exist (so every root-to-leaf walk terminates in <= 31 steps).
; ============================================================================
(echo "PROOF:VC_R02_tree_acyclic_depth_bound")
(push)
(declare-const N Int)
(declare-fun rank (Int) Int)
(declare-const v0 Int)  (declare-const v1 Int)  (declare-const v2 Int)  (declare-const v3 Int)
(declare-const v4 Int)  (declare-const v5 Int)  (declare-const v6 Int)  (declare-const v7 Int)
(declare-const v8 Int)  (declare-const v9 Int)  (declare-const v10 Int) (declare-const v11 Int)
(declare-const v12 Int) (declare-const v13 Int) (declare-const v14 Int) (declare-const v15 Int)
(declare-const v16 Int) (declare-const v17 Int) (declare-const v18 Int) (declare-const v19 Int)
(declare-const v20 Int) (declare-const v21 Int) (declare-const v22 Int) (declare-const v23 Int)
(declare-const v24 Int) (declare-const v25 Int) (declare-const v26 Int) (declare-const v27 Int)
(declare-const v28 Int) (declare-const v29 Int) (declare-const v30 Int) (declare-const v31 Int)
(declare-const v32 Int)
(define-fun valid_node ((u Int)) Bool (and (>= u 0) (< u N) (>= (rank u) 0) (< (rank u) N)))
(define-fun dag_edge ((u Int) (w Int)) Bool (< (rank u) (rank w)))
(assert (and (>= N 1) (<= N 32)))
(assert (and
  (valid_node v0)  (valid_node v1)  (valid_node v2)  (valid_node v3)
  (valid_node v4)  (valid_node v5)  (valid_node v6)  (valid_node v7)
  (valid_node v8)  (valid_node v9)  (valid_node v10) (valid_node v11)
  (valid_node v12) (valid_node v13) (valid_node v14) (valid_node v15)
  (valid_node v16) (valid_node v17) (valid_node v18) (valid_node v19)
  (valid_node v20) (valid_node v21) (valid_node v22) (valid_node v23)
  (valid_node v24) (valid_node v25) (valid_node v26) (valid_node v27)
  (valid_node v28) (valid_node v29) (valid_node v30) (valid_node v31)
  (valid_node v32)))
(assert (and
  (dag_edge v0 v1)   (dag_edge v1 v2)   (dag_edge v2 v3)   (dag_edge v3 v4)
  (dag_edge v4 v5)   (dag_edge v5 v6)   (dag_edge v6 v7)   (dag_edge v7 v8)
  (dag_edge v8 v9)   (dag_edge v9 v10)  (dag_edge v10 v11) (dag_edge v11 v12)
  (dag_edge v12 v13) (dag_edge v13 v14) (dag_edge v14 v15) (dag_edge v15 v16)
  (dag_edge v16 v17) (dag_edge v17 v18) (dag_edge v18 v19) (dag_edge v19 v20)
  (dag_edge v20 v21) (dag_edge v21 v22) (dag_edge v22 v23) (dag_edge v23 v24)
  (dag_edge v24 v25) (dag_edge v25 v26) (dag_edge v26 v27) (dag_edge v27 v28)
  (dag_edge v28 v29) (dag_edge v29 v30) (dag_edge v30 v31) (dag_edge v31 v32)))
(check-sat)
(pop)

; Paired negative control: concrete 2-node cyclic graph (0 <-> 1) admits a 32-edge walk
(echo "NC:NC_Z3_6_tree_cycle_nontermination")
(push)
(declare-const N Int)
(declare-const v0 Int)  (declare-const v1 Int)  (declare-const v2 Int)  (declare-const v3 Int)
(declare-const v4 Int)  (declare-const v5 Int)  (declare-const v6 Int)  (declare-const v7 Int)
(declare-const v8 Int)  (declare-const v9 Int)  (declare-const v10 Int) (declare-const v11 Int)
(declare-const v12 Int) (declare-const v13 Int) (declare-const v14 Int) (declare-const v15 Int)
(declare-const v16 Int) (declare-const v17 Int) (declare-const v18 Int) (declare-const v19 Int)
(declare-const v20 Int) (declare-const v21 Int) (declare-const v22 Int) (declare-const v23 Int)
(declare-const v24 Int) (declare-const v25 Int) (declare-const v26 Int) (declare-const v27 Int)
(declare-const v28 Int) (declare-const v29 Int) (declare-const v30 Int) (declare-const v31 Int)
(declare-const v32 Int)
(define-fun cycle_edge ((u Int) (w Int)) Bool
  (or (and (= u 0) (= w 1)) (and (= u 1) (= w 0))))
(assert (= N 2))
(assert (= v0 0))
(assert (and
  (cycle_edge v0 v1)   (cycle_edge v1 v2)   (cycle_edge v2 v3)   (cycle_edge v3 v4)
  (cycle_edge v4 v5)   (cycle_edge v5 v6)   (cycle_edge v6 v7)   (cycle_edge v7 v8)
  (cycle_edge v8 v9)   (cycle_edge v9 v10)  (cycle_edge v10 v11) (cycle_edge v11 v12)
  (cycle_edge v12 v13) (cycle_edge v13 v14) (cycle_edge v14 v15) (cycle_edge v15 v16)
  (cycle_edge v16 v17) (cycle_edge v17 v18) (cycle_edge v18 v19) (cycle_edge v19 v20)
  (cycle_edge v20 v21) (cycle_edge v21 v22) (cycle_edge v22 v23) (cycle_edge v23 v24)
  (cycle_edge v24 v25) (cycle_edge v25 v26) (cycle_edge v26 v27) (cycle_edge v27 v28)
  (cycle_edge v28 v29) (cycle_edge v29 v30) (cycle_edge v30 v31) (cycle_edge v31 v32)))
(check-sat)
(pop)

; ============================================================================
; Proof 7: ABI402_verdict_dominance_and_ambiguity_hold
; Matches native/vericull_core.cpp:1315-1371 exactly:
;   highest_stage_is_4 := s4_bit && s4_quorum && has_pos  (where s4_bit = (stage_mask & (1 << 4)) != 0)
;   Verdict codes: 0=CULLED_CLAIM, 1=QUARANTINED_HOLD, 2=STATIC_INVARIANT,
;                  3=FLAKY_FAULT, 4=DETERMINISTIC_IMPACT.
;   Fresh issuance uses legacy_aggregate=false; legacy replay sets legacy_aggregate=true.
; Proves:
;   (a) Under fresh issuance (!num_claims_zero && !legacy_aggregate && ambig) => verdict == 1 (HOLD)
;   (b) verdict == 4 (IMPACT) => !num_claims_zero && claims_ok && s4_bit && s4_quorum && has_pos
;                                && (!legacy_aggregate => !ambig)
;   (c) 0 <= verdict <= 4
; ============================================================================
(echo "PROOF:ABI402_verdict_dominance_and_ambiguity_hold")
(push)
(declare-const num_claims_zero Bool)
(declare-const claims_ok Bool)
(declare-const ambig Bool)
(declare-const legacy_aggregate Bool)
(declare-const s4_bit Bool)
(declare-const s4_quorum Bool)
(declare-const has_pos Bool)
(declare-const has_static_ok Bool)
(declare-const repro_pos Bool)
(declare-const highest_stage_ge1 Bool)
(define-fun highest_stage_is_4 () Bool (and s4_bit s4_quorum has_pos))
(define-fun abi402_verdict () Int
  (ite num_claims_zero 0
    (ite (and ambig (not legacy_aggregate)) 1
      (ite (not claims_ok) 0
        (ite highest_stage_is_4 4
          (ite (and repro_pos highest_stage_ge1) 3
            (ite has_static_ok 2 1)))))))
(define-fun v () Int abi402_verdict)
(assert (not (and
  (=> (and (not num_claims_zero) (not legacy_aggregate) ambig) (= v 1))
  (=> (= v 4)
      (and (not num_claims_zero) claims_ok s4_bit s4_quorum has_pos
           (=> (not legacy_aggregate) (not ambig))))
  (and (>= v 0) (<= v 4)))))
(check-sat)
(pop)

(echo "NC:NC_Z3_7_ambiguity_bypass_to_impact")
(push)
(declare-const num_claims_zero Bool)
(declare-const claims_ok Bool)
(declare-const ambig Bool)
(declare-const legacy_aggregate Bool)
(declare-const s4_bit Bool)
(declare-const s4_quorum Bool)
(declare-const has_pos Bool)
(declare-const has_static_ok Bool)
(declare-const repro_pos Bool)
(declare-const highest_stage_ge1 Bool)
(define-fun highest_stage_is_4 () Bool (and s4_bit s4_quorum has_pos))
; Buggy verdict checks highest_stage_is_4 BEFORE fresh-issuance ambiguity hold
(define-fun buggy_verdict () Int
  (ite num_claims_zero 0
    (ite (not claims_ok) 0
      (ite highest_stage_is_4 4
        (ite (and ambig (not legacy_aggregate)) 1
          (ite (and repro_pos highest_stage_ge1) 3
            (ite has_static_ok 2 1)))))))
(assert (and (not num_claims_zero) (not legacy_aggregate) ambig (= buggy_verdict 4)))
(check-sat)
(pop)
