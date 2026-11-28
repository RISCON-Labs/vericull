; z3_v5_invariants.smt2 - ABI 500 arithmetic and gating theorems (Vericull Phase 17, slice 17-A3).
; SPDX-License-Identifier: MIT OR Apache-2.0
; Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
;
; Run: z3 tests/formal/z3_v5_invariants.smt2
; Every block asserts the NEGATION of a theorem, so every check-sat must print `unsat`.
; Fragments: T1a QF_NRA, T1b/T1c/T2 QF_NIA (linear in the monomial (2k-n)^2), T3 QF_LIA.
; Constants: Z = 1959964, S = 1000000, Z2 = Z^2 = 3841458881296, S2 = S^2 = 10^12.

(define-fun Z2 () Int 3841458881296)
(define-fun S2 () Int 1000000000000)

(echo "T0_constants_Z2_eq_Z_squared_and_S2_eq_S_squared")
(push)
(assert (not (and (= Z2 (* 1959964 1959964)) (= S2 (* 1000000 1000000)))))
(check-sat)
(pop)

; T1a (LIM-07). Wilson lower bound >= 1/2 with z^2 = Z2/S2, cleared of denominators, is
;   n*(2k-n)^2*S2*S2 >= 4*Z2*S2*k*(n-k) + n*Z2*Z2        (with 2k > n).
; It is equivalent to (2k-n)^2*S2 >= Z2*n. Proved over the REALS for every 0 <= k <= n,
; n >= 4, which contains every integer pair 0 <= k <= n <= 100000 (the upper bound is not
; needed). The difference of the two sides factors as ((2k-n)^2*S2 - Z2*n) * (S2*n + Z2).
(echo "T1a_exact_rational_wilson_iff_integer_quorum_inequality")
(push)
(declare-const k Real)
(declare-const n Real)
(assert (and (<= 0.0 k) (<= k n) (>= n 4.0) (<= n 100000.0)))
(define-fun d () Real (- (* 2.0 k) n))
(define-fun wilson_exact () Bool
  (and (> (* 2.0 k) n)
       (>= (* n d d 1000000000000.0 1000000000000.0)
           (+ (* 4.0 3841458881296.0 1000000000000.0 k (- n k))
              (* n 3841458881296.0 3841458881296.0)))))
(define-fun quorum_real () Bool
  (and (> (* 2.0 k) n) (>= (* d d 1000000000000.0) (* 3841458881296.0 n))))
(assert (not (= wilson_exact quorum_real)))
(check-sat)
(pop)

; T1b. Over the integers the same statement, with the factorisation as an explicit identity.
(echo "T1b_integer_factorisation_identity")
(push)
(declare-const k Int)
(declare-const n Int)
(assert (and (<= 0 k) (<= k n) (>= n 4) (<= n 100000)))
(define-fun d () Int (- (* 2 k) n))
(assert (not (= (- (* n d d S2 S2) (+ (* 4 Z2 S2 k (- n k)) (* n Z2 Z2)))
                (* (- (* d d S2) (* Z2 n)) (+ (* S2 n) Z2)))))
(check-sat)
(pop)

; T1c. The multiplied form equals the ceiling form the C code evaluates:
;   (2k-n)^2 * S2 >= Z2*n   <=>   (2k-n)^2 >= div(Z2*n + S2 - 1, S2).
(echo "T1c_multiplied_form_iff_ceiling_division_form")
(push)
(declare-const k Int)
(declare-const n Int)
(assert (and (<= 0 k) (<= k n) (>= n 4) (<= n 100000)))
(define-fun dd () Int (* (- (* 2 k) n) (- (* 2 k) n)))
(assert (not (= (>= (* dd S2) (* Z2 n))
                (>= dd (div (+ (* Z2 n) S2 (- 1)) S2)))))
(check-sat)
(pop)

; T2. Every uint64_t intermediate of vericull_v5_wilson_quorum_exact stays below 2^64
; (in fact below 2^59), for all 0 <= k <= n <= 100000.
(echo "T2_uint64_overflow_freedom")
(push)
(declare-const k Int)
(declare-const n Int)
(assert (and (<= 0 k) (<= k n) (<= n 100000)))
(define-fun d () Int (- (* 2 k) n))
(define-fun two64 () Int 18446744073709551616)
(define-fun two59 () Int 576460752303423488)
(assert (not (and (< (* 2 k) two64)
                  (< (* Z2 n) two64)
                  (< (+ (* Z2 n) S2 (- 1)) two59)
                  (< (* d d) two64)
                  (<= (* d d) 10000000000)
                  (< (+ (* d d) 1) two64))))
(check-sat)
(pop)

; T3. Witness-required gating, the decision ladder of vericull_v5_adjudicate_500:
; under REQUIRE_SIGNED_WITNESS with has_signed_exec_witness == 0 the verdict is never
; DETERMINISTIC_IMPACT (4) and never FLAKY_FAULT (3), whatever the other inputs are.
(echo "T3_witness_required_gating")
(push)
(declare-const require_witness Bool)
(declare-const has_witness Int)
(declare-const m0 Bool) (declare-const m1 Bool) (declare-const m2 Bool)
(declare-const m3 Bool) (declare-const m4 Bool)
(declare-const s3_wilson Bool) (declare-const s4_wilson Bool)
(declare-const has_s3 Bool) (declare-const has_s4 Bool)
(declare-const anchor Bool) (declare-const repro_pos Bool)
(declare-const no_claims Bool) (declare-const ambiguous Bool)
(declare-const claims_failed Bool) (declare-const static_ok Bool)
(assert (or (= has_witness 0) (= has_witness 1)))
(define-fun witness_ok () Bool (or (not require_witness) (= has_witness 1)))
(define-fun s3_q () Bool (and witness_ok has_s3 s3_wilson))
(define-fun s4_q () Bool (and witness_ok has_s4 s4_wilson))
(define-fun stage () Int
  (ite (not witness_ok) (ite m0 0 (- 1))
  (ite (and m4 s4_q anchor) 4
  (ite (and m3 s3_q anchor) 3
  (ite (or m2 (and (or m3 m4) repro_pos)) 2
  (ite m1 1 (ite m0 0 (- 1))))))))
(define-fun verdict () Int
  (ite no_claims 0
  (ite ambiguous 1
  (ite claims_failed 0
  (ite (= stage 4) 4
  (ite (and repro_pos (>= stage 1)) 3
  (ite static_ok 2 1)))))))
(assert (and require_witness (= has_witness 0)))
(assert (or (= verdict 4) (= verdict 3) (>= stage 1) s3_q s4_q))
(check-sat)
(pop)
