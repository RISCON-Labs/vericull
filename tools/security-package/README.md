# Vericull 보안 근거 패키지

SIMUL 회사의 산출물 하나를 대상으로 CycloneDX SBOM과 Trivy JSON을 검토합니다. 제출 원본의 SHA-256, 조직과 사건 ID, 대상 SHA-256, 규칙 버전과 판정을 Ed25519로 봉인합니다. 보안 화면과 CLI는 같은 보고서 파서를 사용합니다.

Node.js 20 이상에서 압축을 푼 디렉터리로 이동합니다. 배포 기록에서 확인한 아카이브 해시와 내려받은 파일을 대조합니다. 내부 파일은 `SHA256SUMS`로 확인하고 `npm test`를 실행합니다.

```sh
shasum -a 256 -c SHA256SUMS && npm test
```

두 명령은 `&&`로 이어져 있어 해시가 하나라도 다르면 `npm test`가 실행되지 않습니다.

원본별 해시와 보고 범위를 먼저 확인합니다.

```sh
node tools/review_security_evidence.mjs --sbom sbom.cdx.json --scan trivy.json
```

소유자가 관리하는 Ed25519 PKCS#8 개인키로 봉인합니다. `SUBJECT_SHA256`에는 검토할 산출물의 64자리 16진수 SHA-256을 넣습니다.

```sh
node tools/security_case.mjs seal \
  --case-id example-001 --organization simul-example \
  --subject-sha256 "$SUBJECT_SHA256" --rules-version supply-chain/v1 \
  --sbom sbom.cdx.json --scan trivy.json \
  --private-key /path/to/owner-ed25519.pem --output review-envelope.json
```

검증에는 별도 경로로 확보한 신뢰 SPKI 공개키와 원본 두 개를 사용합니다. 사건 ID, 조직 이름, 산출물 SHA-256은 접수 기록이나 빌드 기록에서 확인해 세 값을 함께 전달합니다.

```sh
node tools/security_case.mjs verify \
  --envelope review-envelope.json --trusted-public-key /path/to/trusted-ed25519.pub.pem \
  --expected-case-id example-001 --expected-organization simul-example \
  --expected-subject-sha256 "$SUBJECT_SHA256" \
  --sbom sbom.cdx.json --scan trivy.json
```

세 값이 일치하고 서명·원본·재현 검증이 끝나면 종료 코드 0과 `verification.context`의 `MATCHED`를 반환합니다. 사건 정보가 다르면 종료 코드 1과 `case_context_mismatch`를 반환합니다. 기존 검증 명령은 기대값 없이 실행할 수 있으며 서명 확인과 원본 재현을 수행합니다.

배포 자동화에서는 `gate` 명령을 사용합니다. `gate`는 세 기대값을 모두 요구하고, 서명·원본·재현·사건 정보 검증이 끝나고 `policy.decision`이 `PASS`일 때만 종료 코드 0을 반환합니다. 검증은 통과했지만 판정이 `FAIL` 또는 `UNVERIFIABLE`이면 종료 코드 2와 `policy_not_passed`를 반환하며, 검증 결과는 표준 출력에 그대로 남습니다. 검증 자체가 실패하면 종료 코드 1입니다. `verify`에 `--require-policy-pass`를 붙여도 같은 규칙이 적용되며, 이때도 세 기대값(`--expected-case-id`, `--expected-organization`, `--expected-subject-sha256`)을 모두 주어야 합니다. 하나라도 빠지면 사용법 오류로 종료 코드 1을 반환합니다.

```sh
node tools/security_case.mjs gate \
  --envelope review-envelope.json --trusted-public-key /path/to/trusted-ed25519.pub.pem \
  --expected-case-id example-001 --expected-organization simul-example \
  --expected-subject-sha256 "$SUBJECT_SHA256" \
  --sbom sbom.cdx.json --scan trivy.json
```

`verify`만 실행하면 종료 코드 0은 판정 결과와 관계없이 서명과 재현만 확인한 것이므로, 이때는 종료 코드 0, `verification.context`의 `MATCHED`, `policy.decision`의 `PASS`를 함께 확인합니다. 양쪽 보고서가 같은 대상 SHA-256을 명시하고 검사 범위가 충족되면 이 규칙의 `PASS`를 반환합니다. 같은 대상에서 HIGH 또는 CRITICAL 기록을 확인하면 `FAIL`, 대상 또는 범위 근거가 부족하면 `UNVERIFIABLE`입니다. 조사·권한 검증 근거를 붙이는 절차는 [검토 스킬](skills/simul-security-evidence/SKILL.md)에 있습니다.
