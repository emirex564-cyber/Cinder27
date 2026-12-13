# Security.framework Research Notes

Status: initial triage only. No vulnerability reproduction or trust-policy modification is implemented.

## Target

- CVE: CVE-2026-112652
- Apple component: Security
- Apple advisory: iOS 27.2 / iPadOS 27.2, released 2026-10-26
- Published impact: a malicious app may be able to bypass certificate validation
- Published remediation summary: a logic issue was addressed with improved state management
- Apple lists iPhone 11 and later among the affected product range.

Primary source: https://support.apple.com/en-us/149230

## What this does — and does not — establish

The advisory describes certificate-validation behavior. It does not say that the issue bypasses application code-signing enforcement, CoreTrust, AMFI, or the installation policy used by TrollStore.

Therefore, CVE-2026-112652 is a research lead, not evidence of TrollStore compatibility. No installation or persistence claim should be made until the relevant code-signing path is independently demonstrated.

## Repository findings

- The CVE appears in `IOS27.2-CVE-LIST.md`.
- At the time of this note, there is no dedicated `CVE-2026-112652.*` proof-of-concept file and no corresponding entry in `Catalog.swift`.
- The current `build-device.sh` computes the project root as the parent of the script directory and expects `Sources/`, `Resources/`, `seeds/`, `scripts/`, and `Info.plist` there. The repository currently has Swift sources at its top level and does not expose that expected layout. Build-path reconciliation is required before treating the script as a reproducible build.

## Safe research plan

1. Record the test device's exact iOS version and build number.
2. Use public Security.framework APIs to collect baseline certificate-trust diagnostics with controlled test certificates.
3. Compare behavior only across explicitly identified OS builds; retain logs and test inputs.
4. Keep certificate validation enabled. Do not modify the system trust store or claim a bypass based only on a successful TLS connection.
5. Separately investigate whether any demonstrated behavior reaches the code-signing path. Treat CoreTrust/AMFI as a distinct boundary.

## Acceptance criteria

- The tested OS build and device model are recorded.
- The test is repeatable and reports its inputs, API result, and error/status details.
- A certificate-trust result is not mislabelled as an application-signing bypass.
- No TrollStore compatibility claim is made without independent evidence for the relevant code-signing mechanism.


## Implemented diagnostic module

The `research/security-framework-triage` branch now includes `SecurityFrameworkDiagnostics.swift` and a catalog entry named `security.certificate-baseline`.

The module performs two offline evaluations of a bundled, synthetic test chain for `cinder27.invalid`:

- `systemAnchors`: expected to reject the test chain.
- `explicitTestAnchor`: expected to accept the same chain when its test root is supplied only to that individual `SecTrust` object.

Network certificate fetching is disabled. The module does not add certificates to the system keychain, install a configuration profile, change global trust settings, modify AMFI/CoreTrust, or attempt app installation. It is a baseline diagnostic, not a CVE-2026-112652 proof of concept.

The module reports the OS version string, evaluation statuses, trust result codes, errors, and elapsed time. Run it on the target device and save the complete output. A matching baseline is not evidence that the CVE is present or absent; a separate, build-specific analysis is required.


## Patched-build gate

The launch gate now routes iOS 27.2 and later to a diagnostics-only screen. It does not expose the legacy exploit modules on those builds. The diagnostics-only screen runs only `security.certificate-baseline`; iOS 17.0–27.1 retains the existing workbench path.


## Standalone device harness

A minimal SwiftUI app is available under `SecurityBaselineDemo/`. It compiles only `SecurityFrameworkDiagnostics.swift` plus its own UI, so it does not depend on the flattened Cinder27 source tree or the legacy build scripts.

On macOS with Xcode command-line tools:

```sh
bash SecurityBaselineDemo/build.sh
```

This produces `dist/SecurityFrameworkBaseline-unsigned.ipa`. It is unsigned and must be signed with a valid development certificate and matching provisioning profile before installation. The app itself performs only the offline trust baseline described above.


## Trust fixture correction

The first bundled certificate pair was rejected by Apple's trust evaluator with the diagnostic `certificate is not standard compliant`. It must not be used to draw conclusions about CVE-2026-112652.

The fix branch replaces that pair with a freshly generated RSA-2048 test CA and server certificate. The chain uses RFC 5280-style Basic Constraints, Key Usage, Subject Key Identifier, Authority Key Identifier, Extended Key Usage, and Subject Alternative Name extensions. The validity window is fixed to 2020–2040 for the root and 2020–2035 for the leaf, avoiding dependence on the build machine's current time.

Offline validation performed with OpenSSL:
`openssl verify -CAfile root.pem -purpose sslserver -verify_hostname cinder27.invalid leaf.pem` → `leaf.pem: OK`.

Only public DER certificates are embedded in the app; generated private keys are not included. The app still needs to be rebuilt and run on-device to confirm Apple's Security.framework accepts the corrected fixture. The result remains a trust-API baseline, not a CVE reproducer or a code-signing bypass.
