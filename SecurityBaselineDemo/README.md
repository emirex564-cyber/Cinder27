# Security.framework baseline demo

A minimal iOS app that runs the Cinder27 offline certificate-trust baseline.

## Scope

- Uses public `Security.framework` trust APIs.
- Evaluates a bundled synthetic chain against system anchors and a per-evaluation test anchor.
- Disables network certificate fetching.
- Does not change the system keychain or global trust settings.
- Does not reproduce CVE-2026-112652.
- Does not test or bypass CoreTrust, AMFI, app installation policy, or TrollStore.

A passing result is only a sanity check for the test fixture and the public trust API path. It is not evidence that the CVE is present or absent.

## Build

Requirements: macOS with Xcode command-line tools and an iOS SDK.

From the repository root:

```sh
bash SecurityBaselineDemo/build.sh
```

Output:

`dist/SecurityFrameworkBaseline-unsigned.ipa`

The IPA is intentionally unsigned. Install only after signing it with your own valid Apple development certificate and matching provisioning profile.

## Device output

The report includes the OS version string, `kern.osversion`, `hw.machine`, trust evaluation status codes, trust result codes, and any evaluation error. Save the full report when testing the iPhone 11 build `24B5089g`.
