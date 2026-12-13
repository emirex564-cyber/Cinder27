import Foundation
import Security
import UIKit
import Darwin

/// Read-only Security.framework trust diagnostics.
///
/// The bundled certificate chain is deliberately private to this test. The test
/// evaluates it once against the platform's default anchors (expected rejection)
/// and once against an explicit anchor supplied only to a single SecTrust object
/// (expected acceptance). It never changes the device-wide trust store.
enum SecurityFrameworkDiagnostics {
    struct Report {
        let passed: Bool
        let lines: [String]
        let evidence: [String]
    }

    private struct Evaluation {
        let label: String
        let createStatus: OSStatus
        let networkFetchStatus: OSStatus?
        let anchorStatus: OSStatus?
        let anchorOnlyStatus: OSStatus?
        let accepted: Bool?
        let resultStatus: OSStatus?
        let trustResult: SecTrustResultType?
        let errorDescription: String?
    }

    private static let hostname = "cinder27.invalid"

    // Public test certificates only; corresponding private keys are not included.
    // Root validity: 2020-01-01 through 2040-01-01.
    // Leaf validity: 2020-01-01 through 2035-01-01.
    private static let rootDERBase64 =
        "MIIDfDCCAmSgAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwTTEmMCQGA1UEAwwdQ2luZGVyMjcgTG9jYWwgVGVzdCBSb290IDIwMjYxIzAhBgNVBAoMGkNpbmRlcjI3IFNlY3VyaXR5IFJlc2VhcmNoMB4XDTIwMDEwMTAwMDAwMFoXDTQwMDEwMTAwMDAwMFowTTEmMCQGA1UEAwwdQ2luZGVyMjcgTG9jYWwgVGVzdCBSb290IDIwMjYxIzAhBgNVBAoMGkNpbmRlcjI3IFNlY3VyaXR5IFJlc2VhcmNoMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwsQmwKKd3Qh9f5leGasjTOLOctRd0G77WeyHtEttnIPuorX6MNx1bpv5tP82ew7j8tAcKU7OrGlXj+8X1EjaHPq0Z1ZheN0OLKUMbw04JG3j7Lh3qp87L1uk2IIczUU0VfZk/1A2/YCPome6PNcAVHABP/NPo6wkY4z1Bs2NfilaxrJFNG8yxe+zU0/vqyq3Joxm2Pjk8dR5WuMxXKLepGHshnO2s5+AXDVp+u8qtfaDSAztkfaK4jI3xkyW6Tc4VXNZaS9JduYRO1i9gDtNuM8S+tK+TeoYcVf+FRZa+izAy1GpjSk8sSgKL8EhKLxuyktqUcmSw/XLlhLUJihGOwIDAQABo2YwZDAdBgNVHQ4EFgQUvxx/ANiCs1mMv+v4o1Z4SqKzZ2UwHwYDVR0jBBgwFoAUvxx/ANiCs1mMv+v4o1Z4SqKzZ2UwEgYDVR0TAQH/BAgwBgEB/wIBATAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBAAYfin1fFnCFv4D9zCVvg7MbrtgGE9RrqbJTjMKrgqFTa/vQcXN8RWhPKi2hqpZJHy+gnGEGvsf3AQdPW7BOYz1MvDioQDV6FgDLoa2E/FB6PlYl8ZZhdGI+20s/16vt/OI50yrBu1Zz32OS0o3X70XrQzj3TjVvHVbU8cODYPb1IUNGHPzPX+pBR1hetj/gRaLhdRNyw0kgQXTjAX/irFvaEF+7h/eIi5UFKmO++6l1Gl5/1yEsFljfV847crhAKsCyc6qNlmo2ubV/QL4ICK4B7AoMASGxdCtVmg+pf/pRR9EOzcpr3nR85Pqw/yr9NmL43rX/wSmD5e+UMvk5RxU="

    private static let leafDERBase64 =
        "MIIDqjCCApKgAwIBAgICEAEwDQYJKoZIhvcNAQELBQAwTTEmMCQGA1UEAwwdQ2luZGVyMjcgTG9jYWwgVGVzdCBSb290IDIwMjYxIzAhBgNVBAoMGkNpbmRlcjI3IFNlY3VyaXR5IFJlc2VhcmNoMB4XDTIwMDEwMTAwMDAwMFoXDTM1MDEwMTAwMDAwMFowTTEZMBcGA1UEAwwQY2luZGVyMjcuaW52YWxpZDEwMC4GA1UECgwnQ2luZGVyMjcgU2VjdXJpdHkgUmVzZWFyY2ggVGVzdCBGaXh0dXJlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAl0qMFJQfSrHVDuid/yx82A/ue6tmFvuxVrQhdxpMPR1MKcg1KaNxtPYuDQsKEsZke4+XfJJdIudWyvzZgW28tSaCSJLmGQzwydCUdrmzvT+HOJChTraipLrAziVNk1acib2laruH06Yj5aOzGx1iEjvSPtw2z10jg3Xts2KnNMKySfb2srP5uT3juKuhLJ1ZH8gifcgmFzT/aepPuBJN1/rl3ANTFzkGI53Iayr7bbqnCZc2a7/OBq+obpYFZ3UjfdK+Jkboenrb/NrsnyFrwIwQqkG3jO2SxRa0ZVWbFKCxtZJryppvCbPcShg6k7vgev5P9h2B6bFV7qu7/Qb0XQIDAQABo4GTMIGQMB0GA1UdDgQWBBSIHbXOTXRxCy5zVsLHbfg6F4lJSDAfBgNVHSMEGDAWgBS/HH8A2IKzWYy/6/ijVnhKorNnZTAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAbBgNVHREEFDASghBjaW5kZXIyNy5pbnZhbGlkMA0GCSqGSIb3DQEBCwUAA4IBAQCA96joV9pnWduS/EWIi1sx9MJ9TlQIZp3Ed0A5PWLndK6e9pyXCXFShjYKMWoFxaZ2DJHFbFjpXzO7nQWpS//nwKZf3IIgGZrfwm05mWM+PHcXKaecpryRjaLVn016hVlwJSxFeF9/F9n9jE1jLOKqFpGeJVUu0SRAJ8FD2jL6A64/Hr0cg9d5J+unMP1GVUHlqw9XH1zavw18KYglFr+MQXYsdBRQdOKWsXdHHcmF1+oPjWXvHfeKlzyx+fR3A7nIZZCKw3JncxXZcgy1xHIfa4vWCc2ugVgBIGe9dqSuN2TJAY/IuzVKzBElOrB65NMW8MNoxNeJ496i8HAWnGvT"

    static func run() -> Report {
        let started = Date()
        let osVersion = ProcessInfo.processInfo.operatingSystemVersionString
        let kernelBuild = sysctlString("kern.osversion") ?? "unknown"
        let hardware = sysctlString("hw.machine") ?? UIDevice.current.model

        guard
            let rootData = Data(base64Encoded: rootDERBase64),
            let leafData = Data(base64Encoded: leafDERBase64),
            let root = SecCertificateCreateWithData(nil, rootData as CFData),
            let leaf = SecCertificateCreateWithData(nil, leafData as CFData)
        else {
            return Report(
                passed: false,
                lines: [
                    "Security.framework certificate fixture parsing failed.",
                    "No trust evaluation was attempted.",
                    "OS: \(osVersion)",
                    "Kernel build: \(kernelBuild)",
                    "Hardware: \(hardware)"
                ],
                evidence: ["fixture_parse=FAIL"]
            )
        }

        let policy = SecPolicyCreateSSL(true, hostname as CFString)
        let system = evaluate(leaf: leaf, policy: policy, anchors: nil)
        let explicit = evaluate(leaf: leaf, policy: policy, anchors: [root])

        let systemRejected = system.accepted == false
        let explicitAccepted = explicit.accepted == true
        let statusesOK =
            system.createStatus == errSecSuccess &&
            system.networkFetchStatus == errSecSuccess &&
            explicit.createStatus == errSecSuccess &&
            explicit.networkFetchStatus == errSecSuccess &&
            explicit.anchorStatus == errSecSuccess &&
            explicit.anchorOnlyStatus == errSecSuccess

        let passed = systemRejected && explicitAccepted && statusesOK
        let elapsed = Int(Date().timeIntervalSince(started) * 1000)

        let lines = [
            "Test: local certificate-chain baseline (not a CVE reproducer)",
            "OS: \(osVersion)",
            "Kernel build: \(kernelBuild)",
            "Hardware: \(hardware)",
            "Hostname policy: \(hostname)",
            "Network certificate fetching: disabled",
            "",
            describe(system),
            "",
            describe(explicit),
            "",
            "Expected: systemAnchors=REJECT; explicitTestAnchor=ACCEPT",
            "Observed: systemAnchors=\(system.accepted.map { $0 ? "ACCEPT" : "REJECT" } ?? "NOT_EVALUATED"); explicitTestAnchor=\(explicit.accepted.map { $0 ? "ACCEPT" : "REJECT" } ?? "NOT_EVALUATED")",
            "Baseline: \(passed ? "PASS" : "CHECK_REQUIRED")",
            "Elapsed: \(elapsed) ms",
            "Scope: this does not test CoreTrust, AMFI, app installation, or TrollStore."
        ]

        return Report(
            passed: passed,
            lines: lines,
            evidence: [
                "systemAnchors.accepted=\(system.accepted.map { String(describing: $0) } ?? "nil")",
                "systemAnchors.createStatus=\(system.createStatus)",
                "systemAnchors.resultStatus=\(system.resultStatus.map { String($0) } ?? "nil")",
                "explicitTestAnchor.accepted=\(explicit.accepted.map { String(describing: $0) } ?? "nil")",
                "explicitTestAnchor.anchorStatus=\(explicit.anchorStatus.map { String($0) } ?? "nil")",
                "explicitTestAnchor.resultStatus=\(explicit.resultStatus.map { String($0) } ?? "nil")",
                "baseline=\(passed ? "PASS" : "CHECK_REQUIRED")",
                "kernelBuild=\(kernelBuild)",
                "hardware=\(hardware)"
            ]
        )
    }

    private static func sysctlString(_ name: String) -> String? {
        var size = 0
        let sizeStatus = name.withCString { namePointer in
            sysctlbyname(namePointer, nil, &size, nil, 0)
        }
        guard sizeStatus == 0, size > 1 else { return nil }

        var bytes = [CChar](repeating: 0, count: size)
        let status = name.withCString { namePointer in
            bytes.withUnsafeMutableBufferPointer { buffer -> Int32 in
                guard let base = buffer.baseAddress else { return -1 }
                return sysctlbyname(namePointer, base, &size, nil, 0)
            }
        }
        guard status == 0 else { return nil }
        return String(cString: bytes)
    }

    private static func evaluate(
        leaf: SecCertificate,
        policy: SecPolicy,
        anchors: [SecCertificate]?
    ) -> Evaluation {
        var trustRef: SecTrust?
        let createStatus = SecTrustCreateWithCertificates(leaf, policy, &trustRef)
        guard createStatus == errSecSuccess, let trust = trustRef else {
            return Evaluation(
                label: anchors == nil ? "systemAnchors" : "explicitTestAnchor",
                createStatus: createStatus,
                networkFetchStatus: nil,
                anchorStatus: nil,
                anchorOnlyStatus: nil,
                accepted: nil,
                resultStatus: nil,
                trustResult: nil,
                errorDescription: "SecTrustCreateWithCertificates failed."
            )
        }

        let networkStatus = SecTrustSetNetworkFetchAllowed(trust, false)
        var anchorStatus: OSStatus?
        var anchorOnlyStatus: OSStatus?
        if let anchors {
            anchorStatus = SecTrustSetAnchorCertificates(trust, anchors as CFArray)
            anchorOnlyStatus = SecTrustSetAnchorCertificatesOnly(trust, true)
        }

        var evaluationError: CFError?
        let accepted = SecTrustEvaluateWithError(trust, &evaluationError)

        var trustResult = SecTrustResultType.invalid
        let resultStatus = SecTrustGetTrustResult(trust, &trustResult)
        let errorText = evaluationError.map { CFErrorCopyDescription($0) as String }

        return Evaluation(
            label: anchors == nil ? "systemAnchors" : "explicitTestAnchor",
            createStatus: createStatus,
            networkFetchStatus: networkStatus,
            anchorStatus: anchorStatus,
            anchorOnlyStatus: anchorOnlyStatus,
            accepted: accepted,
            resultStatus: resultStatus,
            trustResult: trustResult,
            errorDescription: errorText
        )
    }

    private static func describe(_ value: Evaluation) -> String {
        var lines = [
            "[\(value.label)]",
            "  createStatus=\(value.createStatus)",
            "  networkFetchStatus=\(value.networkFetchStatus.map { String($0) } ?? "not-set")",
            "  anchorStatus=\(value.anchorStatus.map { String($0) } ?? "not-applicable")",
            "  anchorOnlyStatus=\(value.anchorOnlyStatus.map { String($0) } ?? "not-applicable")",
            "  accepted=\(value.accepted.map { $0 ? "true" : "false" } ?? "not-evaluated")",
            "  resultStatus=\(value.resultStatus.map { String($0) } ?? "not-available")",
            "  trustResult=\(value.trustResult.map { String($0.rawValue) } ?? "not-available")"
        ]
        if let error = value.errorDescription {
            lines.append("  evaluationError=\(error)")
        }
        return lines.joined(separator: "\n")
    }
}
