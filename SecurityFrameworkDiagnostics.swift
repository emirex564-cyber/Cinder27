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
        let errorDomain: String?
        let errorCode: Int?
    }

    private static let hostname = "cinder27.invalid"

    // Public test certificates only; corresponding private keys are not included.
    // Root validity: 2020-01-01 through 2040-01-01.
    // Leaf validity: 2020-01-01 through 2035-01-01.
    private static let rootDERBase64 =
        "MIIDfTCCAmWgAwIBAgIDJwABMA0GCSqGSIb3DQEBCwUAME0xJjAkBgNVBAMMHUNpbmRlcjI3IExvY2FsIFRlc3QgUm9vdCAyMDI2MSMwIQYDVQQKDBpDaW5kZXIyNyBTZWN1cml0eSBSZXNlYXJjaDAeFw0yMDAxMDEwMDAwMDBaFw00MDAxMDEwMDAwMDBaME0xJjAkBgNVBAMMHUNpbmRlcjI3IExvY2FsIFRlc3QgUm9vdCAyMDI2MSMwIQYDVQQKDBpDaW5kZXIyNyBTZWN1cml0eSBSZXNlYXJjaDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMQSAl298SP5FGMKebWEV3P7xSPlg6J6XUH+WsslzClxH2tepMBu0gBWtFCZYR5qttgXOmHyd1boWNyJeQqdJkZyazwPHX3Gan5pqnhhdoLPZRv55FQ4N952roOUtKqBnPSKwDyM6bXiVmsb54p9XDAuNFC98OalA2atVMjajMftLbH8y0/jPfT4aXg8mv55K0hzBKlo64URpRoIZOe1NxV1pXwn+1agnjsqBhlFWYdZHP5Aqoc5+BBhvyPl1xqE3jlq392IEBZ9ZljsuhxHiJ6MSkc5rUivTIAR7jCkEeaE6qv3dhTK0a5fFXGYJSKsS0ij+86V5rKkvUuJExBwsMkCAwEAAaNmMGQwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFK2puiGrIIEhEPwWZ4HHYAX76nolMB8GA1UdIwQYMBaAFK2puiGrIIEhEPwWZ4HHYAX76nolMA0GCSqGSIb3DQEBCwUAA4IBAQClblc+e8eQxMH6DajMZZs0uMrBkq1tZ2zwQEVuXb+V4uOF4Csdg74huqhaO8ZfUG4bwvrJPhHwRhaoftJk7pSEhbGYQTKQm10SielgGJTbr74t4hxND1GC5qtCySHjlBFWcByAYhS9iyvS1DJ/oB4GOh7Wk1z0tHdUWSs8IBwqbDDHlt4D8+9ipg1m8kh4+2zOsCTZPRZ6Ptodtrk70kYIUXanopP/6qt8vWQ5SOHsqou+T9sFRsqrg6TlQFFcw8VJQjp+l/Q4m8zgnyLL8Kz0afp63EDLWl+FJQmsuxit/fHorMZj+rggs2Eti0w/bRCxd62UHcWQ9JsZAz3cS4YJ"

    private static let leafDERBase64 =
        "MIIDqzCCApOgAwIBAgIDJwACMA0GCSqGSIb3DQEBCwUAME0xJjAkBgNVBAMMHUNpbmRlcjI3IExvY2FsIFRlc3QgUm9vdCAyMDI2MSMwIQYDVQQKDBpDaW5kZXIyNyBTZWN1cml0eSBSZXNlYXJjaDAeFw0yMDAxMDEwMDAwMDBaFw0zNTAxMDEwMDAwMDBaME0xGTAXBgNVBAMMEGNpbmRlcjI3LmludmFsaWQxMDAuBgNVBAoMJ0NpbmRlcjI3IFNlY3VyaXR5IFJlc2VhcmNoIFRlc3QgRml4dHVyZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKm91yXXLZfSD1JN/7gf+tACrXRCLlKu9XnrNpOugrEK6aCnex/tD2MhqKn8UW/P3G7E6+NHYbVWglWp9KLWkm+R3zpW0JowtFPP7QFHBoiikWICfy32nVA4NZgJbzhMPAa9TFn0zdIpGKVCd4qqwQBgLAMKV8ADwtjYvNE0TDPhU+33HYFYndyZd+XwzzBMkOyxy3FxUx078U6C1HZ4t3mSsXBOzLd9mq/JnHyLyok9o6dw4V0jbacPpoGEF8fo3L7bsnHvcRU+nLgisMsDQrX6DcBbkm3mqEHl97mX8NVRr8QGocpkF/kXf7UxUN9T+uyL8IqOEDugcuGQvgDcBFMCAwEAAaOBkzCBkDAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAbBgNVHREEFDASghBjaW5kZXIyNy5pbnZhbGlkMB0GA1UdDgQWBBRKKVvLv2dYDkfUheZbFOEqsHl7WTAfBgNVHSMEGDAWgBStqbohqyCBIRD8FmeBx2AF++p6JTANBgkqhkiG9w0BAQsFAAOCAQEAlQONaUCfKD8xjy6p4WlDzVTHPFjfefg5F82DfkKw+aYD2Fs8XTq2bPocYrhSHEy9uh9frFmT/h7IOXKW2gPL0sLHqIW2dJR4JcyYsW44z/krHk6sUOxpRSHbUK4plRS4Z9K4V8U1UepqXbfHczlyB+tLC6uFKMnKjz+ThsynNJ7nI1ZoKY0nH+i80I4r8YO/3Pm8K9PESrIkdehpZPtcje/EhehXRuUweonPkqh5lv1+z6eh3KUOYSJaw4epHcEgV/2yBo4QU8EZ95+ZraTp861WHPhBF7nUQXC/yWgfdTgqYe54T7fYv0uWnYLF0b9QbWbWACCfK7rfCcwjowpHRw=="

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
                errorDescription: "SecTrustCreateWithCertificates failed.",
                errorDomain: nil,
                errorCode: nil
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
            errorDescription: errorText,
            errorDomain: evaluationError.map { String(describing: CFErrorGetDomain($0)) },
            errorCode: evaluationError.map { CFErrorGetCode($0) }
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
            "  trustResult=\(value.trustResult.map { String($0.rawValue) } ?? "not-available")",
            "  evaluationErrorDomain=\(value.errorDomain ?? "none")",
            "  evaluationErrorCode=\(value.errorCode.map { String($0) } ?? "none")"
        ]
        if let error = value.errorDescription {
            lines.append("  evaluationError=\(error)")
        }
        return lines.joined(separator: "\n")
    }
}
