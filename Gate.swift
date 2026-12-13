import SwiftUI

// MARK: - Launch gate
//
// The legacy exploit workbench is meaningful only below 27.2. On 27.2+ it stays hidden;
// a separate diagnostics-only screen exposes the offline Security.framework baseline.

enum VersionGate {
    enum Result {
        case supported(major: Int, minor: Int, patch: Int, build: String)
        case diagnosticsOnly(major: Int, minor: Int, patch: Int, build: String)
        case unsupported(major: Int, minor: Int, patch: Int, build: String)
    }

    /// "27.0" for a zero patch, "27.0.1" when there is one. The patch is part of the
    /// answer — a 27.0.1 device that reports "27.0" is a false reading.
    static func versionString(major: Int, minor: Int, patch: Int) -> String {
        patch != 0 ? "\(major).\(minor).\(patch)" : "\(major).\(minor)"
    }

    static func evaluate() -> Result {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        let build = sysctlString("kern.osversion") ?? "—"

        // On 27.2 and later, do not expose the legacy exploit workbench. A separate
        // diagnostics-only screen is allowed so the read-only Security.framework
        // baseline can be collected without enabling any of the old CVE modules.
        if v.majorVersion > 27 || (v.majorVersion == 27 && v.minorVersion >= 2) {
            return .diagnosticsOnly(major: v.majorVersion, minor: v.minorVersion,
                                    patch: v.patchVersion, build: build)
        }

        // Supported window: 17.0 through 27.1.
        //
        // The lower bound is the app's own deployment target — below 17.0 the binary will
        // not launch at all, so it cannot be reached from here. Between 17.0 and 26.x the
        // fix window has not happened yet, so every primitive in this build is live. 27.0
        // and 27.1 sit immediately before the 27.2 gate wave and are the primary targets.
        // From 27.2 onward every check these primitives demonstrate already shipped.
        let supported: Bool
        if v.majorVersion < 17 {
            supported = false                      // below the deployment target
        } else if v.majorVersion < 27 {
            supported = true                       // 17.0 … 26.x — fixes not yet shipped
        } else if v.majorVersion == 27 {
            supported = v.minorVersion < 2         // 27.0, 27.1
        } else {
            supported = false                      // 27.2+ / 28+ — patched
        }
        // An explicit override exists for research builds where the version string lies.
        if ProcessInfo.processInfo.environment["CINDER27_FORCE_GATE"] == "1" {
            return .supported(major: v.majorVersion, minor: v.minorVersion, patch: v.patchVersion, build: build)
        }
        return supported
            ? .supported(major: v.majorVersion, minor: v.minorVersion, patch: v.patchVersion, build: build)
            : .unsupported(major: v.majorVersion, minor: v.minorVersion, patch: v.patchVersion, build: build)
    }

    static var isSupported: Bool {
        if case .supported = evaluate() { return true }
        return false
    }
}

struct GateView: View {
    @State private var phase: Phase = .checking
    @State private var entered = false

    enum Phase {
        case checking
        case supported(major: Int, minor: Int, patch: Int, build: String)
        case diagnosticsOnly(major: Int, minor: Int, patch: Int, build: String)
        case unsupported(major: Int, minor: Int, patch: Int, build: String)
    }

    var body: some View {
        ZStack {
            T.bg.ignoresSafeArea()

            if entered {
                switch phase {
                case let .supported(major, minor, patch, build):
                    RootView()
                        .environment(\.gateInfo, GateInfo(major: major, minor: minor, patch: patch, build: build))
                        .transition(.opacity)
                case let .diagnosticsOnly(_, _, _, build):
                    SecurityDiagnosticsOnlyView(build: build) { entered = false }
                        .transition(.opacity)
                case .checking, .unsupported:
                    content.transition(.opacity)
                }
            } else {
                content.transition(.opacity)
            }
        }
        .animation(.easeInOut(duration: 0.25), value: entered)
        .onAppear(perform: check)
        .onChange(of: phaseText) { _, _ in
            // Headless harness: CINDER27_AUTOENTER=1 walks through the gate so tab
            // screenshots and autoruns do not need a tap.
            if ProcessInfo.processInfo.environment["CINDER27_AUTOENTER"] == "1", !entered {
                switch phase {
                case .supported, .diagnosticsOnly:
                    entered = true
                case .checking, .unsupported:
                    break
                }
            }
        }
    }

    @ViewBuilder
    private var content: some View {
        VStack(spacing: 22) {
            Spacer()

            VStack(spacing: 10) {
                Text("Cinder27")
                    .font(.system(size: 34, weight: .bold, design: .rounded))
                    .foregroundColor(.white)
                Text(t("ov.headline"))
                    .font(.system(size: 13, weight: .medium, design: .rounded))
                    .foregroundColor(.white.opacity(0.4))
                    .multilineTextAlignment(.center)
            }

            switch phase {
            case .checking:
                VStack(spacing: 12) {
                    ProgressView().tint(T.ember)
                    Text(t("gate.checking"))
                        .font(T.body).foregroundColor(.white.opacity(0.5))
                }
                .padding(.top, 20)

            case let .supported(major, minor, patch, build):
                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 8) {
                            Image(systemName: "checkmark.seal.fill")
                                .font(.system(size: 14))
                                .foregroundColor(T.good)
                            Text(t("gate.supported"))
                                .font(.system(size: 15, weight: .semibold, design: .rounded))
                                .foregroundColor(T.good)
                        }
                        KeyValueRow(key: t("gate.detected"), value: VersionGate.versionString(major: major, minor: minor, patch: patch))
                        KeyValueRow(key: t("gate.build"), value: build)
                        KeyValueRow(key: t("gate.required"), value: "17.0 – 27.1")
                    }
                }
                .padding(.horizontal, 24)

                RunButton(title: t("gate.enter"), systemImage: "arrow.right.circle.fill", tint: T.ember) {
                    entered = true
                }
                .padding(.horizontal, 24)

            case let .diagnosticsOnly(major, minor, patch, build):
                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 8) {
                            Image(systemName: "checkmark.shield.fill")
                                .font(.system(size: 14))
                                .foregroundColor(T.info)
                            Text(t("gate.diagnosticsOnly.title"))
                                .font(.system(size: 15, weight: .semibold, design: .rounded))
                                .foregroundColor(T.info)
                        }
                        KeyValueRow(key: t("gate.detected"), value: VersionGate.versionString(major: major, minor: minor, patch: patch))
                        KeyValueRow(key: t("gate.build"), value: build)
                        Text(t("gate.diagnosticsOnly.body"))
                            .font(T.body)
                            .foregroundColor(.white.opacity(0.62))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.horizontal, 24)

                RunButton(title: t("gate.diagnosticsOnly.enter"), systemImage: "checkmark.shield", tint: T.info) {
                    entered = true
                }
                .padding(.horizontal, 24)

            case let .unsupported(major, minor, patch, build):
                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 8) {
                            Image(systemName: "xmark.octagon.fill")
                                .font(.system(size: 14))
                                .foregroundColor(T.bad)
                            Text(t("gate.unsupported.title"))
                                .font(.system(size: 15, weight: .semibold, design: .rounded))
                                .foregroundColor(T.bad)
                        }
                        KeyValueRow(key: t("gate.detected"), value: VersionGate.versionString(major: major, minor: minor, patch: patch), tint: T.bad)
                        KeyValueRow(key: t("gate.build"), value: build)
                        KeyValueRow(key: t("gate.required"), value: "17.0 – 27.1")
                        Divider().overlay(T.stroke)
                        Text(t("gate.unsupported.body"))
                            .font(T.body)
                            .foregroundColor(.white.opacity(0.62))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.horizontal, 24)

                RunButton(title: t("gate.recheck"), systemImage: "arrow.clockwise", tint: T.info) {
                    check()
                }
                .padding(.horizontal, 24)
            }

            Spacer()

            Text("Cinder27 · \(Lang.resolved.native)")
                .font(T.tiny)
                .foregroundColor(.white.opacity(0.22))
                .padding(.bottom, 18)
        }
    }

    private var phaseText: String {
        switch phase {
        case .checking: return "checking"
        case let .supported(m, n, p, _): return "ok-\(m).\(n).\(p)"
        case let .diagnosticsOnly(m, n, p, _): return "diag-\(m).\(n).\(p)"
        case let .unsupported(m, n, p, _): return "no-\(m).\(n).\(p)"
        }
    }

    private func check() {
        phase = .checking
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.45) {
            switch VersionGate.evaluate() {
            case let .supported(major, minor, patch, build):
                phase = .supported(major: major, minor: minor, patch: patch, build: build)
            case let .diagnosticsOnly(major, minor, patch, build):
                phase = .diagnosticsOnly(major: major, minor: minor, patch: patch, build: build)
            case let .unsupported(major, minor, patch, build):
                phase = .unsupported(major: major, minor: minor, patch: patch, build: build)
            }
        }
    }
}

struct GateInfo {
    let major: Int
    let minor: Int
    let patch: Int
    let build: String

    /// The full detected version, patch included — what the gate actually read.
    var osVersion: String { VersionGate.versionString(major: major, minor: minor, patch: patch) }
}

private struct GateInfoKey: EnvironmentKey {
    static let defaultValue = GateInfo(major: 0, minor: 0, patch: 0, build: "—")
}

extension EnvironmentValues {
    var gateInfo: GateInfo {
        get { self[GateInfoKey.self] }
        set { self[GateInfoKey.self] = newValue }
    }
}


// MARK: - Patched-build diagnostics-only screen

/// iOS 27.2+ can access only this read-only trust baseline. The legacy exploit
/// workbench remains behind the 17.0–27.1 version gate.
struct SecurityDiagnosticsOnlyView: View {
    @EnvironmentObject private var engine: LabEngine
    let build: String
    let onBack: () -> Void

    private let moduleID = "security.certificate-baseline"

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 14) {
                    Card {
                        VStack(alignment: .leading, spacing: 8) {
                            SectionLabel(text: "Security.framework")
                            Text(t("security.diag.scope"))
                                .font(T.body)
                                .foregroundColor(.white.opacity(0.72))
                                .fixedSize(horizontal: false, vertical: true)
                            KeyValueRow(key: t("gate.build"), value: build)
                            KeyValueRow(key: t("security.diag.hardware"),
                                        value: DeviceModel.current().machine)
                        }
                    }

                    if let outcome = engine.outcome(for: moduleID) {
                        Card {
                            VStack(alignment: .leading, spacing: 8) {
                                SectionLabel(text: t("security.diag.result"))
                                Text(outcome.headline)
                                    .font(.system(size: 15, weight: .semibold, design: .rounded))
                                    .foregroundColor(outcome.failed ? T.bad : T.good)
                                Text(outcome.detail)
                                    .font(T.monoSm)
                                    .foregroundColor(.white.opacity(0.68))
                                    .fixedSize(horizontal: false, vertical: true)
                                ForEach(Array(outcome.evidence.enumerated()), id: \.offset) { _, line in
                                    Text("· \(line)")
                                        .font(T.monoSm)
                                        .foregroundColor(.white.opacity(0.42))
                                }
                            }
                        }
                    }

                    RunButton(
                        title: engine.running.contains(moduleID) ? t("security.diag.running") : t("security.diag.run"),
                        systemImage: "checkmark.shield.fill",
                        tint: T.info,
                        disabled: engine.running.contains(moduleID)
                    ) {
                        if let module = Catalog.byID[moduleID] {
                            engine.run(module)
                        }
                    }

                    Text(t("security.diag.warning"))
                        .font(T.tiny)
                        .foregroundColor(.white.opacity(0.34))
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(16)
            }
            .background(T.bg.ignoresSafeArea())
            .navigationTitle(t("security.diag.title"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(t("security.diag.back"), action: onBack).tint(T.info)
                }
            }
        }
    }
}
