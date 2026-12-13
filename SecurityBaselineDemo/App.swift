import SwiftUI

@main
struct SecurityFrameworkBaselineApp: App {
    var body: some Scene {
        WindowGroup {
            SecurityFrameworkBaselineView()
                .preferredColorScheme(.dark)
        }
    }
}

struct SecurityFrameworkBaselineView: View {
    @State private var report: SecurityFrameworkDiagnostics.Report?
    @State private var isRunning = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Offline certificate-trust baseline")
                        .font(.title2.bold())

                    Text("This diagnostic uses public Security.framework APIs and a bundled synthetic certificate chain. It does not reproduce CVE-2026-112652, bypass code signing, or install TrollStore.")
                        .font(.body)
                        .foregroundStyle(.secondary)

                    Button {
                        runBaseline()
                    } label: {
                        HStack {
                            if isRunning {
                                ProgressView().tint(.white)
                            } else {
                                Image(systemName: "checkmark.shield.fill")
                            }
                            Text(isRunning ? "Running…" : "Run trust baseline")
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isRunning)

                    if let report {
                        VStack(alignment: .leading, spacing: 10) {
                            Text(report.passed ? "BASELINE PASS" : "CHECK REQUIRED")
                                .font(.headline)
                                .foregroundStyle(report.passed ? .green : .orange)

                            ForEach(Array(report.lines.enumerated()), id: \.offset) { entry in
                                Text(entry.element)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }

                            Divider()

                            ForEach(Array(report.evidence.enumerated()), id: \.offset) { entry in
                                Text(entry.element)
                                    .font(.system(.caption2, design: .monospaced))
                                    .textSelection(.enabled)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding()
                        .background(.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))
                    }
                }
                .padding()
            }
            .navigationTitle("Security.framework")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private func runBaseline() {
        guard !isRunning else { return }
        isRunning = true
        DispatchQueue.global(qos: .userInitiated).async {
            let result = SecurityFrameworkDiagnostics.run()
            DispatchQueue.main.async {
                report = result
                isRunning = false
            }
        }
    }
}
