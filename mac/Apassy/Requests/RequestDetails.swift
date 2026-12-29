import ApassyMacKit
import SwiftUI

/// The technical facts of a request, one click away.
struct RequestDetails: View {
    let details: [RequestSummary.Detail]
    let remarks: [String]
    @State var isOpen = false

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            Button { isOpen.toggle() } label: {
                HStack(spacing: 3) {
                    Text("Details").font(.system(size: 13))
                    Icon(name: "chevron-right", size: 13).rotationEffect(.degrees(isOpen ? 90 : 0))
                }
                .foregroundStyle(R9.mut)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityValue(isOpen ? "Expanded" : "Collapsed")
            if isOpen {
                // Half a row shows at the end, so the owner sees that there is more.
                RequestScrollBox(maxHeight: 187) {
                    VStack(alignment: .leading, spacing: DS.s1_5) {
                        ForEach(Array(details.enumerated()), id: \.offset) { _, detail in row(detail) }
                        ForEach(Array(remarks.enumerated()), id: \.offset) { _, remark in
                            Text(verbatim: remark)
                                .foregroundStyle(R9.mut)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .font(.system(size: 13))
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func row(_ detail: RequestSummary.Detail) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
            Text(verbatim: detail.label).foregroundStyle(R9.mut).frame(width: 128, alignment: .leading)
            Text(verbatim: detail.value)
                .foregroundStyle(R9.fg)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .combine)
    }
}
