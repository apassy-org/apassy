import ApassyVaultKit
import SwiftUI

/// The caller retains the exact displayed question snapshot through Send.
struct DismissCommentSheet: View {
    let send: (RemoteAnswer) -> Void
    @State private var comment = ""
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    TextField("Comment to the agent", text: $comment, axis: .vertical)
                        .lineLimit(3...8)
                        .foregroundStyle(R9.fg)
                        .padding(12)
                        .background(R9.raised, in: .rect(cornerRadius: 9, style: .continuous))
                        .onChange(of: comment) { _, value in
                            comment = String(String.UnicodeScalarView(value.unicodeScalars.prefix(500)))
                        }
                    Text("\(comment.unicodeScalars.count)/500 characters")
                        .font(.footnote).foregroundStyle(R9.mut)
                }
                .padding(R9.inset)
            }
            .background(R9.panel)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                Button("Deny", role: .destructive) {
                    send(RemoteAnswer(kind: .denyWithComment, comment: comment))
                    dismiss()
                }
                .buttonStyle(R9PrimaryButtonStyle())
                .padding(.horizontal, R9.inset)
                .padding(.vertical, 8)
                .background(R9.panel)
            }
            .navigationTitle("Deny with comment")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}
