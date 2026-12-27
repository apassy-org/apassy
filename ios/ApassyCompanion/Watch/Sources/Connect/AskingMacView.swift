import SwiftUI

/// The iPhone asked for this watch through Apassy Connect: a Mac must allow it. The Mac shows the key
/// of the iPhone to compare, so this screen has no words.
struct AskingMacView: View {
    /// What the watch waits for, when it is not the Mac.
    let note: String?
    let onCancel: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                Text("Allow on your Mac")
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                Text("On your Mac, open Settings › Devices and choose Allow…")
                if let note {
                    Label {
                        Text(verbatim: note)
                    } icon: {
                        Image(systemName: "exclamationmark.triangle")
                    }
                    .font(.footnote)
                } else {
                    Label("Waiting for your Mac", systemImage: "laptopcomputer")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Text("Keep Apassy open on your iPhone.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            // The margins of watchOS: the text keeps clear of the rounded edges of the screen.
            .scenePadding(.horizontal)
        }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button("Cancel", role: .cancel, action: onCancel)
            }
        }
    }
}

/// Cancel of that request: the iPhone takes it back. The keys of this watch stay until it answered.
struct CancellingAskView: View {
    /// Why the request is not cancelled yet; nil while the iPhone works.
    let problem: String?
    let onRetry: () -> Void
    let onLeave: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                if let problem {
                    Text("Not cancelled yet")
                        .font(.headline)
                        .accessibilityAddTraits(.isHeader)
                    Label {
                        Text(verbatim: problem)
                    } icon: {
                        Image(systemName: "exclamationmark.triangle")
                    }
                    .font(.footnote)
                    Button("Try Again", action: onRetry)
                } else {
                    ProgressView("Cancelling…")
                        .frame(maxWidth: .infinity)
                }
                Button("Stop Without Cancelling", role: .destructive, action: onLeave)
                Text("This watch then forgets its new keys.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            // The margins of watchOS: the text keeps clear of the rounded edges of the screen.
            .scenePadding(.horizontal)
        }
    }
}

#Preview {
    NavigationStack { AskingMacView(note: nil) {} }
}

#Preview("Not cancelled") {
    NavigationStack {
        CancellingAskView(problem: "Open Apassy on your iPhone and unlock it.", onRetry: {}, onLeave: {})
    }
}

#Preview("iPhone locked") {
    NavigationStack { AskingMacView(note: "Open Apassy on your iPhone.") {} }
}
