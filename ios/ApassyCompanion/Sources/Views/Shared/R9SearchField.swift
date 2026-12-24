import SwiftUI
import UIKit

/// The search field of a list: 44 points high, with "Done" at its right while it is in use. It never
/// takes the keyboard by itself.
struct R9SearchField: View {
    @Binding var text: String
    @Binding var isEditing: Bool
    let prompt: String
    /// "Done" is there also before the first tap: the Search tab.
    var alwaysOffersDone = false
    /// After "Done" cleared the text and closed the keyboard.
    let onDone: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
        HStack(spacing: 8) {
            NativeSearchField(text: $text, isEditing: $isEditing, prompt: prompt)
                // Its own height: without this it takes every point that the list offers.
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 8)
                .frame(minHeight: 44)
                .background(R9.raised, in: shape)
                .overlay {
                    shape.strokeBorder(isEditing ? R9.outline : .clear, lineWidth: 1).allowsHitTesting(false)
                }
            if isEditing || alwaysOffersDone || !text.isEmpty {
                Button("Done") {
                    text = ""
                    isEditing = false
                    onDone()
                }
                .buttonStyle(.plain)
                .font(.body)
                .foregroundStyle(R9.link)
                .frame(minWidth: 56, minHeight: 44)
                .contentShape(.rect)
                .accessibilityIdentifier("library.search.done")
            }
        }
        .animation(reduceMotion ? nil : .snappy, value: isEditing)
    }
}

/// The search field of the system without its own background: the magnifier, the clear button, and
/// what VoiceOver says come from it.
private struct NativeSearchField: UIViewRepresentable {
    @Binding var text: String
    @Binding var isEditing: Bool
    let prompt: String

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    /// Outside a search bar the system calls it a plain text field, so VoiceOver would not say "search field".
    private final class Field: UISearchTextField {
        override var accessibilityTraits: UIAccessibilityTraits {
            get { super.accessibilityTraits.union(.searchField) }
            set { super.accessibilityTraits = newValue }
        }
    }

    func makeUIView(context: Context) -> UISearchTextField {
        let field = Field()
        field.accessibilityIdentifier = "library.search.field"
        field.borderStyle = .none
        field.backgroundColor = .clear
        field.font = .preferredFont(forTextStyle: .body)
        field.adjustsFontForContentSizeCategory = true
        field.textColor = UIColor(R9.fg)
        field.tintColor = UIColor(R9.link)
        field.leftView?.tintColor = UIColor(R9.mut)
        field.returnKeyType = .search
        field.autocorrectionType = .no
        field.autocapitalizationType = .none
        field.delegate = context.coordinator
        field.addTarget(context.coordinator, action: #selector(Coordinator.changed(_:)), for: .editingChanged)
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        return field
    }

    func updateUIView(_ field: UISearchTextField, context: Context) {
        context.coordinator.parent = self
        if field.text != text { field.text = text }
        if field.placeholder != prompt {
            field.attributedPlaceholder = NSAttributedString(
                string: prompt, attributes: [.foregroundColor: UIColor(R9.mut)])
        }
        if !isEditing, field.isFirstResponder, context.coordinator.hasBegun { field.resignFirstResponder() }
    }

    @MainActor
    final class Coordinator: NSObject, UITextFieldDelegate {
        var parent: NativeSearchField
        /// The binding knows about the focus: "not editing" then means that "Done" ended it.
        var hasBegun = false

        init(_ parent: NativeSearchField) { self.parent = parent }

        @objc func changed(_ field: UISearchTextField) { parent.text = field.text ?? "" }

        func textFieldDidBeginEditing(_ textField: UITextField) {
            parent.isEditing = true
            hasBegun = true
        }

        func textFieldDidEndEditing(_ textField: UITextField) {
            hasBegun = false
            parent.isEditing = false
        }

        func textFieldShouldReturn(_ textField: UITextField) -> Bool {
            textField.resignFirstResponder()
            return true
        }
    }
}
