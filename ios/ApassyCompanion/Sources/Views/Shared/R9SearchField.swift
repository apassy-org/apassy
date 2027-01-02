import SwiftUI

/// The search field of a list: 44 points high, with "Done" at its right while it is in use. It never
/// takes the keyboard by itself.
struct R9SearchField: View {
    @Binding var text: String
    /// For the list only: true while the field has the keyboard. The field does not read it. A field
    /// of UIKit that gave up the keyboard while SwiftUI updated it made the views update without end.
    @Binding var isEditing: Bool
    let prompt: String
    /// "Done" is there also before the first tap: a field that the owner opened and can close.
    var alwaysOffersDone = false
    /// After "Done" cleared the text and closed the keyboard.
    let onDone: () -> Void
    @FocusState private var isFocused: Bool
    @ScaledMetric(relativeTo: .body) private var iconSize: CGFloat = 17
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// Also after Return closed the keyboard: the words still narrow the list.
    private var isActive: Bool { isFocused || !text.isEmpty }

    var body: some View {
        HStack(spacing: 8) {
            field
            if isActive || alwaysOffersDone {
                Button("Done") {
                    text = ""
                    isFocused = false
                    isEditing = false
                    onDone()
                }
                .buttonStyle(.plain)
                .font(.body)
                // The typed words need the width more than the controls around them.
                .dynamicTypeSize(...DynamicTypeSize.accessibility1)
                .foregroundStyle(R9.link)
                .frame(minWidth: 56, minHeight: 44)
                .contentShape(.rect)
                .accessibilityIdentifier("library.search.done")
            }
        }
        .animation(reduceMotion ? nil : .snappy, value: isActive)
        .onChange(of: isFocused) { _, focused in isEditing = focused }
    }

    private var field: some View {
        let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
        return HStack(spacing: 9) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: min(iconSize, 26)))
                .foregroundStyle(isActive ? R9.link : R9.mut)
                .accessibilityHidden(true)
            TextField(prompt, text: $text, prompt: Text(prompt).foregroundStyle(R9.mut))
                .font(.body)
                .foregroundStyle(R9.fg)
                .tint(R9.link)
                .focused($isFocused)
                .submitLabel(.search)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .frame(maxWidth: .infinity, minHeight: 44)
                .accessibilityAddTraits(.isSearchField)
                .accessibilityIdentifier("library.search.field")
            if !text.isEmpty {
                Button {
                    text = ""
                    isFocused = true
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: min(iconSize, 26) - 3))
                        .foregroundStyle(R9.mut)
                        .frame(width: 44, height: 44)
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear search")
                .accessibilityIdentifier("library.search.clear")
            }
        }
        .padding(.leading, 13)
        .padding(.trailing, text.isEmpty ? 13 : 0)
        .background(isActive ? R9.panel : R9.raised, in: shape)
        .overlay {
            shape.strokeBorder(isActive ? R9.outline : .clear, lineWidth: 1).allowsHitTesting(false)
        }
        // The magnifier and the margins open the keyboard too.
        .contentShape(shape)
        .onTapGesture { isFocused = true }
    }
}
