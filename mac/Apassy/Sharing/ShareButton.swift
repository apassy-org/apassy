import ApassyMacKit
import SwiftUI

struct ShareButton: View {
    let id: Int64
    let name: String
    let kind: CredentialKind
    var archived = false

    init(item: ItemDetails) {
        id = item.id
        name = item.name
        kind = item.kind
        archived = item.archived
    }

    init(item: ItemSummary) {
        id = item.id
        name = item.name
        kind = item.kind
    }

    @Environment(SharingPresentation.self) private var presentation: SharingPresentation?
    @Environment(SharingModel.self) private var sharing: SharingModel?

    var body: some View {
        if let presentation, let sharing, !archived {
            Button("Share…") {
                presentation.sheet = .share(.init(target: .item(id), name: name, icon: kind.icon))
            }
            .disabled(sharing.isWorking)
        }
    }
}

#if DEBUG
#Preview("Share button · Light") {
    SharingPreview { session, _ in
        if let item = session.selectedItem { ShareButton(item: item) }
    }
    .padding()
    .preferredColorScheme(.light)
}

#Preview("Share button · Dark") {
    SharingPreview { session, _ in
        if let item = session.selectedItem { ShareButton(item: item) }
    }
    .padding()
    .preferredColorScheme(.dark)
}
#endif
