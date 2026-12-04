import ApassyMacKit
import SwiftUI

struct ItemActions: View, AppDomain {
    let session: SessionModel
    let item: ItemDetails

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }

    var body: some View { EmptyView() }
}

struct NewCredentialControl: ViewModifier {
    let session: SessionModel

    func body(content: Content) -> some View { content }
}
