import ApassyMacKit
import SwiftUI

struct MenuBarRoot: View, AppDomain {
    static let isAvailable = false

    let session: SessionModel
    let questions: QuestionsModel
    let summon: (UInt64?) -> Void

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }

    var body: some View { EmptyView() }
}
