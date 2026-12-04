import ApassyMacKit
import SwiftUI

struct MenuBarRoot: View {
    static let isAvailable = false

    let session: SessionModel
    let questions: QuestionsModel
    let summon: (UInt64?) -> Void

    var body: some View { EmptyView() }
}
