import ApassyMacKit
import SwiftUI

struct HistoryRoot: View, AppDomain {
    static let isAvailable = false

    let session: SessionModel
    var filter: String?

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }

    var body: some View { EmptyView() }
}
