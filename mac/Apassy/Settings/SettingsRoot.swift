import ApassyMacKit
import SwiftUI

struct SettingsRoot: View, AppDomain {
    static let isAvailable = false

    let session: SessionModel

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }

    var body: some View { EmptyView() }
}
