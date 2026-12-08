import ApassyMacKit
import SwiftUI

struct UpdatesRoot: View, AppDomain {
    static let isAvailable = UpdatesDomain.isAvailable

    var body: some View { EmptyView() }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }
}
