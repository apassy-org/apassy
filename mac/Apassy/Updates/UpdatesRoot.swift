import SwiftUI

struct UpdatesRoot: View, AppDomain {
    static let isAvailable = false

    var body: some View { EmptyView() }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }
}
