import ApassyMacKit
import SwiftUI

struct ConnectRoot: View, AppDomain {
    static let isAvailable = ConnectDomain.isAvailable

    var body: some View { EmptyView() }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }
}
