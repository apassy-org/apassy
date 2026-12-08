import SwiftUI

struct RemoteRoot: View, AppDomain {
    var body: some View { EmptyView() }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }
}
