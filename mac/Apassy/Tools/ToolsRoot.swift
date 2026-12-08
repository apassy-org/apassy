import ApassyMacKit
import SwiftUI

struct ToolsRoot: View, AppDomain {
    static let isAvailable = ToolsDomain.isAvailable

    var body: some View { EmptyView() }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }
}
