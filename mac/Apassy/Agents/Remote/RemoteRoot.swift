import SwiftUI

struct RemoteRoot: AppDomain {
    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }
}
