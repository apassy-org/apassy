import SwiftUI

struct ReviewRoot: AppDomain {
    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }
}
