import SwiftUI

struct CardsRoot: AppDomain {
    static func inject(_ context: DomainContext) -> some ViewModifier {
        EmptyDomainModifier()
    }
}
