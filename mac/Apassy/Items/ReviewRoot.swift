import ApassyMacKit
import SwiftUI

struct ReviewRoot: AppDomain {
    private static var current: ReviewModel?

    static func start(_ context: DomainContext) {
        model(for: context).refresh()
    }

    static func receive(_ event: CoreEvent) async {
        current?.receive(event)
    }

    static func stop() {
        current?.stop()
        current = nil
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        ReviewEnvironment(model: model(for: context))
    }

    private static func model(for context: DomainContext) -> ReviewModel {
        if let current { return current }
        let model = ReviewModel(core: context.core)
        current = model
        return model
    }

    private struct ReviewEnvironment: ViewModifier {
        let model: ReviewModel

        func body(content: Content) -> some View { content.environment(model) }
    }
}
