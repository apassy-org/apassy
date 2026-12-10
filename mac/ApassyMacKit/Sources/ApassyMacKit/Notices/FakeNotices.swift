import Foundation

extension FakeTransport {
    static let noticesHandlers: [String: Handler] = [
        "notices": { transport, _ in
            try transport.success(NoticeList(notices: transport.syntheticNotices))
        },
        "notice_dismiss": { transport, data in
            guard let request = try? JSONDecoder().decode(NoticeDismiss.self, from: data) else {
                return try transport.failure("invalid_input", "The request is invalid or has a missing field.")
            }
            transport.setNotices(transport.syntheticNotices.filter { $0.id != request.id })
            return try transport.success(EmptyResult())
        },
    ]

    public func setNotices(_ notices: [Notice]) {
        guard notices != syntheticNotices else { return }
        syntheticNotices = notices
        emit(topics: ["notices"])
    }
}
