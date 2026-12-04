import Foundation

public enum HistoryPresentation {
    public enum Day: String, CaseIterable, Sendable {
        case today = "Today"
        case yesterday = "Yesterday"
        case earlier = "Earlier"
    }

    public struct Group: Sendable {
        public let day: Day
        public let entries: [HistoryEntry]
    }

    public static func status(_ outcome: HistoryOutcome, device: String?) -> (label: String, tone: Tone) {
        switch outcome {
        case .allowedByBouncer: ("Allowed automatically", .success)
        case .allowedByYou: ("Allowed by you", .success)
        case .allowedOn: (device.map { "Allowed on \($0)" } ?? "Allowed", .success)
        case .deniedByYou: ("Denied by you", .neutral)
        case .deniedOn: (device.map { "Denied on \($0)" } ?? "Denied", .neutral)
        case .deniedByBouncer, .denied, .notAllowed: ("Denied automatically", .neutral)
        case .tokenExpired: ("Token expired", .neutral)
        case .noAnswer, .timedOut: ("Expired", .warning)
        case .invalidated: ("Request invalidated", .warning)
        case .anotherQuestionPending: ("Another question was pending", .warning)
        case .failed: ("Request failed", .warning)
        case .other: ("Unknown outcome", .neutral)
        }
    }

    public static func groups(
        _ entries: [HistoryEntry], calendar: Calendar, now: Date
    ) -> [Group] {
        let today = calendar.startOfDay(for: now)
        let yesterday = calendar.date(byAdding: .day, value: -1, to: today) ?? today
        let byDay = Dictionary(grouping: entries) { entry -> Day in
            let at = Date(timeIntervalSince1970: entry.at)
            if at >= today { return .today }
            if at >= yesterday { return .yesterday }
            return .earlier
        }
        return Day.allCases.compactMap { day in
            byDay[day].map { Group(day: day, entries: $0) }
        }
    }

    static func timestamp(_ at: TimeInterval, calendar: Calendar, now: Date) -> String {
        let date = Date(timeIntervalSince1970: at)
        var format = Date.FormatStyle.dateTime.hour().minute()
        if date < calendar.startOfDay(for: now) {
            format = format.month(.abbreviated).day()
        }
        format.calendar = calendar
        format.timeZone = calendar.timeZone
        return date.formatted(format)
    }
}
