import Foundation

public enum EffectSentence {
    public static func make(
        name: String, count: Int? = nil, options: LinkOptions,
        now: Date = .now, locale: Locale = .current, timeZone: TimeZone = .current
    ) -> String {
        let until = date(now.addingTimeInterval(TimeInterval(options.expiry.rawValue)), locale: locale, timeZone: timeZone)
        let sentence: String
        if let emails = options.emails {
            if let first = emails.first {
                let others = emails.count - 1
                let domainLength = first.lastIndex(of: "@").map { first[$0...].count } ?? 20
                let address = shortened(first, tailLength: min(max(20, domainLength), 30))
                let audience = others == 0 ? address : "\(address) and \(others) more"
                sentence = "Only \(audience) can open the link, until \(until)."
            } else {
                sentence = "Only the e-mail addresses you enter can open the link, until \(until)."
            }
        } else if let count {
            let credentials = count == 1 ? "credential" : "credentials"
            sentence = "Anyone with the link can open the \(count) \(credentials) in \(shortened(name)) until \(until)."
        } else {
            sentence = "Anyone with the link can open \(shortened(name)) until \(until)."
        }
        return sentence + (options.oneTime ? " It opens one time." : "")
    }

    private static func shortened(_ value: String, tailLength: Int = 20) -> String {
        guard value.count > 40 else { return value }
        return value.prefix(39 - tailLength) + "…" + value.suffix(tailLength)
    }

    public static func date(
        _ date: Date, locale: Locale = .current, timeZone: TimeZone = .current
    ) -> String {
        let formatter = DateFormatter()
        formatter.locale = locale
        formatter.timeZone = timeZone
        formatter.setLocalizedDateFormatFromTemplate("MMMd")
        return formatter.string(from: date)
    }
}
