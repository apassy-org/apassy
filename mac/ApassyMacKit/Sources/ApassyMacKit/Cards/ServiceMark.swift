import Foundation

/// The mark of the service that the name of a credential names, with the colors of the design. The
/// iPhone app has the same table (`ProviderTileStyle`).
public struct ServiceMark: Equatable, Sendable {
    /// A word of its own in the name.
    let needle: String
    /// The image in Assets.xcassets/Marks (Simple Icons).
    public let asset: String
    /// The color of the tile and of the mark, as 0xRRGGBB.
    public let fill: UInt32
    public let ink: UInt32

    private init(_ needle: String, _ asset: String, fill: UInt32, ink: UInt32 = 0xffffff) {
        self.needle = needle
        self.asset = asset
        self.fill = fill
        self.ink = ink
    }

    /// PostgreSQL is first: the name of another provider does not hide it.
    static let all: [ServiceMark] = [
        ServiceMark("postgres", "mark-postgresql", fill: 0x336791),
        ServiceMark("postgresql", "mark-postgresql", fill: 0x336791),
        ServiceMark("supabase", "mark-supabase", fill: 0x0c3329, ink: 0x53e9b1),
        ServiceMark("anthropic", "mark-anthropic", fill: 0xcc785c, ink: 0xfff4e8),
        ServiceMark("github", "mark-github", fill: 0xf5f5f5, ink: 0x111111),
        ServiceMark("stripe", "mark-stripe", fill: 0x1d5de3),
        ServiceMark("cloudflare", "mark-cloudflare", fill: 0xfff3e6, ink: 0xef700c),
        ServiceMark("vercel", "mark-vercel", fill: 0x111111),
        ServiceMark("linear", "mark-linear", fill: 0x384554, ink: 0xf4f7ff),
        ServiceMark("fly.io", "mark-flydotio", fill: 0x24175b),
        ServiceMark("sentry", "mark-sentry", fill: 0x402322, ink: 0xff967e),
        ServiceMark("resend", "mark-resend", fill: 0x111111),
        ServiceMark("netflix", "mark-netflix", fill: 0x141414, ink: 0xe50914),
    ]

    /// Nil when the name has no known service: the tile then shows a key.
    public static func of(_ name: String) -> ServiceMark? {
        all.first { contains($0.needle, in: name) }
    }

    /// "github" is in "GitHub deploy", "github.com" and "GITHUB_TOKEN", but "linear" is not in
    /// "Nonlinear".
    private static func contains(_ word: String, in text: String) -> Bool {
        var start = text.startIndex
        while let range = text.range(of: word, options: .caseInsensitive, range: start..<text.endIndex) {
            start = range.upperBound
            let before = range.lowerBound > text.startIndex ? text[text.index(before: range.lowerBound)] : nil
            let after = range.upperBound < text.endIndex ? text[range.upperBound] : nil
            if before?.isLetter != true, after?.isLetter != true { return true }
        }
        return false
    }
}
