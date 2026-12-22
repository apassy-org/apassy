import ApassyMacKit
import CoreGraphics
import CoreServices
import Foundation
import ImageIO
import UniformTypeIdentifiers

// The contents of a stored file: what the app can show, and the copy that the owner exports.
//
// A file can come from another member of a shared vault, so its bytes are untrusted. The type comes
// from the bytes and never from the name. A page or an image becomes pixels before a view gets it,
// so there are no links, forms, scripts, or attachments, and nothing opens in another app. Neither
// the contents nor the pixels go to a temporary file.

/// One picture that is ready to draw.
struct R9DetailFilePage: Identifiable, @unchecked Sendable {
    /// The number of the page, from 1.
    let id: Int
    /// `CGImage` does not change after it is made.
    let image: CGImage
}

enum R9DetailFilePreview: Sendable {
    case text(String)
    case image(R9DetailFilePage)
    /// The first pages of a PDF, and the number of pages that it has.
    case document([R9DetailFilePage], pageCount: Int)
}

/// Why there is no preview. It never has a value in it.
struct R9DetailFileError: Error, Equatable {
    let message: String

    static let unsupported = R9DetailFileError(
        message: "Apassy cannot preview this format. Use Export to save a copy."
    )
    static let damaged = R9DetailFileError(
        message: "Apassy could not read this file. It can be damaged. Use Export to save a copy."
    )
    static let protected = R9DetailFileError(
        message: "This PDF has its own password. Use Export to save a copy."
    )
    static let tooLarge = R9DetailFileError(
        message: "The picture is too large for a preview. Use Export to save a copy."
    )
    static let tooLong = R9DetailFileError(
        message: "The text is too long for a preview. Use Export to save a copy."
    )
}

enum R9DetailFileReader {
    /// The most pages of a PDF in a preview, and the longest side of a page or an image in pixels.
    static let maxPages = 10
    static let maxSide: CGFloat = 1_600
    /// A small file can describe a very large picture, so the size is checked before it is decoded.
    static let maxPixels = 24_000_000
    /// A view lays out the text at once on the main actor, so a longer text has no preview.
    static let maxTextBytes = 128 * 1_024

    private static let imageTypes: Set<String> = Set(
        [UTType.png, .jpeg, .gif, .heic, .heif, .webP].map(\.identifier)
    )

    /// It decodes everything that a view draws, so do not call it on the main actor.
    static func preview(_ contents: Data) throws(R9DetailFileError) -> R9DetailFilePreview {
        guard contents.count <= R9TemplateFile.maxBytes else { throw .unsupported }
        if contents.starts(with: Array("%PDF-".utf8)) { return try document(contents) }
        if hasImageSignature(contents) { return .image(try image(contents)) }
        return .text(try text(contents))
    }

    /// The signature decides before ImageIO sees the bytes: it would try every format that it knows.
    private static func hasImageSignature(_ contents: Data) -> Bool {
        let start = Array(contents.prefix(12))
        let ascii = { (range: Range<Int>) in
            start.count >= range.upperBound ? String(decoding: start[range], as: UTF8.self) : ""
        }
        return start.starts(with: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
            || start.starts(with: [0xff, 0xd8, 0xff])
            || ["GIF87a", "GIF89a"].contains(ascii(0..<6))
            || (ascii(0..<4) == "RIFF" && ascii(8..<12) == "WEBP")
            || (ascii(4..<8) == "ftyp" && ["heic", "heix", "heim", "heis", "mif1"].contains(ascii(8..<12)))
    }

    /// The first picture of the file. An animation stands still.
    private static func image(_ contents: Data) throws(R9DetailFileError) -> R9DetailFilePage {
        let options = [kCGImageSourceShouldCache: false] as CFDictionary
        guard let source = CGImageSourceCreateWithData(contents as CFData, options),
            let type = CGImageSourceGetType(source) as String?, imageTypes.contains(type),
            let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, options) as? [CFString: Any],
            let width = properties[kCGImagePropertyPixelWidth] as? Int,
            let height = properties[kCGImagePropertyPixelHeight] as? Int,
            width > 0, height > 0
        else { throw .damaged }
        let (pixels, overflow) = width.multipliedReportingOverflow(by: height)
        guard !overflow, pixels <= maxPixels else { throw .tooLarge }
        let thumbnail: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: Int(maxSide),
        ]
        guard let image = CGImageSourceCreateThumbnailAtIndex(source, 0, thumbnail as CFDictionary) else {
            throw .damaged
        }
        return R9DetailFilePage(id: 1, image: image)
    }

    private static func document(_ contents: Data) throws(R9DetailFileError) -> R9DetailFilePreview {
        guard let provider = CGDataProvider(data: contents as CFData), let pdf = CGPDFDocument(provider) else {
            throw .damaged
        }
        guard pdf.isUnlocked else { throw .protected }
        let count = pdf.numberOfPages
        guard count > 0 else { throw .damaged }
        var pages: [R9DetailFilePage] = []
        for number in 1...min(count, maxPages) {
            // The preview was closed: the caller ignores the result.
            if Task.isCancelled { break }
            guard let page = pdf.page(at: number), let image = draw(page) else { throw .damaged }
            pages.append(R9DetailFilePage(id: number, image: image))
        }
        return .document(pages, pageCount: count)
    }

    /// The content of the page alone. Core Graphics runs no action and draws no annotation.
    private static func draw(_ page: CGPDFPage) -> CGImage? {
        let box = page.getBoxRect(.cropBox)
        guard !box.isNull, !box.isInfinite, box.width.isFinite, box.height.isFinite, box.width >= 1, box.height >= 1
        else { return nil }
        let turned = page.rotationAngle % 180 != 0
        let size = turned ? CGSize(width: box.height, height: box.width) : box.size
        let scale = maxSide / max(size.width, size.height)
        let width = max(1, Int((size.width * scale).rounded()))
        let height = max(1, Int((size.height * scale).rounded()))
        guard let space = CGColorSpace(name: CGColorSpace.sRGB),
            let context = CGContext(
                data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0, space: space,
                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
            )
        else { return nil }
        context.setFillColor(CGColor(srgbRed: 1, green: 1, blue: 1, alpha: 1))
        context.fill(CGRect(x: 0, y: 0, width: width, height: height))
        // The transform of the page never makes it larger, so the scale is a separate step.
        context.scaleBy(x: scale, y: scale)
        context.concatenate(page.getDrawingTransform(
            .cropBox, rect: CGRect(origin: .zero, size: size), rotate: 0, preserveAspectRatio: true
        ))
        context.clip(to: box)
        context.drawPDFPage(page)
        return context.makeImage()
    }

    /// Text as it is: the source of a page or of a script is never run or formatted.
    private static func text(_ contents: Data) throws(R9DetailFileError) -> String {
        guard let text = String(data: contents, encoding: .utf8),
            !text.unicodeScalars.contains(where: { scalar in
                scalar.properties.generalCategory == .control && !"\t\n\r\u{c}".unicodeScalars.contains(scalar)
            })
        else { throw .unsupported }
        guard contents.count <= maxTextBytes else { throw .tooLong }
        return text
    }
}

/// The name and the format of a stored file, from the data that needs no owner check.
enum R9DetailFileName {
    /// Formats that never have a preview: the owner is not asked for a check that shows nothing.
    private static let withoutPreview: Set<String> = [
        "7z", "dmg", "doc", "docx", "gz", "key", "mov", "mp3", "mp4", "numbers", "pages", "pkg", "ppt", "pptx", "rar",
        "tar", "tgz", "xls", "xlsx", "zip",
    ]

    static func canPreview(_ item: ItemDetails) -> Bool {
        fileExtension(item).map { !withoutPreview.contains($0) } ?? true
    }

    /// The name for the save dialog. The real name is protected and has its own Show, so the check for
    /// the contents does not read it. The title of the item and the stored format make this one.
    static func suggested(for item: ItemDetails) -> String {
        let stored = item.templateValue(R9TemplateFile.nameLabel) ?? item.name
        // `R9TemplateFile` keeps only the part after a separator, which is right for a path. In a title
        // the separator is text, such as "Invoice 2026/12".
        var name = stored.split(whereSeparator: { "/\\:".contains($0) }).joined(separator: "-")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if name.isEmpty { name = "File" }
        if let suffix = fileExtension(item), (name as NSString).pathExtension.lowercased() != suffix {
            name += "." + suffix
        }
        // The rules for a safe name are those of the stored file. The byte is not used.
        return (try? R9TemplateFile(name: name, contents: Data([0])))?.name ?? "File"
    }

    /// The stored format as an extension. It is plain metadata that another member can write.
    private static func fileExtension(_ item: ItemDetails) -> String? {
        guard let format = item.templateValue(R9TemplateFile.formatLabel)?.lowercased(),
            format != "file", (1...12).contains(format.utf8.count),
            format.utf8.allSatisfy({ (48...57).contains($0) || (97...122).contains($0) })
        else { return nil }
        return format
    }
}

enum R9DetailFileWriter {
    enum Outcome: Equatable, Sendable {
        case written
        /// Something has this name already. It stays as it is.
        case taken
        /// There is no copy.
        case failed
        /// The copy is not complete, and Apassy could not remove it.
        case incomplete
    }

    /// Something is at this place. A link counts as itself, also when it points to nothing.
    static func isTaken(_ url: URL) -> Bool {
        status(of: url) != nil
    }

    /// Write the exported copy as a new file at the place that the owner chose. It never replaces a
    /// file. It waits for a file provider, so do not call it on the main actor.
    static func write(_ contents: Data, to url: URL) -> Outcome {
        var outcome = Outcome.failed
        var failure: NSError?
        NSFileCoordinator().coordinate(writingItemAt: url, options: [], error: &failure) { place in
            // The coordinator can answer with the target of a link, so look at the chosen place too.
            guard !isTaken(url) else {
                outcome = .taken
                return
            }
            outcome = create(at: place) { try $0.write(contentsOf: contents) }
        }
        return outcome
    }

    /// `O_EXCL` creates the file or fails, so a file that appeared meanwhile, or a link, stays as it
    /// is. The contents go straight to the new file, and no temporary file has them.
    static func create(at place: URL, fill: (FileHandle) throws -> Void) -> Outcome {
        let (descriptor, code) = place.withUnsafeFileSystemRepresentation { path -> (Int32, Int32) in
            guard let path else { return (-1, EINVAL) }
            let descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
            return (descriptor, descriptor < 0 ? errno : 0)
        }
        guard descriptor >= 0 else { return code == EEXIST ? .taken : .failed }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var created = stat()
        let isKnown = fstat(descriptor, &created) == 0
        // The file is still empty here. A folder can hand down an access list that lets others read
        // it, and quarantine makes macOS check the copy before it opens. A volume without these
        // attributes still gets the file.
        if let list = acl_init(0) {
            _ = acl_set_fd(descriptor, list)
            acl_free(UnsafeMutableRawPointer(list))
        }
        var marked = place
        var values = URLResourceValues()
        values.quarantineProperties = [
            kLSQuarantineAgentNameKey as String: "Apassy",
            kLSQuarantineTypeKey as String: kLSQuarantineTypeOtherAttachment as String,
        ]
        try? marked.setResourceValues(values)
        do {
            try fill(handle)
            try handle.close()
            return .written
        } catch {
            defer { try? handle.close() }
            guard isKnown else { return .incomplete }
            return remove(created, at: place) ? .failed : .incomplete
        }
    }

    /// Remove the file that `create` made. Another file that took its place stays.
    private static func remove(_ created: stat, at place: URL) -> Bool {
        guard let current = status(of: place), current.st_dev == created.st_dev, current.st_ino == created.st_ino
        else { return true }
        return place.withUnsafeFileSystemRepresentation { path in path.map { unlink($0) == 0 } ?? false }
    }

    private static func status(of url: URL) -> stat? {
        var status = stat()
        let isThere = url.withUnsafeFileSystemRepresentation { path in path.map { lstat($0, &status) == 0 } ?? false }
        return isThere ? status : nil
    }
}
