import Dispatch
import ImageIO
import PDFKit
import SwiftUI

/// A stored file, drawn by the app from memory. Quick Look and a web view are not used: Quick Look
/// needs a file on disk, and a web view can load and run what is in the file. Pages of a PDF are
/// pictures, so links, forms, and text selection do not work in them.
///
/// `R9DetailFileReader` parses and draws the file away from the main actor.
///
/// The model closes the preview after its lifetime, and when the app leaves the screen, the vault
/// locks, or the item changes.
struct R9DetailFilePreview: View {
    let preview: ItemDetailModel.FilePreview
    let close: () -> Void
    @Environment(VaultModel.self) private var vault
    @State private var content: Content?
    /// The owner closed the preview, or the vault dropped its secrets. It never opens again.
    @State private var isClosed = false
    @State private var zoom: CGFloat = 1

    private enum Content {
        case image(UIImage)
        case pdf(R9DetailFileReader, pageCount: Int, ratio: CGFloat)
        case text([String])
        case failed(String)
    }

    var body: some View {
        NavigationStack {
            Group {
                switch content {
                case .image(let image):
                    zoomed {
                        Image(uiImage: image)
                            .resizable()
                            .scaledToFit()
                            .accessibilityLabel("Picture in the file")
                    }
                case .pdf(let reader, let pageCount, let ratio):
                    zoomed {
                        LazyVStack(spacing: 12) {
                            ForEach(0..<pageCount, id: \.self) { index in
                                R9DetailFilePage(reader: reader, index: index, count: pageCount, firstRatio: ratio)
                            }
                        }
                    }
                case .text(let lines):
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            ForEach(lines.indices, id: \.self) { index in
                                Text(verbatim: lines[index].isEmpty ? " " : lines[index])
                                    .font(.callout.monospaced())
                                    .foregroundStyle(R9.fg)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .accessibilityHidden(lines[index].isEmpty)
                            }
                        }
                        .padding(R9.inset)
                    }
                case .failed(let message):
                    ContentUnavailableView(
                        "No preview", systemImage: "doc", description: Text(verbatim: message))
                case nil:
                    ProgressView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .r9SurfaceBackground()
            .safeAreaInset(edge: .bottom) {
                Text("The preview closes after 30 seconds.")
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                    .padding(8)
            }
            .navigationTitle(Text(verbatim: preview.title))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .close) {
                        discard()
                        close()
                    }
                }
                if canZoom {
                    ToolbarItemGroup(placement: .topBarTrailing) {
                        Button("Zoom out", systemImage: "minus.magnifyingglass") { zoom = max(1, zoom - 1) }
                            .disabled(zoom <= 1)
                        Button("Zoom in", systemImage: "plus.magnifyingglass") { zoom = min(4, zoom + 1) }
                            .disabled(zoom >= 4)
                    }
                }
            }
        }
        // A new value of `isClosed` cancels the task that reads the file.
        .task(id: isClosed) { await load() }
        .onChange(of: vault.revealEpoch) { discard() }
        .onDisappear { content = nil }
    }

    private var canZoom: Bool {
        switch content {
        case .image, .pdf: true
        default: false
        }
    }

    private func zoomed<Inner: View>(@ViewBuilder _ inner: @escaping () -> Inner) -> some View {
        GeometryReader { proxy in
            ScrollView(zoom > 1 ? [.horizontal, .vertical] : .vertical) {
                inner().frame(width: proxy.size.width * zoom)
            }
        }
    }

    /// Drop what is on the screen, and stop the work. A result that arrives later is not shown.
    private func discard() {
        isClosed = true
        content = nil
    }

    private func load() async {
        guard !isClosed, content == nil else { return }
        let reader = R9DetailFileReader()
        let opened = await reader.read(preview.contents, as: preview.kind)
        guard let opened, !Task.isCancelled, !isClosed else { return }
        content = switch opened {
        case .image(let image): .image(image)
        case .pdf(let pageCount, let ratio): .pdf(reader, pageCount: pageCount, ratio: ratio)
        case .text(let lines): .text(lines)
        case .failed(let message): .failed(message)
        }
    }
}

/// Reads one file away from the main actor, one step at a time.
///
/// The PDFKit objects are not safe to share between threads. They are made and used only here, and
/// only pictures, text, and numbers leave. The actor has a queue of its own, so a slow file does not
/// hold a thread that other tasks of the app need. A step that runs cannot be stopped: the steps
/// after a cancellation do nothing, and the contents go with the last reference to the reader.
private actor R9DetailFileReader {
    enum Opened: Sendable {
        case image(UIImage)
        /// `ratio` is the shape of the first page: width to height.
        case pdf(pageCount: Int, ratio: CGFloat)
        case text([String])
        case failed(String)
    }

    struct Page: Sendable {
        let image: UIImage
        let ratio: CGFloat
    }

    /// A small compressed image can require gigabytes of memory when decoded.
    private static let maxPixels = 24_000_000
    private static let maxSide = 2048
    /// The longest side of the picture of a page, in points.
    private static let pageSide: CGFloat = 1000
    /// The most characters of a page that VoiceOver gets. A small PDF can unpack to far more.
    private static let maxPageText = 50_000

    private let queue = DispatchSerialQueue(label: "com.wydrox.apassy.file-preview", qos: .userInitiated)
    private var document: PDFDocument?

    nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }

    /// `nil` when the task was cancelled.
    func read(_ contents: Data, as kind: ItemDetailFile.Kind) -> Opened? {
        guard !Task.isCancelled else { return nil }
        switch kind {
        case .image:
            guard let image = autoreleasepool(invoking: { Self.firstPicture(contents) }) else {
                return Task.isCancelled
                    ? nil : .failed("Apassy cannot show this picture. Export it to open it in another app.")
            }
            return .image(image)
        case .pdf:
            guard let document = PDFDocument(data: contents), document.pageCount > 0 || document.isLocked
            else { return .failed("Apassy cannot show this PDF. Export it to open it in another app.") }
            if document.isLocked {
                return .failed("This PDF has its own password. Export it to open it in another app.")
            }
            guard !Task.isCancelled else { return nil }
            self.document = document
            return .pdf(pageCount: document.pageCount, ratio: document.page(at: 0).map(Self.ratio) ?? 1)
        case .text:
            guard let text = ItemDetailFile.text(contents) else {
                return .failed("Apassy cannot show this text. Export it to open it in another app.")
            }
            guard !Task.isCancelled else { return nil }
            return .text(text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init))
        }
    }

    /// The picture of one page. `nil` when the task was cancelled while it waited for its turn.
    func page(at index: Int) -> Page? {
        guard !Task.isCancelled else { return nil }
        return autoreleasepool {
            guard let page = document?.page(at: index) else { return nil }
            let ratio = Self.ratio(page)
            let size =
                ratio > 1
                ? CGSize(width: Self.pageSide, height: Self.pageSide / ratio)
                : CGSize(width: Self.pageSide * ratio, height: Self.pageSide)
            return Page(image: page.thumbnail(of: size, for: .cropBox), ratio: ratio)
        }
    }

    /// The words of one page, for VoiceOver.
    func text(at index: Int) -> String? {
        guard !Task.isCancelled else { return nil }
        return autoreleasepool {
            String((document?.page(at: index)?.string ?? "").prefix(Self.maxPageText))
        }
    }

    /// Width to height. A page can claim any size, so an extreme one is held to a strip.
    private static func ratio(_ page: PDFPage) -> CGFloat {
        let bounds = page.bounds(for: .cropBox)
        guard bounds.width > 0, bounds.height > 0 else { return 1 }
        let ratio = bounds.width / bounds.height
        let turned = page.rotation % 180 == 0 ? ratio : 1 / ratio
        return min(10, max(0.1, turned))
    }

    /// The first picture of the file, without its metadata.
    private static func firstPicture(_ contents: Data) -> UIImage? {
        let noCache = [kCGImageSourceShouldCache: false] as CFDictionary
        guard let source = CGImageSourceCreateWithData(contents as CFData, noCache),
            let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, noCache) as? [CFString: Any],
            let width = properties[kCGImagePropertyPixelWidth] as? Int,
            let height = properties[kCGImagePropertyPixelHeight] as? Int,
            width > 0, height > 0, width <= maxPixels / height, !Task.isCancelled
        else { return nil }
        // Decode here and now, not when the main thread draws the picture.
        let options =
            [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true,
                kCGImageSourceThumbnailMaxPixelSize: min(maxSide, max(width, height)),
                kCGImageSourceShouldCacheImmediately: true,
            ] as CFDictionary
        return CGImageSourceCreateThumbnailAtIndex(source, 0, options).map { UIImage(cgImage: $0) }
    }
}

/// One page of a PDF as a picture, drawn when it comes on the screen and dropped when it leaves.
private struct R9DetailFilePage: View {
    let reader: R9DetailFileReader
    let index: Int
    let count: Int
    /// The shape of the page until its own is known.
    let firstRatio: CGFloat
    @State private var ratio: CGFloat?
    @State private var image: UIImage?
    /// `nil` until the text of the page is read.
    @State private var text: String?

    var body: some View {
        ZStack {
            Color.white
            if let image { Image(uiImage: image).resizable().scaledToFit() }
        }
        .aspectRatio(ratio ?? firstRatio, contentMode: .fit)
        .task { await load() }
        .onDisappear {
            image = nil
            text = nil
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Page \(index + 1) of \(count)")
        .accessibilityValue(Text(verbatim: text ?? "Loading"))
    }

    /// The task ends when the page leaves the screen, and a page that waits is then skipped.
    private func load() async {
        let page = await reader.page(at: index)
        guard !Task.isCancelled else { return }
        if let page {
            ratio = page.ratio
            image = page.image
        }
        let words = await reader.text(at: index)
        guard !Task.isCancelled else { return }
        text = words
    }
}
