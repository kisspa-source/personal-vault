import AVFoundation
import AppKit
import ImageIO
import UniformTypeIdentifiers

enum ItemKind { case image, video, audio, pdf, richText, text, other
    init(name: String) {
        let ext = (name as NSString).pathExtension.lowercased()
        guard let t = UTType(filenameExtension: ext) else { self = .other; return }
        if t.conforms(to: .image) { self = .image }
        else if t.conforms(to: .audio) { self = .audio }
        else if t.conforms(to: .audiovisualContent) { self = .video }
        else if t.conforms(to: .pdf) { self = .pdf }
        else if ["rtf", "doc", "docx", "odt"].contains(ext) { self = .richText }
        else if t.conforms(to: .text) { self = .text }
        else { self = .other }
    }
    var symbol: String {
        switch self {
        case .image: return "photo"
        case .video: return "film"
        case .audio: return "music.note"
        case .pdf: return "doc.richtext"
        case .richText, .text: return "doc.text"
        case .other: return "doc"
        }
    }
}

/// 동영상을 임시 파일 없이, 필요한 구간만 메모리에서 풀어 재생합니다.
final class EncryptedAssetLoader: NSObject, AVAssetResourceLoaderDelegate, @unchecked Sendable {
    private let reader: ItemReader
    private let queue = DispatchQueue(label: "vault.media", attributes: .concurrent)
    let asset: AVURLAsset

    init(reader: ItemReader) {
        self.reader = reader
        asset = AVURLAsset(url: URL(string: "secretvault://item/\(UUID().uuidString)")!)
        super.init()
        asset.resourceLoader.setDelegate(self, queue: DispatchQueue(label: "vault.media.requests"))
    }

    func resourceLoader(_ l: AVAssetResourceLoader, shouldWaitForLoadingOfRequestedResource req: AVAssetResourceLoadingRequest) -> Bool {
        if let info = req.contentInformationRequest {
            let ext = (reader.meta.name as NSString).pathExtension
            info.contentType = UTType(filenameExtension: ext)?.identifier
            info.contentLength = reader.meta.size
            info.isByteRangeAccessSupported = true
        }
        guard let d = req.dataRequest else { req.finishLoading(); return true }
        let reader = self.reader
        queue.async {
            var pos = d.requestedOffset
            let end = d.requestsAllDataToEndOfResource ? reader.meta.size
                : min(reader.meta.size, d.requestedOffset + Int64(d.requestedLength))
            do {
                while pos < end, !req.isCancelled {
                    let data = try reader.read(offset: pos, length: Int(min(1 << 20, end - pos)))
                    guard !data.isEmpty else { break }
                    d.respond(with: data)
                    pos += Int64(data.count)
                }
                if !req.isCancelled { req.finishLoading() }
            } catch { req.finishLoading(with: error) }
        }
        return true
    }
}

enum Decoder {
    static func image(_ data: Data, maxPixel: Int) -> NSImage? {
        guard let src = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary) else { return nil }
        let opt: [CFString: Any] = [kCGImageSourceCreateThumbnailFromImageAlways: true,
                                    kCGImageSourceCreateThumbnailWithTransform: true,
                                    kCGImageSourceThumbnailMaxPixelSize: maxPixel]
        guard let cg = CGImageSourceCreateThumbnailAtIndex(src, 0, opt as CFDictionary) else { return nil }
        return NSImage(cgImage: cg, size: .init(width: cg.width, height: cg.height))
    }

    static func videoFrame(_ reader: ItemReader, maxPixel: CGFloat) async -> NSImage? {
        let loader = EncryptedAssetLoader(reader: reader)
        let gen = AVAssetImageGenerator(asset: loader.asset)
        gen.appliesPreferredTrackTransform = true
        gen.maximumSize = .init(width: maxPixel, height: maxPixel)
        gen.requestedTimeToleranceBefore = .positiveInfinity
        gen.requestedTimeToleranceAfter = .positiveInfinity
        let r = try? await gen.image(at: CMTime(seconds: 1, preferredTimescale: 600))
        return withExtendedLifetime(loader) { r.map { NSImage(cgImage: $0.image, size: .init(width: $0.image.width, height: $0.image.height)) } }
    }

    static func text(_ data: Data) -> String {
        if let s = String(data: data, encoding: .utf8) { return s }
        let cp949 = String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(CFStringEncoding(CFStringEncodings.dosKorean.rawValue)))
        return String(data: data, encoding: .utf16) ?? String(data: data, encoding: cp949) ?? String(decoding: data, as: UTF8.self)
    }
}
