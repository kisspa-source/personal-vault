import Foundation
import AVFoundation
import AppKit

var failures = 0
func check(_ name: String, _ ok: Bool) { print(ok ? "PASS" : "FAIL", name); if !ok { failures += 1 } }
func throwsError(_ f: () throws -> Void) -> Bool { do { try f(); return false } catch { return true } }

func makeVideo(_ url: URL) async throws {
    let w = try AVAssetWriter(outputURL: url, fileType: .mov)
    let i = AVAssetWriterInput(mediaType: .video, outputSettings: [AVVideoCodecKey: AVVideoCodecType.h264, AVVideoWidthKey: 640, AVVideoHeightKey: 360])
    let a = AVAssetWriterInputPixelBufferAdaptor(assetWriterInput: i, sourcePixelBufferAttributes: [
        kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA, kCVPixelBufferWidthKey as String: 640, kCVPixelBufferHeightKey as String: 360])
    w.add(i); w.startWriting(); w.startSession(atSourceTime: .zero)
    for f in 0..<120 {
        while !i.isReadyForMoreMediaData { try await Task.sleep(nanoseconds: 2_000_000) }
        var pb: CVPixelBuffer?
        CVPixelBufferPoolCreatePixelBuffer(nil, a.pixelBufferPool!, &pb)
        CVPixelBufferLockBaseAddress(pb!, [])
        let p = CVPixelBufferGetBaseAddress(pb!)!.assumingMemoryBound(to: UInt8.self)
        let n = CVPixelBufferGetBytesPerRow(pb!) * 360
        for k in stride(from: 0, to: n, by: 4) { p[k] = UInt8(f * 2); p[k+1] = UInt8((k / 4) % 256); p[k+2] = 180; p[k+3] = 255 }
        CVPixelBufferUnlockBaseAddress(pb!, [])
        a.append(pb!, withPresentationTime: CMTime(value: Int64(f), timescale: 30))
    }
    i.markAsFinished(); await w.finishWriting()
}

let root = URL(fileURLWithPath: CommandLine.arguments[1])
let store = try VaultStore.create(folder: root.appendingPathComponent("vault"), password: "media-test-pw")
let k2 = try store.unlock(password: "media-test-pw")
// 동영상: 암호화 상태에서 썸네일 + 실제 재생 + 탐색
let mov = root.appendingPathComponent("영상.mov"); try await makeVideo(mov)
try store.add(file: mov, dir: "", removeOriginal: true)
let v = try store.list(privateKey: k2).items.first { $0.meta.name == "영상.mov" }!
let thumb = await Decoder.videoFrame(try ItemReader(url: v.url, privateKey: k2), maxPixel: 320)
check("동영상 썸네일", (thumb?.size.width ?? 0) > 0)
let loader = EncryptedAssetLoader(reader: try ItemReader(url: v.url, privateKey: k2))
let player = AVPlayer(playerItem: AVPlayerItem(asset: loader.asset)); player.isMuted = true
player.play(); try await Task.sleep(nanoseconds: 2_000_000_000)
let played = player.currentTime().seconds
print("  재생 위치(초):", played, player.currentItem?.error as Any)
check("동영상 재생 진행", played > 0.5)
player.pause()
let ok: Bool = await player.seek(to: CMTime(seconds: 3.5, preferredTimescale: 600), toleranceBefore: .zero, toleranceAfter: .zero)
check("동영상 탐색", ok && abs(player.currentTime().seconds - 3.5) < 0.1)
print(failures == 0 ? "ALL PASS" : "\(failures) FAILED"); exit(failures == 0 ? 0 : 1)
