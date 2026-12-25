import AppKit
let dir = CommandLine.arguments[1]
for (n, px) in [("16x16",16),("16x16@2x",32),("32x32",32),("32x32@2x",64),("128x128",128),("128x128@2x",256),("256x256",256),("256x256@2x",512),("512x512",512),("512x512@2x",1024)] {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState(); NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let s = CGFloat(px), r = NSRect(x: s*0.1, y: s*0.1, width: s*0.8, height: s*0.8)
    NSColor(red: 0.12, green: 0.29, blue: 0.33, alpha: 1).setFill()
    NSBezierPath(roundedRect: r, xRadius: s*0.18, yRadius: s*0.18).fill()
    let cfg = NSImage.SymbolConfiguration(pointSize: s*0.36, weight: .semibold).applying(.init(paletteColors: [.white]))
    let i = NSImage(systemSymbolName: "lock.fill", accessibilityDescription: nil)!.withSymbolConfiguration(cfg)!
    i.draw(in: NSRect(x: (s-i.size.width)/2, y: (s-i.size.height)/2, width: i.size.width, height: i.size.height))
    NSGraphicsContext.restoreGraphicsState()
    try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(dir)/icon_\(n).png"))
}
