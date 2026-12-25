import AppKit
import AVFoundation
import CryptoKit
import LocalAuthentication
import SwiftUI

@MainActor
final class VaultModel: ObservableObject {
    enum Phase { case setup, locked, unlocked }
    @Published var phase: Phase = .setup
    @Published var items: [VaultItem] = []
    @Published var damaged = 0
    @Published var currentDir = ""
    @Published var selection: Set<String> = []
    @Published var preview: VaultItem?
    @Published var busy: String?
    @Published var alert: String?
    @Published var problems: [String: String] = [:]

    private(set) var store: VaultStore?
    private(set) var privateKey: Curve25519.KeyAgreement.PrivateKey?
    private var absorber: FolderAbsorber?
    private var timer: Timer?
    private let scanQueue = DispatchQueue(label: "vault.scan", qos: .userInitiated)
    private var scanning = false
    private var lastActivity = Date()
    let thumbs = NSCache<NSString, NSImage>()
    weak var player: AVPlayer?
    static let idleLimit: TimeInterval = 5 * 60
    private var promptOnReturn = true   // 다시 들어올 때 인증 창을 자동으로 띄울지
    private var authenticating = false
    var deviceReady: Bool { store?.config.device != nil }
    private let defaultsKey = "vaultFolder"

    init() {
        thumbs.totalCostLimit = 200 << 20
        if let p = UserDefaults.standard.string(forKey: defaultsKey) { attach(URL(fileURLWithPath: p)) }
        let n = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            n.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in MainActor.assumeIsolated { self?.lock() } }
        }
        DistributedNotificationCenter.default().addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.lock() }
        }
        let c = NotificationCenter.default
        for name in [NSWindow.didMiniaturizeNotification, NSApplication.didHideNotification] {
            c.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in MainActor.assumeIsolated { self?.lock(promptOnReturn: true) } }
        }
        #if !UITEST
        for name in [NSWindow.didBecomeKeyNotification, NSApplication.didBecomeActiveNotification] {
            c.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in MainActor.assumeIsolated { self?.promptIfReturning() } }
        }
        #endif
        NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .keyUp, .leftMouseDown, .rightMouseDown, .scrollWheel, .mouseMoved]) { [weak self] e in
            let used = MainActor.assumeIsolated { () -> Bool in
                self?.lastActivity = Date()
                return self?.handleArrow(e) ?? false
            }
            return used ? nil : e
        }
        let t = Timer(timeInterval: 1, repeats: true) { [weak self] _ in MainActor.assumeIsolated { self?.tick() } }
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    private func tick() {
        if phase == .unlocked, busy == nil, player?.timeControlStatus != .playing,
           Date().timeIntervalSince(lastActivity) > Self.idleLimit { lock() }
        guard let absorber, !scanning else { return }
        scanning = true
        scanQueue.async {
            let moved = absorber.scan(), problems = absorber.problems
            DispatchQueue.main.async {
                self.scanning = false
                guard self.absorber === absorber else { return }
                if self.problems != problems { self.problems = problems }
                if moved > 0 { self.reload() }
            }
        }
    }

    // MARK: 미리보기 이동

    var previewSiblings: [VaultItem] = []
    private(set) var flipping = false      // 화살표를 누르고 있어 빠르게 넘기는 중
    var lastImage: NSImage?                // 넘기는 동안 빈 화면이 깜빡이지 않게 직전 이미지를 유지
    private var flipTimer: Timer?
    private var lastRepeat = Date.distantPast
    private static let flipInterval: TimeInterval = 0.05 // 누르고 있을 때 초당 20장

    func neighbor(_ d: Int) -> VaultItem? {
        guard let p = preview, let i = previewSiblings.firstIndex(where: { $0.id == p.id }), previewSiblings.indices.contains(i + d) else { return nil }
        return previewSiblings[i + d]
    }

    func movePreview(_ d: Int, repeating: Bool = false) {
        guard let n = neighbor(d) else { return }
        flipping = repeating
        preview = n
        // 다음에 보일 썸네일을 미리 준비
        for k in 1...8 { if let next = neighbor(d * k), thumbs.object(forKey: next.id as NSString) == nil { Task { _ = await thumbnail(next) } } }
    }

    /// 미리보기 화면은 파일마다 새로 만들어지므로, 누르고 있는 키가 끊기지 않게 여기서 받습니다.
    private func handleArrow(_ e: NSEvent) -> Bool {
        #if UITEST
        if e.type == .keyDown || e.type == .keyUp { print("  [key]", e.type == .keyUp ? "up" : "down", e.keyCode, "repeat", e.type == .keyDown && e.isARepeat, "real", e.cgEvent?.getIntegerValueField(.eventSourceUnixProcessID) ?? -1, e.timestamp) }
        #endif
        if e.type == .keyUp { stopFlipping(); return false }
        guard e.type == .keyDown, phase == .unlocked, NSApp.modalWindow == nil, alert == nil,
              e.window?.attachedSheet == nil, e.window?.sheetParent == nil, !(e.window is NSPanel) else { return false }
        let typing = (e.window?.firstResponder as? NSTextView).flatMap { $0.isEditable ? $0 : nil }
        if let typing, !typing.string.isEmpty { return false } // 검색어를 고치는 중
        let mods = e.modifierFlags.intersection([.command, .option, .control, .shift])
        if mods == .command {
            switch e.keyCode {
            case 123, 126: goUp(); return true                      // ⌘← ⌘↑
            case 124, 125: openSelected(); return true              // ⌘→ ⌘↓
            case 51 where typing == nil:                            // ⌘⌫
                let t = preview.map { [$0] } ?? items.filter { selection.contains($0.id) }
                if !t.isEmpty { DispatchQueue.main.async { self.delete(t) } }
                return true
            case 0 where typing == nil && preview == nil:           // ⌘A
                selection = Set(gridOrder.filter { !$0.hasPrefix(Self.folderPrefix) }); return true
            default: return false
            }
        }
        guard mods.isEmpty else { return false }
        if e.keyCode == 49, typing == nil {                         // 스페이스
            if let p = preview {
                let k = ItemKind(name: p.meta.name)
                if k == .video || k == .audio { return false }      // 재생/일시정지에 양보
                closePreview()
            } else { openSelected() }
            return true
        }
        if preview == nil {
            guard let step = [123: -1, 124: 1, 125: columns, 126: -columns][Int(e.keyCode)] else { return false }
            moveSelection(step)
            return true
        }
        guard e.keyCode == 123 || e.keyCode == 124 else { return false }
        let d = e.keyCode == 124 ? 1 : -1
        guard e.isARepeat else { stopFlipping(); movePreview(d); return true }
        lastRepeat = Date()
        if flipTimer == nil {
            // macOS의 키 반복 속도와 상관없이 일정하게 넘깁니다.
            movePreview(d, repeating: true)
            let t = Timer(timeInterval: Self.flipInterval, repeats: true) { [weak self] _ in
                MainActor.assumeIsolated {
                    guard let self else { return }
                    // 키를 뗀 신호를 놓쳐도 계속 넘어가지 않게 멈춤
                    guard self.preview != nil, NSApp.isActive || self.ignoreActivation, Date().timeIntervalSince(self.lastRepeat) < 0.4 else { self.stopFlipping(); return }
                    self.movePreview(d, repeating: true)
                }
            }
            RunLoop.main.add(t, forMode: .common)
            flipTimer = t
        }
        return true
    }

    // MARK: 목록 이동 (Finder와 같은 단축키)

    static let folderPrefix = "d:"
    var gridOrder: [String] = []            // 화면에 보이는 순서 (폴더 먼저)
    var columns = 1
    @Published private(set) var focusID: String?

    func select(_ id: String) { selection = [id]; focusID = id }

    private func moveSelection(_ step: Int) {
        guard !gridOrder.isEmpty else { return }
        guard let f = focusID, selection.contains(f), let i = gridOrder.firstIndex(of: f) else { select(gridOrder[0]); return }
        let n = i + step
        if gridOrder.indices.contains(n) { select(gridOrder[n]) }
        else if step > 1, i / columns < (gridOrder.count - 1) / columns { select(gridOrder[gridOrder.count - 1]) }
    }

    func enter(_ folder: String) {
        currentDir = currentDir.isEmpty ? folder : currentDir + "/" + folder
        selection = []; focusID = nil
    }

    func closePreview() {
        guard let p = preview else { return }
        preview = nil
        select(p.id)
    }

    /// 미리보기에서는 목록으로, 목록에서는 상위 폴더로
    func goUp() {
        if preview != nil { closePreview(); return }
        guard !currentDir.isEmpty else { return }
        let from = (currentDir as NSString).lastPathComponent
        currentDir = (currentDir as NSString).deletingLastPathComponent
        select(Self.folderPrefix + from)
    }

    func openSelected() {
        guard preview == nil, let f = focusID, selection.contains(f), gridOrder.contains(f) else { return }
        if f.hasPrefix(Self.folderPrefix) { enter(String(f.dropFirst(Self.folderPrefix.count))) }
        else { preview = items.first { $0.id == f } }
    }

    private func stopFlipping() { flipTimer?.invalidate(); flipTimer = nil }
    #if UITEST
    private let ignoreActivation = true
    #else
    private let ignoreActivation = false
    #endif

    // MARK: 보관함 연결

    func attach(_ folder: URL) {
        do {
            let s = try VaultStore(folder: folder)
            store = s
            absorber = FolderAbsorber(store: s)
            UserDefaults.standard.set(s.folder.path, forKey: defaultsKey)
            phase = .locked
        } catch {
            store = nil; absorber = nil; phase = .setup
            alert = "보관함 폴더를 찾을 수 없습니다.\n\(folder.path)\n외장 디스크라면 연결한 뒤 다시 선택해 주세요."
        }
    }

    /// 통째로 암호화되면 곤란한 폴더를 막습니다.
    static func rejection(for folder: URL) -> String? {
        let p = folder.resolvingSymlinksInPath().path, home = NSHomeDirectory()
        let exact = ["Desktop", "Documents", "Downloads", "Pictures", "Movies", "Music", "Public"].map { home + "/" + $0 }
        if p == "/" || p == home || home.hasPrefix(p + "/") || exact.contains(p) {
            return "이 폴더에는 다른 중요한 파일이 많아 통째로 지정할 수 없습니다. 안에 새 폴더를 만들어 지정해 주세요."
        }
        for bad in [home + "/Library", home + "/.Trash", "/System", "/Library", "/Applications", "/usr", "/private", "/bin", "/sbin", "/opt"]
        where p == bad || p.hasPrefix(bad + "/") { return "시스템이나 앱이 쓰는 폴더는 지정할 수 없습니다." }
        if p.split(separator: "/").count == 2, p.hasPrefix("/Volumes/") { return "디스크 전체는 지정할 수 없습니다. 안에 새 폴더를 만들어 주세요." }
        return nil
    }

    func create(folder: URL, code: String) async {
        busy = "보관함 만드는 중…"
        defer { busy = nil }
        do {
            let (_, key) = try await Task.detached {
                let pw = RecoveryCode.normalize(code)
                let s = try VaultStore.create(folder: folder, password: pw)
                let k = try s.unlock(password: pw)
                try s.enrollDevice(k)
                return (s, k)
            }.value
            attach(folder)
            open(with: key)
        } catch {
            // 보관함은 만들어졌는데 이 맥 등록만 실패했다면 복구 코드로 열 수 있게 연결
            if VaultStore.exists(at: folder) { attach(folder) }
            alert = error.localizedDescription
        }
    }

    private func promptIfReturning() {
        guard phase == .locked, promptOnReturn, deviceReady, NSApp.isActive,
              NSApp.windows.contains(where: { $0.isVisible && $0.isKeyWindow }) else { return }
        promptOnReturn = false
        Task { await authenticate() }
    }

    /// Touch ID 또는 맥 비밀번호로 엽니다.
    func authenticate() async {
        guard phase == .locked, !authenticating, let key = await deviceAuth(reason: "보관함 열기") else { return }
        if phase == .locked { open(with: key) }
    }

    private func deviceAuth(reason: String) async -> Curve25519.KeyAgreement.PrivateKey? {
        guard let store, !authenticating else { return nil }
        authenticating = true
        defer { authenticating = false }
        let ctx = LAContext() // 매번 새로 만들어 이전 인증을 재사용하지 않음
        ctx.localizedReason = reason
        do { return try await Task.detached { try store.unlockWithDevice(ctx) }.value }
        catch {
            let e = error as NSError
            let cancelled = e.domain == LAError.errorDomain
                && [LAError.userCancel, .systemCancel, .appCancel].map(\.rawValue).contains(e.code)
            if !cancelled { alert = "인증하지 못했습니다. 다시 시도하거나 복구 코드로 열어 주세요.\n\(error.localizedDescription)" }
            return nil
        }
    }

    /// 새 복구 코드를 저장합니다. 자리를 비운 사이 바꾸지 못하게 다시 인증합니다.
    func replaceRecovery(code: String) async -> Bool {
        guard let store, let key = await deviceAuth(reason: "복구 코드 바꾸기") else { return false }
        do { try await Task.detached { try store.setRecovery(code: code, privateKey: key) }.value; return true }
        catch { alert = error.localizedDescription; return false }
    }

    func unlock(recovery: String) async -> Bool {
        guard let store else { return false }
        busy = "확인 중…"
        defer { busy = nil }
        guard let key = try? await Task.detached(operation: { try store.unlock(recovery: recovery) }).value else { return false }
        // 다음부터 Touch ID나 맥 비밀번호로 열 수 있게 이 맥을 등록
        do { try await Task.detached { try store.enrollDevice(key) }.value }
        catch { alert = "열었지만 이 맥을 등록하지 못했습니다.\n\(error.localizedDescription)" }
        open(with: key)
        return true
    }

    private func open(with key: Curve25519.KeyAgreement.PrivateKey) {
        privateKey = key
        lastActivity = Date()
        phase = .unlocked
        reload()
    }

    func lock(promptOnReturn: Bool = false) {
        guard phase == .unlocked else { return }
        self.promptOnReturn = promptOnReturn
        player?.pause()
        player?.replaceCurrentItem(with: nil)
        privateKey = nil
        stopFlipping(); lastImage = nil; previewSiblings = []; gridOrder = []; focusID = nil
        preview = nil; items = []; selection = []; currentDir = ""; damaged = 0
        thumbs.removeAllObjects()
        phase = .locked
    }

    func reload() {
        guard let store, let key = privateKey else { return }
        Task {
            guard let r = try? await Task.detached(operation: { try store.list(privateKey: key) }).value, privateKey != nil else { return }
            items = r.items.sorted { $0.meta.name.localizedStandardCompare($1.meta.name) == .orderedAscending }
            damaged = r.damaged
            let ids = Set(items.map(\.id))
            selection = selection.filter { $0.hasPrefix(Self.folderPrefix) || ids.contains($0) }
            if !currentDir.isEmpty, !items.contains(where: { $0.meta.dir == currentDir || $0.meta.dir.hasPrefix(currentDir + "/") }) { currentDir = "" }
        }
    }

    func reader(_ item: VaultItem) throws -> ItemReader {
        guard let privateKey else { throw VaultError.message("잠겨 있습니다.") }
        return try ItemReader(url: item.url, privateKey: privateKey)
    }

    // MARK: 가져오기 / 내보내기 / 삭제

    func pickAndImport() {
        let p = NSOpenPanel()
        p.canChooseDirectories = true; p.allowsMultipleSelection = true
        p.prompt = "선택"; p.message = "보관함에 넣을 파일이나 폴더를 고르세요."
        if p.runModal() == .OK { importFiles(p.urls) }
    }

    func importFiles(_ urls: [URL]) {
        guard let store, phase == .unlocked, busy == nil, !urls.isEmpty else { return }
        guard !urls.contains(where: { $0.hasDirectoryPath && Self.rejection(for: $0) != nil }) else {
            alert = "선택한 폴더는 통째로 넣을 수 없습니다. 안의 파일이나 하위 폴더를 골라 주세요."; return
        }
        let a = NSAlert()
        a.messageText = "\(urls.count)개 항목을 보관함에 넣을까요?"
        a.informativeText = "원본이 남아 있으면 Finder와 검색에 계속 보입니다. 숨기려면 원본을 삭제하세요. 암호화한 사본을 검증한 뒤에 휴지통을 거치지 않고 바로 삭제합니다."
        a.addButton(withTitle: "넣고 원본 삭제"); a.addButton(withTitle: "원본 유지"); a.addButton(withTitle: "취소")
        let r = a.runModal()
        guard r != .alertThirdButtonReturn else { return }
        let remove = r == .alertFirstButtonReturn, base = currentDir
        busy = "암호화하는 중…"
        Task {
            let errors: [String] = await Task.detached {
                var errs: [String] = []
                func add(_ u: URL, _ dir: String) {
                    do { try store.add(file: u, dir: dir, removeOriginal: remove) }
                    catch { errs.append("\(u.lastPathComponent): \(error.localizedDescription)") }
                }
                for u in urls {
                    let v = try? u.resourceValues(forKeys: [.isDirectoryKey, .isPackageKey])
                    if v?.isPackage == true { errs.append("\(u.lastPathComponent): 패키지는 zip으로 압축해 넣어 주세요."); continue }
                    guard v?.isDirectory == true else { add(u, base); continue }
                    let found = FolderAbsorber.pendingFiles(in: u), top = base.isEmpty ? u.lastPathComponent : base + "/" + u.lastPathComponent
                    for f in found.files {
                        add(f.url, f.dir.isEmpty ? top : top + "/" + f.dir)
                    }
                    errs += found.packages.map { "\($0.lastPathComponent): 패키지는 zip으로 압축해 넣어 주세요." }
                }
                return errs
            }.value
            busy = nil
            if !errors.isEmpty { alert = "넣지 못한 항목 \(errors.count)개 (원본은 그대로 있습니다)\n" + errors.prefix(8).joined(separator: "\n") }
            reload()
        }
    }

    func export(_ list: [VaultItem]) {
        guard let store, let key = privateKey, !list.isEmpty else { return }
        let p = NSOpenPanel()
        p.canChooseFiles = false; p.canChooseDirectories = true; p.canCreateDirectories = true
        p.prompt = "여기로 내보내기"; p.message = "내보낸 사본은 암호화되지 않아 Finder와 검색에 보입니다."
        guard p.runModal() == .OK, let dest = p.url else { return }
        let d = dest.resolvingSymlinksInPath().path
        guard d != store.folder.path, !d.hasPrefix(store.folder.path + "/") else { alert = "보관함 폴더가 아닌 다른 곳을 골라 주세요."; return }
        busy = "내보내는 중…"
        Task {
            let errors: [String] = await Task.detached {
                list.compactMap { i in
                    do { try store.export(i, to: dest, keepFolders: list.count > 1, privateKey: key); return nil }
                    catch { return "\(i.meta.name): \(error.localizedDescription)" }
                }
            }.value
            busy = nil
            alert = errors.isEmpty ? "\(list.count)개를 내보냈습니다. 보관함에도 그대로 남아 있습니다." : "내보내지 못한 항목\n" + errors.prefix(8).joined(separator: "\n")
        }
    }

    func delete(_ list: [VaultItem]) {
        guard let store, !list.isEmpty else { return }
        let a = NSAlert()
        a.alertStyle = .critical
        a.messageText = list.count == 1 ? "'\(list[0].meta.name)'을(를) 영구 삭제할까요?" : "\(list.count)개 항목을 영구 삭제할까요?"
        a.informativeText = "휴지통으로 가지 않으며 되돌릴 수 없습니다."
        a.addButton(withTitle: "취소"); a.addButton(withTitle: "영구 삭제").hasDestructiveAction = true
        guard a.runModal() == .alertSecondButtonReturn else { return }
        for i in list { do { try store.delete(i) } catch { alert = error.localizedDescription } }
        preview = nil
        reload()
    }

    func thumbnail(_ item: VaultItem) async -> NSImage? {
        if let c = thumbs.object(forKey: item.id as NSString) { return c }
        let kind = ItemKind(name: item.meta.name)
        guard kind == .image || kind == .video, let r = try? reader(item) else { return nil }
        await ThumbGate.shared.enter()
        var img: NSImage?
        if !Task.isCancelled {
            img = kind == .video ? await Decoder.videoFrame(r, maxPixel: 400)
                : await Task.detached { r.meta.size < 300 << 20 ? (try? r.readAll()).flatMap { Decoder.image($0, maxPixel: 400) } : nil }.value
        }
        await ThumbGate.shared.leave()
        if let img, privateKey != nil { thumbs.setObject(img, forKey: item.id as NSString, cost: Int(img.size.width * img.size.height * 4)) }
        return img
    }
}

/// 썸네일을 한꺼번에 너무 많이 만들지 않도록 제한
actor ThumbGate {
    static let shared = ThumbGate()
    private var free = 4, waiting: [CheckedContinuation<Void, Never>] = []
    func enter() async { if free > 0 { free -= 1 } else { await withCheckedContinuation { waiting.append($0) } } }
    func leave() { if waiting.isEmpty { free += 1 } else { waiting.removeFirst().resume() } }
}
