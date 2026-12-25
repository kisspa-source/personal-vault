import AVKit
import LocalAuthentication
import PDFKit
import ServiceManagement
import SwiftUI

@main
struct SecretVaultApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var model = VaultModel()
    var body: some Scene {
        Window("개인보관함", id: "main") {
            RootView().environmentObject(model).frame(minWidth: 760, minHeight: 520)
                .onDisappear { model.lock(promptOnReturn: true) }
                #if UITEST
                .task { await UITest.run(model) }
                #endif
        }
        .defaultSize(width: 980, height: 680)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("파일 넣기…") { model.pickAndImport() }.keyboardShortcut("o").disabled(model.phase != .unlocked)
                Button("지금 잠그기") { model.lock() }.keyboardShortcut("l").disabled(model.phase != .unlocked)
            }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    @MainActor static var blockCapture = true
    func applicationWillFinishLaunching(_ n: Notification) {
        UserDefaults.standard.set(false, forKey: "NSQuitAlwaysKeepsWindows") // 창 내용 저장 안 함
        NSWindow.allowsAutomaticWindowTabbing = false
        var none = rlimit(rlim_cur: 0, rlim_max: 0)
        setrlimit(RLIMIT_CORE, &none) // 비정상 종료 때 메모리를 디스크에 남기지 않음
        // 모든 창(시트·전체 화면 포함)을 화면 캡처와 화면 공유에서 제외
        for name in [NSWindow.didUpdateNotification, NSWindow.didBecomeKeyNotification, NSWindow.didChangeOcclusionStateNotification] {
            NotificationCenter.default.addObserver(forName: name, object: nil, queue: nil) { n in
                MainActor.assumeIsolated {
                    guard AppDelegate.blockCapture, let w = n.object as? NSWindow, w.sharingType != .none else { return }
                    w.sharingType = .none
                }
            }
        }
    }
    // 창을 닫아도 계속 실행되어 지정 폴더를 지킵니다.
    func applicationShouldTerminateAfterLastWindowClosed(_ s: NSApplication) -> Bool { false }
}

struct RootView: View {
    @EnvironmentObject var model: VaultModel
    var body: some View {
        ZStack {
            switch model.phase {
            case .setup: SetupView()
            case .locked: LockView()
            case .unlocked: BrowserView()
            }
            if let b = model.busy {
                HStack(spacing: 10) { ProgressView().controlSize(.small); Text(b) }
                    .padding(16).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .alert("개인보관함", isPresented: .init(get: { model.alert != nil }, set: { if !$0 { model.alert = nil } })) {
            Button("확인") {}
        } message: { Text(model.alert ?? "") }
    }
}

/// 복구 코드를 보여 주고 저장했는지 확인합니다.
struct RecoveryCodeBox: View {
    let code: String
    @Binding var saved: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("맥이 고장 나거나 초기화되면 이 코드로만 파일을 열 수 있습니다. 종이에 적거나 휴대폰처럼 이 맥이 아닌 곳에 보관하세요.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Text(code).font(.system(size: 17, weight: .medium, design: .monospaced)).textSelection(.enabled)
                Spacer()
                Button("복사 (1분 뒤 지움)") { copy() }
            }
            .padding(12).background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
            Toggle("복구 코드를 안전한 곳에 보관했습니다.", isOn: $saved)
        }
    }

    /// 다른 기기로 넘기지 않고, 클립보드 관리 앱에 비밀로 표시하고, 1분 뒤 지웁니다.
    private func copy() {
        let pb = NSPasteboard.general
        pb.prepareForNewContents(with: .currentHostOnly)
        pb.setString(code, forType: .string)
        pb.setString("", forType: .init("org.nspasteboard.ConcealedType"))
        let count = pb.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + 60) { if pb.changeCount == count { pb.clearContents() } }
    }
}

struct SetupView: View {
    @EnvironmentObject var model: VaultModel
    @State private var folder = URL(fileURLWithPath: NSHomeDirectory() + "/개인보관함")
    @State private var code: String?
    @State private var saved = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let code {
                Text("복구 코드 보관하기").font(.title.bold())
                RecoveryCodeBox(code: code, saved: $saved)
                HStack {
                    Button("뒤로") { self.code = nil; saved = false }
                    Button("만들기") { Task { await model.create(folder: folder, code: code) } }
                        .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(!saved || model.busy != nil)
                }
            } else {
                Text("개인보관함 만들기").font(.title.bold())
                Text("이 폴더에 넣은 파일은 암호화되어 Finder와 Spotlight에서 보이지 않습니다. 열 때마다 Touch ID나 맥 비밀번호로 인증합니다.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Image(systemName: "folder.fill").foregroundStyle(.tint)
                    Text((folder.path as NSString).abbreviatingWithTildeInPath).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Button("폴더 선택…", action: choose)
                }
                .padding(12).background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
                if VaultStore.exists(at: folder) {
                    Text("이미 만들어 둔 보관함입니다.").foregroundStyle(.secondary)
                    Button("이 보관함 열기") { model.attach(folder) }.buttonStyle(.borderedProminent)
                } else {
                    Button("계속", action: next).buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                }
            }
        }
        .controlSize(.large).frame(width: 460).padding(40)
    }

    private func choose() {
        let p = NSOpenPanel()
        p.canChooseFiles = false; p.canChooseDirectories = true; p.canCreateDirectories = true
        p.prompt = "이 폴더로 지정"
        if p.runModal() == .OK, let u = p.url { folder = u }
    }

    private func next() {
        if let r = VaultModel.rejection(for: folder) { model.alert = r; return }
        let n = FolderAbsorber.pendingFiles(in: folder).files.count
        if n > 0 {
            let a = NSAlert()
            a.messageText = "폴더에 이미 파일 \(n)개가 있습니다."
            a.informativeText = "계속하면 모두 암호화되고 원본은 폴더에서 사라집니다. 이후에는 이 앱에서만 볼 수 있습니다."
            a.addButton(withTitle: "모두 암호화"); a.addButton(withTitle: "취소")
            guard a.runModal() == .alertFirstButtonReturn else { return }
        }
        code = RecoveryCode.generate()
    }
}

struct LockView: View {
    @EnvironmentObject var model: VaultModel
    @State private var recovery = ""
    @State private var wrong = false
    @State private var useRecovery = false
    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.fill").font(.system(size: 44)).foregroundStyle(.tint)
            Text("잠겨 있습니다").font(.title2.bold())
            if model.deviceReady && !useRecovery {
                Button { Task { await model.authenticate() } } label: { Label("Touch ID 또는 맥 비밀번호로 열기", systemImage: "touchid") }
                    .buttonStyle(.borderedProminent).controlSize(.large).keyboardShortcut(.defaultAction)
                Button("복구 코드로 열기") { useRecovery = true }.buttonStyle(.link)
            } else {
                Text("복구 코드나 전에 정한 비밀번호를 한 번 입력하면, 다음부터는 Touch ID나 맥 비밀번호로 열 수 있습니다.")
                    .foregroundStyle(.secondary).multilineTextAlignment(.center).frame(width: 340).fixedSize(horizontal: false, vertical: true)
                SecureField("복구 코드", text: $recovery).textFieldStyle(.roundedBorder).controlSize(.large).frame(width: 340).onSubmit(submit)
                Text(wrong ? "복구 코드가 맞지 않습니다." : " ").foregroundStyle(.red)
                HStack {
                    if model.deviceReady { Button("뒤로") { useRecovery = false; recovery = ""; wrong = false } }
                    Button("열기", action: submit).buttonStyle(.borderedProminent).disabled(recovery.isEmpty || model.busy != nil)
                }.controlSize(.large)
            }
        }
    }
    private func submit() {
        guard !recovery.isEmpty, model.busy == nil else { return }
        let r = recovery
        recovery = ""
        Task { wrong = !(await model.unlock(recovery: r)) }
    }
}

struct BrowserView: View {
    enum Filter: String, CaseIterable { case all = "전체", image = "이미지", video = "동영상", other = "기타" }
    @EnvironmentObject var model: VaultModel
    @State private var query = ""
    @State private var filter = Filter.all
    @State private var changingRecovery = false
    @State private var loginItem = SMAppService.mainApp.status == .enabled

    private var flat: Bool { !query.isEmpty || filter != .all }
    private var files: [VaultItem] {
        model.items.filter { i in
            let k = ItemKind(name: i.meta.name)
            let kindOK: Bool = switch filter {
            case .all: true
            case .image: k == .image
            case .video: k == .video
            case .other: k != .image && k != .video
            }
            return kindOK && (query.isEmpty || i.meta.name.localizedCaseInsensitiveContains(query)) && (flat || i.meta.dir == model.currentDir)
        }
    }
    private var folders: [String] {
        guard !flat else { return [] }
        let prefix = model.currentDir.isEmpty ? "" : model.currentDir + "/"
        return Set(model.items.compactMap { i -> String? in
            guard i.meta.dir.hasPrefix(prefix), i.meta.dir.count > prefix.count else { return nil }
            return i.meta.dir.dropFirst(prefix.count).split(separator: "/").first.map(String.init)
        }).sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }
    private var order: [String] { folders.map { VaultModel.folderPrefix + $0 } + files.map(\.id) }
    private var selected: [VaultItem] { model.items.filter { model.selection.contains($0.id) } }

    var body: some View {
        ZStack {
            grid
            if let p = model.preview { PreviewView(item: p, siblings: files).id(p.id).background(.background) }
        }
        .toolbar {
            ToolbarItemGroup {
                Picker("종류", selection: $filter) { ForEach(Filter.allCases, id: \.self) { Text($0.rawValue) } }.pickerStyle(.segmented)
                Button { model.pickAndImport() } label: { Label("파일 넣기", systemImage: "plus") }.help("파일 넣기")
                Button { model.lock() } label: { Label("잠그기", systemImage: "lock") }.help("지금 잠그기")
                Menu {
                    Button("전체 내보내기…") { model.export(model.items) }.disabled(model.items.isEmpty)
                    Button("새 복구 코드…") { changingRecovery = true }
                    Button("지정 폴더 열기") { if let f = model.store?.folder { NSWorkspace.shared.open(f) } }
                    Divider()
                    Toggle("로그인할 때 자동 실행", isOn: .init(get: { loginItem }, set: setLogin))
                } label: { Label("더 보기", systemImage: "ellipsis.circle") }
            }
        }
        .searchable(text: $query, prompt: "보관함에서 검색")
        .sheet(isPresented: $changingRecovery) { RecoverySheet() }
        .dropDestination(for: URL.self) { urls, _ in model.importFiles(urls); return true }
        .onChange(of: filter) { model.preview = nil }
        .onChange(of: order, initial: true) { model.gridOrder = order }
    }

    private var grid: some View {
        VStack(spacing: 0) {
            if !model.problems.isEmpty || model.damaged > 0 { notice }
            if !flat && !model.currentDir.isEmpty {
                HStack {
                    Button { model.goUp() } label: { Label("위로", systemImage: "chevron.left") }.help("상위 폴더 (⌘←)")
                    Text(model.currentDir).foregroundStyle(.secondary)
                    Spacer()
                }.padding(.horizontal, 20).padding(.top, 12)
            }
            if files.isEmpty && folders.isEmpty {
                ContentUnavailableView(flat ? "찾는 파일이 없습니다" : "아직 비어 있습니다", systemImage: flat ? "magnifyingglass" : "tray",
                                       description: Text(flat ? "" : "지정한 폴더에 파일을 넣거나, 이 창으로 끌어다 놓으세요."))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in ScrollView {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 140, maximum: 180), spacing: 16)], spacing: 16) {
                        ForEach(folders, id: \.self) { f in
                            let id = VaultModel.folderPrefix + f
                            VStack(spacing: 8) {
                                Image(systemName: "folder.fill").font(.system(size: 52)).foregroundStyle(.tint).frame(height: 110)
                                Text(f).lineLimit(2)
                            }
                            .padding(8).frame(maxWidth: .infinity)
                            .background(model.selection.contains(id) ? Color.accentColor.opacity(0.2) : .clear, in: RoundedRectangle(cornerRadius: 10))
                            .contentShape(Rectangle())
                            .onTapGesture(count: 2) { model.enter(f) }
                            .simultaneousGesture(TapGesture().onEnded { model.select(id) })
                            .id(id)
                        }
                        ForEach(files) { item in
                            Cell(item: item, selected: model.selection.contains(item.id))
                                .onTapGesture(count: 2) { model.preview = item }
                                .simultaneousGesture(TapGesture().onEnded { click(item) })
                                .contextMenu {
                                    let t = model.selection.contains(item.id) ? selected : [item]
                                    Button("열기") { model.preview = item }
                                    Button("내보내기…") { model.export(t) }
                                    Divider()
                                    Button("영구 삭제…", role: .destructive) { model.delete(t) }
                                }
                        }
                    }.padding(20)
                }
                .onGeometryChange(for: Int.self) { max(1, Int(($0.size.width - 40 + 16) / 156)) } action: { model.columns = $0 }
                .onChange(of: model.focusID) { if let f = model.focusID { proxy.scrollTo(f) } }
                }
            }
            Divider()
            HStack {
                Text(selected.isEmpty ? "\(files.count)개 파일" : "\(selected.count)개 선택")
                Spacer()
                if !selected.isEmpty {
                    Button("내보내기…") { model.export(selected) }
                    Button("영구 삭제…", role: .destructive) { model.delete(selected) }
                }
            }.font(.callout).foregroundStyle(.secondary).padding(.horizontal, 20).frame(height: 38)
        }
    }

    private var notice: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(model.problems.sorted { $0.key < $1.key }.prefix(3), id: \.key) { p in
                Label("아직 숨겨지지 않음: \(p.key). \(p.value)", systemImage: "exclamationmark.triangle.fill")
            }
            if model.damaged > 0 { Label("손상되어 읽을 수 없는 항목 \(model.damaged)개", systemImage: "exclamationmark.triangle.fill") }
        }
        .font(.callout).frame(maxWidth: .infinity, alignment: .leading).padding(12).background(.yellow.opacity(0.2))
    }

    private func click(_ item: VaultItem) {
        if NSEvent.modifierFlags.contains(.command) {
            if model.selection.remove(item.id) == nil { model.selection.insert(item.id) }
        } else { model.select(item.id) }
    }

    private func setLogin(_ on: Bool) {
        do { if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() } }
        catch { model.alert = "자동 실행을 바꾸지 못했습니다. 앱을 응용 프로그램 폴더로 옮긴 뒤 다시 시도해 주세요.\n\(error.localizedDescription)" }
        loginItem = SMAppService.mainApp.status == .enabled
    }
}

struct Cell: View {
    @EnvironmentObject var model: VaultModel
    let item: VaultItem
    let selected: Bool
    @State private var image: NSImage?
    var body: some View {
        let kind = ItemKind(name: item.meta.name)
        VStack(spacing: 8) {
            ZStack {
                RoundedRectangle(cornerRadius: 8).fill(.quaternary.opacity(0.5))
                if let image { Image(nsImage: image).resizable().scaledToFit().clipShape(RoundedRectangle(cornerRadius: 6)).padding(4) }
                else { Image(systemName: kind.symbol).font(.system(size: 36)).foregroundStyle(.secondary) }
                if kind == .video, image != nil {
                    Image(systemName: "play.circle.fill").font(.system(size: 30)).foregroundStyle(.white, .black.opacity(0.5))
                }
            }.frame(height: 110)
            Text(item.meta.name).lineLimit(2).multilineTextAlignment(.center).truncationMode(.middle)
            Text(ByteCountFormatter.string(fromByteCount: item.meta.size, countStyle: .file)).font(.caption).foregroundStyle(.secondary)
        }
        .padding(8).frame(maxWidth: .infinity)
        .background(selected ? Color.accentColor.opacity(0.2) : .clear, in: RoundedRectangle(cornerRadius: 10))
        .contentShape(Rectangle())
        .task(id: item.id) { image = await model.thumbnail(item) }
    }
}

struct RecoverySheet: View {
    @EnvironmentObject var model: VaultModel
    @Environment(\.dismiss) private var dismiss
    @State private var code = RecoveryCode.generate()
    @State private var saved = false
    @State private var working = false
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("새 복구 코드").font(.headline)
            RecoveryCodeBox(code: code, saved: $saved)
            Text("바꾸면 이전 복구 코드나 비밀번호로는 열 수 없습니다.").font(.callout).foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button("취소", role: .cancel) { dismiss() }
                Button("이 코드로 바꾸기") {
                    working = true
                    Task { if await model.replaceRecovery(code: code) { dismiss() }; working = false }
                }.keyboardShortcut(.defaultAction).disabled(!saved || working)
            }
        }.frame(width: 440).padding(24)
    }
}

// MARK: 미리보기

struct PreviewView: View {
    enum Content { case loading, image(NSImage), gif(Data), media(AVPlayer, EncryptedAssetLoader), pdf(PDFDocument), rich(NSAttributedString), message(String) }
    @EnvironmentObject var model: VaultModel
    let item: VaultItem
    let siblings: [VaultItem]
    @State private var content = Content.loading
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button { model.closePreview() } label: { Label("목록", systemImage: "chevron.left") }.keyboardShortcut(.cancelAction).help("목록으로 (⌘←, Esc)")
                Spacer()
                Text(item.meta.name).font(.headline).lineLimit(1).truncationMode(.middle)
                Spacer()
                Button { model.movePreview(-1) } label: { Image(systemName: "arrow.left") }.help("이전 파일").disabled(neighbor(-1) == nil)
                Button { model.movePreview(1) } label: { Image(systemName: "arrow.right") }.help("다음 파일").disabled(neighbor(1) == nil)
                Button("내보내기…") { model.export([item]) }
            }.padding(12)
            Divider()
            view.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .focusable().focusEffectDisabled().focused($focused)
        .onAppear { model.previewSiblings = siblings }
        .onChange(of: siblings) { model.previewSiblings = siblings }
        .task { focused = true; await load() }
        .onDisappear { if case .media(let p, _) = content { p.pause(); p.replaceCurrentItem(with: nil) } }
    }

    @ViewBuilder private var view: some View {
        switch content {
        case .loading: ProgressView()
        case .image(let i): ZoomableImage(image: i)
        case .gif(let d): AnimatedImage(data: d)
        case .media(let p, _): PlayerView(player: p)
        case .pdf(let d): PDFPreview(document: d)
        case .rich(let s): TextPreview(text: s)
        case .message(let m): ContentUnavailableView("미리볼 수 없습니다", systemImage: "eye.slash", description: Text(m))
        }
    }

    private func neighbor(_ d: Int) -> VaultItem? {
        guard let i = siblings.firstIndex(where: { $0.id == item.id }), siblings.indices.contains(i + d) else { return nil }
        return siblings[i + d]
    }

    private func load() async {
        if model.flipping {
            // 빠르게 넘기는 동안에는 썸네일만 보여 주고, 멈추면 원본을 엽니다.
            if let l = model.lastImage { content = .image(l) }
            if let t = await model.thumbnail(item), !Task.isCancelled { content = .image(t); model.lastImage = t }
            do { try await Task.sleep(nanoseconds: 200_000_000) } catch { return }
        }
        do {
            let r = try model.reader(item), kind = ItemKind(name: item.meta.name)
            if kind == .video || kind == .audio {
                let l = EncryptedAssetLoader(reader: r)
                guard (try? await l.asset.load(.isPlayable)) == true else {
                    content = .message("macOS가 재생할 수 없는 형식입니다(예: MKV, AVI, WMV). 내보내면 다른 앱으로 볼 수 있습니다."); return
                }
                guard !Task.isCancelled, model.privateKey != nil else { return }
                let p = AVPlayer(playerItem: AVPlayerItem(asset: l.asset))
                content = .media(p, l); model.player = p; p.play()
                return
            }
            guard kind != .other else { content = .message("지원하지 않는 형식입니다. 내보내면 다른 앱으로 볼 수 있습니다."); return }
            guard item.meta.size < 500 << 20 else { content = .message("500MB가 넘는 파일입니다. 내보내서 확인해 주세요."); return }
            let data = try await Task.detached { try r.readAll() }.value
            guard !Task.isCancelled else { return }
            switch kind {
            case .image where item.meta.name.lowercased().hasSuffix(".gif"): content = .gif(data)
            case .image:
                let i = await Task.detached { Decoder.image(data, maxPixel: 6000) }.value
                if let i, !Task.isCancelled, model.privateKey != nil { model.lastImage = i }
                content = i.map { .image($0) } ?? .message("이미지를 읽을 수 없습니다.")
            case .pdf: content = PDFDocument(data: data).map { .pdf($0) } ?? .message("PDF를 읽을 수 없습니다.")
            case .richText:
                content = (try? NSAttributedString(data: data, options: [:], documentAttributes: nil)).map { .rich($0) } ?? .message("문서를 읽을 수 없습니다.")
            default:
                content = .rich(NSAttributedString(string: Decoder.text(data.prefix(5 << 20)),
                    attributes: [.font: NSFont.monospacedSystemFont(ofSize: 13, weight: .regular), .foregroundColor: NSColor.textColor]))
            }
        } catch { content = .message(error.localizedDescription) }
    }
}

struct ZoomableImage: View {
    let image: NSImage
    @State private var zoom: CGFloat = 1
    @GestureState private var pinch: CGFloat = 1
    var body: some View {
        GeometryReader { g in
            let z = min(8, max(1, zoom * pinch))
            ScrollView([.horizontal, .vertical]) {
                Image(nsImage: image).resizable().scaledToFit().frame(width: g.size.width * z, height: g.size.height * z)
            }
            .gesture(MagnifyGesture().updating($pinch) { v, s, _ in s = v.magnification }.onEnded { zoom = min(8, max(1, zoom * $0.magnification)) })
            .onTapGesture(count: 2) { zoom = zoom > 1 ? 1 : 2.5 }
        }
    }
}

struct AnimatedImage: NSViewRepresentable {
    let data: Data
    func makeNSView(context: Context) -> NSImageView {
        let v = NSImageView()
        v.animates = true; v.imageScaling = .scaleProportionallyUpOrDown; v.image = NSImage(data: data)
        v.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        v.setContentCompressionResistancePriority(.defaultLow, for: .vertical)
        return v
    }
    func updateNSView(_ v: NSImageView, context: Context) {}
}

struct PlayerView: NSViewRepresentable {
    let player: AVPlayer
    func makeNSView(context: Context) -> AVPlayerView {
        let v = AVPlayerView()
        v.updatesNowPlayingInfoCenter = false // 제어 센터 '지금 재생 중'에 노출 방지
        v.allowsPictureInPicturePlayback = false
        v.controlsStyle = .floating
        v.showsFullScreenToggleButton = true
        v.player = player
        return v
    }
    func updateNSView(_ v: AVPlayerView, context: Context) {}
}

struct PDFPreview: NSViewRepresentable {
    let document: PDFDocument
    func makeNSView(context: Context) -> PDFView { let v = PDFView(); v.autoScales = true; v.document = document; return v }
    func updateNSView(_ v: PDFView, context: Context) {}
}

struct TextPreview: NSViewRepresentable {
    let text: NSAttributedString
    func makeNSView(context: Context) -> NSScrollView {
        let s = NSTextView.scrollableTextView(), t = s.documentView as! NSTextView
        t.isEditable = false; t.textContainerInset = .init(width: 20, height: 20); t.textStorage?.setAttributedString(text)
        return s
    }
    func updateNSView(_ v: NSScrollView, context: Context) {}
}

#if UITEST
// 화면 확인용 빌드에서만 포함됩니다. 배포용 앱에는 들어가지 않습니다.
@MainActor enum UITest {
    static func shot(_ name: String) {
        guard let w = NSApp.windows.first(where: { $0.isVisible && $0.title == "개인보관함" }), let v = w.contentView?.superview,
              let rep = v.bitmapImageRepForCachingDisplay(in: v.bounds) else { print("no window"); return }
        v.cacheDisplay(in: v.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: ProcessInfo.processInfo.environment["SV_OUT"]! + "/\(name).png"))
    }
    static func wait(_ s: Double) async { try? await Task.sleep(nanoseconds: UInt64(s * 1e9)) }
    static func run(_ m: VaultModel) async {
        let env = ProcessInfo.processInfo.environment
        guard let f = env["SV_FOLDER"], env["SV_OUT"] != nil else { return }
        let folder = URL(fileURLWithPath: f)
        await wait(1); shot("1-setup")
        await m.create(folder: folder, code: "TEST-CODE-0000-1111-2222-3333")
        await wait(3)
        for _ in 0..<40 where m.items.count < 45 { await wait(0.5) }
        await wait(1); print("items", m.items.count, "problems", m.problems); shot("2-grid")
        for (n, ext) in [("3-image", "png"), ("4-pdf", "pdf"), ("5-text", "txt"), ("6-video", "mov")] {
            if let i = m.items.first(where: { $0.meta.name.hasSuffix(ext) }) {
                m.preview = i; let t0 = Date(); if ext == "mov" { for _ in 0..<60 where m.player == nil || (m.player!.currentTime().seconds) <= 0 { await wait(0.1) }; print("video started after", Date().timeIntervalSince(t0), "preview still", m.preview?.id == i.id) } else { await wait(2) }; shot(n)
                if ext == "mov" {
                    func find(_ v: NSView) -> AVPlayerView? { (v as? AVPlayerView) ?? v.subviews.lazy.compactMap(find).first }
                    print("video frame on screen", NSApp.windows.compactMap { $0.contentView.flatMap(find) }.first?.isReadyForDisplay ?? false)
                    print("video playing", m.player?.timeControlStatus == .playing, m.player?.currentTime().seconds ?? -1) }
            } else { print("missing", ext) }
        }
        let seq = m.items.filter { $0.meta.name.hasPrefix("연속") }
        m.preview = seq[0]; await wait(1)
        func press(_ rep: Bool, _ type: NSEvent.EventType = .keyDown) {
            let w = NSApp.windows.first { $0.isVisible && $0.title == "개인보관함" }!
            NSApp.postEvent(NSEvent.keyEvent(with: type, location: .zero, modifierFlags: [.numericPad, .function], timestamp: ProcessInfo.processInfo.systemUptime,
                windowNumber: w.windowNumber, context: nil, characters: "\u{F703}", charactersIgnoringModifiers: "\u{F703}", isARepeat: rep, keyCode: 124)!, atStart: false)
        }
        func at() -> Int { seq.firstIndex { $0.id == m.preview?.id } ?? -1 }
        press(false); await wait(0.5); print("single press moved", at())
        for _ in 0..<11 { press(true); await wait(0.09) }
        press(false, .keyUp); await wait(0.1)
        let held = at(); print("held 1s (90ms repeat) moved to", held); shot("8-held")
        await wait(1.5); print("stopped at same", at() == held); shot("9-after-hold")
        for _ in 0..<35 { press(true); await wait(0.09) }
        press(false, .keyUp)
        print("reaches end", at() == seq.count - 1 || m.neighbor(1) == nil, at())
        func key(_ code: UInt16, _ mods: NSEvent.ModifierFlags = []) async {
            let w = NSApp.windows.first { $0.isVisible && $0.title == "개인보관함" }!
            NSApp.postEvent(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: mods, timestamp: ProcessInfo.processInfo.systemUptime,
                windowNumber: w.windowNumber, context: nil, characters: " ", charactersIgnoringModifiers: " ", isARepeat: false, keyCode: code)!, atStart: false)
            await wait(0.4)
        }
        let last = m.preview?.id
        await key(123, .command); print("cmd-left: preview -> list", m.preview == nil && m.selection == [last ?? ""])
        m.select("d:사진"); await key(125, .command); print("cmd-down: enter folder", m.currentDir == "사진")
        await key(124); await key(49); print("arrow+space: preview", m.preview?.meta.name == "하위사진.png")
        await key(49); print("space: close", m.preview == nil)
        await key(126, .command); print("cmd-up: parent", m.currentDir == "" && m.selection == ["d:사진"]); shot("10-folder-selected")
        await key(124); let one = m.focusID; await key(125); print("arrows move", one == m.gridOrder[1], m.focusID == m.gridOrder[1 + m.columns], "columns", m.columns)
        await key(0, .command); print("cmd-A", m.selection.count == m.items.filter { $0.meta.dir.isEmpty }.count)
        print("damaged", m.damaged)
        m.preview = m.items.first { $0.meta.name == "풍경.png" }; await wait(1.5)
        let w = NSApp.windows.first { $0.isVisible && $0.title == "개인보관함" }!
        print("all windows blocked", NSApp.windows.filter(\.isVisible).allSatisfy { $0.sharingType == .none })
        AppDelegate.blockCapture = false; w.sharingType = .readOnly; await wait(0.5)
        try? "\(w.windowNumber)".write(toFile: env["SV_OUT"]! + "/cap-open", atomically: true, encoding: .utf8); await wait(4)
        AppDelegate.blockCapture = true; w.sharingType = .none; await wait(0.5)
        try? "\(w.windowNumber)".write(toFile: env["SV_OUT"]! + "/cap-blocked", atomically: true, encoding: .utf8); await wait(4)
        m.lock(); await wait(1); shot("7-locked")
        print("locked: key", m.privateKey == nil, "items", m.items.isEmpty)
        let c = LAContext(); c.interactionNotAllowed = true; let st = m.store!
        print("device enrolled", m.deviceReady, "blocked without user", await Task.detached { (try? st.unlockWithDevice(c)) == nil }.value)
        print("wrong code rejected", await m.unlock(recovery: "nope-nope") == false, "right code", await m.unlock(recovery: "testcode0000111122223333"))
        await wait(1); print("items again", m.items.count)
        NSApp.windows.first { $0.title == "개인보관함" }?.close(); await wait(1)
        print("closed window locks", m.phase == .locked, "app alive")
        exit(0)
    }
}
#endif
