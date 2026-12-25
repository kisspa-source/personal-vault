import Foundation
import CryptoKit
import CommonCrypto
import Darwin
import LocalAuthentication

// 파일 형식 (항목 1개 = 파일 1개, 이름은 무작위 UUID)
//   magic(8) | 임시 공개키(32) | 메타 길이 u32 LE | 암호화된 메타 | 암호화된 256KB 조각들
// 파일마다 X25519 임시 키로 새 키를 만들고 AES-256-GCM으로 암호화합니다.
// 공개키만으로 암호화할 수 있어 앱이 잠긴 상태에서도 새 파일을 숨길 수 있고,
// 읽으려면 비밀번호로만 풀리는 개인키가 필요합니다.

enum VaultError: LocalizedError {
    case message(String)
    case wrongPassword
    case corrupted
    var errorDescription: String? {
        switch self {
        case .message(let m): return m
        case .wrongPassword: return "비밀번호가 맞지 않습니다."
        case .corrupted: return "암호화된 파일이 손상되었습니다."
        }
    }
}

struct VaultConfig: Codable {
    var version = 1
    var salt: Data
    var iterations: UInt32
    var publicKey: Data
    var wrappedPrivateKey: Data      // 복구 코드로 감싼 개인키
    var device: DeviceWrap?          // 이 맥의 Secure Enclave로 감싼 개인키
}

/// Secure Enclave 키는 칩 밖으로 나오지 않으며, Touch ID나 맥 비밀번호 인증 없이는 쓸 수 없습니다.
struct DeviceWrap: Codable {
    var enclaveKey: Data
    var ephemeralPublic: Data
    var wrapped: Data
}

enum RecoveryCode {
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ") // 헷갈리는 I L O U 제외
    static func generate() -> String {
        var g = SystemRandomNumberGenerator()
        return (0..<6).map { _ in String((0..<4).map { _ in alphabet.randomElement(using: &g)! }) }.joined(separator: "-")
    }
    static func normalize(_ s: String) -> String {
        s.uppercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber) }
            .replacingOccurrences(of: "O", with: "0").replacingOccurrences(of: "I", with: "1").replacingOccurrences(of: "L", with: "1")
    }
}

struct ItemMeta: Codable, Equatable {
    var name: String
    var dir: String          // 보관함 안의 하위 폴더 경로 ("" = 최상위)
    var size: Int64
    var created: Date
    var modified: Date
    var added: Date
}

struct VaultItem: Identifiable, Equatable {
    let id: String
    let url: URL
    let meta: ItemMeta
}

private let magic = Data("SVAULT01".utf8)
private let chunkSize = 256 * 1024
private let tagSize = 16

private func itemKeys(shared: SharedSecret, eph: Data, vaultPub: Data) -> (meta: SymmetricKey, content: SymmetricKey) {
    func k(_ info: String) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: eph + vaultPub,
                                       sharedInfo: Data(info.utf8), outputByteCount: 32)
    }
    return (k("SecretVault meta v1"), k("SecretVault content v1"))
}

private func chunkNonce(_ index: Int64) throws -> AES.GCM.Nonce {
    var d = Data(count: 4)
    withUnsafeBytes(of: UInt64(index).bigEndian) { d.append(contentsOf: $0) }
    return try AES.GCM.Nonce(data: d)
}

private func posixError(_ what: String) -> VaultError {
    .message("\(what): \(String(cString: strerror(errno)))")
}

/// 암호화된 항목을 메모리에서만 풀어 읽습니다. 평문은 디스크에 쓰지 않습니다.
final class ItemReader: @unchecked Sendable {
    let meta: ItemMeta
    private let fd: Int32
    private let dataStart: Int64
    private let key: SymmetricKey

    convenience init(url: URL, privateKey: Curve25519.KeyAgreement.PrivateKey) throws {
        try self.init(url: url) { eph in
            let shared = try privateKey.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: eph))
            return itemKeys(shared: shared, eph: eph, vaultPub: privateKey.publicKey.rawRepresentation)
        }
    }

    fileprivate init(url: URL, keys: (Data) throws -> (meta: SymmetricKey, content: SymmetricKey)) throws {
        let fd = open(url.path, O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { throw posixError("보관함 파일을 열 수 없습니다") }
        do {
            let head = try Self.pread(fd, 0, 44)
            guard head.prefix(8) == magic else { throw VaultError.corrupted }
            let len = Int(head[40]) | Int(head[41]) << 8 | Int(head[42]) << 16 | Int(head[43]) << 24
            guard len > 28, len < 1 << 20 else { throw VaultError.corrupted }
            let k = try keys(Data(head[8..<40]))
            let sealed = try Self.pread(fd, 44, len)
            let plain = try AES.GCM.open(.init(combined: sealed), using: k.meta)
            let m = try JSONDecoder().decode(ItemMeta.self, from: plain)
            guard m.size >= 0 else { throw VaultError.corrupted }
            meta = m
            key = k.content
            dataStart = Int64(44 + len)
            self.fd = fd
        } catch {
            close(fd)
            throw error
        }
    }

    deinit { close(fd) }

    private static func pread(_ fd: Int32, _ offset: Int64, _ count: Int) throws -> Data {
        var out = Data(count: count)
        var done = 0
        try out.withUnsafeMutableBytes { buf in
            while done < count {
                let n = Darwin.pread(fd, buf.baseAddress! + done, count - done, offset + Int64(done))
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw VaultError.corrupted }
                done += n
            }
        }
        return out
    }

    func read(offset: Int64, length: Int) throws -> Data {
        guard offset >= 0, length > 0, offset < meta.size else { return Data() }
        let end = offset + min(Int64(length), meta.size - offset)
        var out = Data(capacity: Int(end - offset))
        let c = Int64(chunkSize)
        for i in (offset / c)...((end - 1) / c) {
            let start = i * c
            let plainLen = min(c, meta.size - start)
            let raw = try Self.pread(fd, dataStart + i * (c + Int64(tagSize)), Int(plainLen) + tagSize)
            let box = try AES.GCM.SealedBox(nonce: chunkNonce(i), ciphertext: raw.dropLast(tagSize), tag: raw.suffix(tagSize))
            let plain = try AES.GCM.open(box, using: key)
            let from = Int(max(offset, start) - start), to = Int(min(end, start + plainLen) - start)
            out.append(plain.subdata(in: plain.startIndex + from ..< plain.startIndex + to))
        }
        return out
    }

    func readAll() throws -> Data { try read(offset: 0, length: Int(meta.size)) }

    func forEachBlock(_ body: (Data) throws -> Void) throws {
        var off: Int64 = 0
        while off < meta.size {
            try autoreleasepool {
                let d = try read(offset: off, length: chunkSize * 4)
                guard !d.isEmpty else { throw VaultError.corrupted }
                try body(d)
                off += Int64(d.count)
            }
        }
    }
}

final class VaultStore: @unchecked Sendable {
    let folder: URL
    let storeDir: URL
    let itemsDir: URL
    private(set) var config: VaultConfig

    static func storeURL(_ folder: URL) -> URL { folder.appendingPathComponent(".vault", isDirectory: true) }
    static func exists(at folder: URL) -> Bool {
        ["vault.json", "vault.backup.json"].contains {
            FileManager.default.fileExists(atPath: storeURL(folder).appendingPathComponent($0).path)
        }
    }

    init(folder: URL) throws {
        self.folder = folder.resolvingSymlinksInPath()
        storeDir = Self.storeURL(self.folder)
        itemsDir = storeDir.appendingPathComponent("items", isDirectory: true)
        var found: VaultConfig?
        for n in ["vault.json", "vault.backup.json"] where found == nil {
            if let d = try? Data(contentsOf: storeDir.appendingPathComponent(n)) {
                found = try? JSONDecoder().decode(VaultConfig.self, from: d)
            }
        }
        guard let c = found, c.version == 1 else { throw VaultError.message("보관함 정보를 읽을 수 없습니다: \(folder.path)") }
        config = c
        // 이전 실행에서 끝나지 못한 임시 암호화 파일 정리 (원본은 그대로 남아 있음)
        for u in (try? FileManager.default.contentsOfDirectory(at: itemsDir, includingPropertiesForKeys: nil)) ?? []
        where u.pathExtension == "partial" { try? FileManager.default.removeItem(at: u) }
    }

    // MARK: 만들기 / 비밀번호

    static func create(folder: URL, password: String, iterations: UInt32 = 1_000_000) throws -> VaultStore {
        guard !exists(at: folder) else { throw VaultError.message("이미 보관함이 있는 폴더입니다.") }
        let fm = FileManager.default
        try fm.createDirectory(at: folder, withIntermediateDirectories: true)
        try fm.createDirectory(at: storeURL(folder).appendingPathComponent("items"), withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        chmod(storeURL(folder).path, 0o700)
        let cfg = try wrap(Curve25519.KeyAgreement.PrivateKey(), password: password, iterations: iterations)
        try write(cfg, to: storeURL(folder))
        // 비어 보이는 폴더를 실수로 지우지 않도록 삭제 방지 (홈의 '문서' 폴더와 같은 방식)
        for p in [folder.path, storeURL(folder).path] {
            let t = Process()
            t.executableURL = URL(fileURLWithPath: "/bin/chmod")
            t.arguments = ["+a", "everyone deny delete", p]
            t.standardError = FileHandle.nullDevice
            try? t.run(); t.waitUntilExit()
        }
        return try VaultStore(folder: folder)
    }

    private static func wrap(_ priv: Curve25519.KeyAgreement.PrivateKey, password: String, iterations: UInt32) throws -> VaultConfig {
        var salt = Data(count: 32)
        let rc = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        guard rc == errSecSuccess else { throw VaultError.message("난수를 만들 수 없습니다.") }
        let pub = priv.publicKey.rawRepresentation
        let kek = try deriveKey(password, salt: salt, iterations: iterations)
        let sealed = try AES.GCM.seal(priv.rawRepresentation, using: kek, authenticating: pub).combined!
        return VaultConfig(salt: salt, iterations: iterations, publicKey: pub, wrappedPrivateKey: sealed)
    }

    private static func write(_ c: VaultConfig, to dir: URL) throws {
        let d = try JSONEncoder().encode(c)
        try d.write(to: dir.appendingPathComponent("vault.json"), options: .atomic)
        try d.write(to: dir.appendingPathComponent("vault.backup.json"), options: .atomic)
    }

    private static func deriveKey(_ password: String, salt: Data, iterations: UInt32) throws -> SymmetricKey {
        // 한글 비밀번호가 입력 방식에 따라 달라지지 않도록 정규화
        let pw = Array(password.precomposedStringWithCanonicalMapping.utf8).map { Int8(bitPattern: $0) }
        var out = [UInt8](repeating: 0, count: 32)
        let rc = salt.withUnsafeBytes { s in
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw, pw.count,
                                 s.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                 CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations, &out, 32)
        }
        guard rc == kCCSuccess else { throw VaultError.message("키를 만들 수 없습니다.") }
        return SymmetricKey(data: out)
    }

    func unlock(password: String) throws -> Curve25519.KeyAgreement.PrivateKey {
        let kek = try Self.deriveKey(password, salt: config.salt, iterations: config.iterations)
        guard let box = try? AES.GCM.SealedBox(combined: config.wrappedPrivateKey),
              let raw = try? AES.GCM.open(box, using: kek, authenticating: config.publicKey),
              let priv = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw),
              priv.publicKey.rawRepresentation == config.publicKey
        else { throw VaultError.wrongPassword }
        return priv
    }

    /// 복구 코드(하이픈·대소문자 무관) 또는 예전 버전에서 정한 비밀번호로 엽니다.
    func unlock(recovery: String) throws -> Curve25519.KeyAgreement.PrivateKey {
        if let k = try? unlock(password: recovery) { return k }
        return try unlock(password: RecoveryCode.normalize(recovery))
    }

    // MARK: 이 맥의 인증 (Touch ID / 맥 비밀번호)

    private static func deviceKey(_ s: SharedSecret, _ c: Data) -> SymmetricKey {
        s.hkdfDerivedSymmetricKey(using: SHA256.self, salt: c, sharedInfo: Data("SecretVault device v1".utf8), outputByteCount: 32)
    }

    func enrollDevice(_ priv: Curve25519.KeyAgreement.PrivateKey, requireUser: Bool = true) throws {
        guard SecureEnclave.isAvailable else { throw VaultError.message("이 맥에는 Secure Enclave가 없어 Touch ID나 맥 비밀번호로 열 수 없습니다.") }
        var err: Unmanaged<CFError>?
        let flags: SecAccessControlCreateFlags = requireUser ? [.privateKeyUsage, .userPresence] : [.privateKeyUsage]
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &err) else {
            throw VaultError.message("인증 설정을 만들 수 없습니다.")
        }
        let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
        let eph = P256.KeyAgreement.PrivateKey()
        let key = Self.deviceKey(try eph.sharedSecretFromKeyAgreement(with: se.publicKey), config.publicKey)
        var c = config
        c.device = DeviceWrap(enclaveKey: se.dataRepresentation, ephemeralPublic: eph.publicKey.x963Representation,
                              wrapped: try AES.GCM.seal(priv.rawRepresentation, using: key, authenticating: c.publicKey).combined!)
        try Self.write(c, to: storeDir)
        config = c
    }

    /// 인증 창이 뜨고, 통과해야 칩이 키를 풀어 줍니다. (메인 스레드에서 부르지 마세요)
    func unlockWithDevice(_ context: LAContext) throws -> Curve25519.KeyAgreement.PrivateKey {
        guard let d = config.device else { throw VaultError.message("이 맥이 아직 등록되지 않았습니다.") }
        let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: d.enclaveKey, authenticationContext: context)
        let shared = try se.sharedSecretFromKeyAgreement(with: .init(x963Representation: d.ephemeralPublic))
        let raw = try AES.GCM.open(.init(combined: d.wrapped), using: Self.deviceKey(shared, config.publicKey), authenticating: config.publicKey)
        let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw)
        guard priv.publicKey.rawRepresentation == config.publicKey else { throw VaultError.corrupted }
        return priv
    }

    func setRecovery(code: String, privateKey: Curve25519.KeyAgreement.PrivateKey) throws {
        var c = try Self.wrap(privateKey, password: RecoveryCode.normalize(code), iterations: config.iterations)
        c.device = config.device
        try Self.write(c, to: storeDir)
        config = c
    }

    // MARK: 항목

    func list(privateKey: Curve25519.KeyAgreement.PrivateKey) throws -> (items: [VaultItem], damaged: Int) {
        var items: [VaultItem] = [], bad = 0
        for u in try FileManager.default.contentsOfDirectory(at: itemsDir, includingPropertiesForKeys: nil)
        where UUID(uuidString: u.lastPathComponent) != nil {
            if let r = try? ItemReader(url: u, privateKey: privateKey) {
                items.append(VaultItem(id: u.lastPathComponent, url: u, meta: r.meta))
            } else { bad += 1 }
        }
        return (items, bad)
    }

    func delete(_ item: VaultItem) throws { try FileManager.default.removeItem(at: item.url) }

    private func fingerprint(_ s: stat) -> [Int64] {
        [Int64(s.st_ino), s.st_size, Int64(s.st_mtimespec.tv_sec), Int64(s.st_mtimespec.tv_nsec)]
    }

    /// 실행 중에 같은 위치의 보관함이 새로 만들어졌다면, 옛 키로 암호화한 파일은 다시 열 수 없으므로 막습니다.
    private func checkStillSameVault() throws {
        guard let d = try? Data(contentsOf: storeDir.appendingPathComponent("vault.json")),
              let c = try? JSONDecoder().decode(VaultConfig.self, from: d), c.publicKey == config.publicKey else {
            throw VaultError.message("보관함이 바뀌었거나 읽을 수 없어 원본을 그대로 두었습니다. 앱을 종료했다가 다시 열어 주세요.")
        }
    }

    /// 파일을 암호화하고, 다시 풀어 원본과 같은지 검증한 뒤에만 (요청 시) 원본을 지웁니다.
    func add(file: URL, dir: String, removeOriginal: Bool) throws {
        try checkStillSameVault()
        let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw posixError("파일을 열 수 없습니다") }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { throw VaultError.message("일반 파일이 아닙니다.") }

        let meta = ItemMeta(name: file.lastPathComponent.precomposedStringWithCanonicalMapping,
                            dir: dir.precomposedStringWithCanonicalMapping, size: st.st_size,
                            created: Date(timeIntervalSince1970: Double(st.st_birthtimespec.tv_sec)),
                            modified: Date(timeIntervalSince1970: Double(st.st_mtimespec.tv_sec)), added: Date())
        let eph = Curve25519.KeyAgreement.PrivateKey()
        let ephPub = eph.publicKey.rawRepresentation
        let keys = itemKeys(shared: try eph.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: config.publicKey)),
                            eph: ephPub, vaultPub: config.publicKey)

        var json = try JSONEncoder().encode(meta)
        json.append(Data(repeating: 0x20, count: (1024 - json.count % 1024) % 1024)) // 이름 길이도 감춤
        let sealed = try AES.GCM.seal(json, using: keys.meta).combined!
        var header = magic + ephPub
        withUnsafeBytes(of: UInt32(sealed.count).littleEndian) { header.append(contentsOf: $0) }
        header.append(sealed)

        let id = UUID().uuidString
        let tmp = itemsDir.appendingPathComponent(id + ".partial"), final = itemsDir.appendingPathComponent(id)
        var finished = false
        defer { if !finished { unlink(tmp.path); unlink(final.path) } }

        let ofd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard ofd >= 0 else { throw posixError("보관함에 쓸 수 없습니다") }
        let out = FileHandle(fileDescriptor: ofd, closeOnDealloc: true)
        let input = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        try out.write(contentsOf: header)
        var hash = SHA256(), index: Int64 = 0, total: Int64 = 0
        while total < st.st_size {
            try autoreleasepool {
                let want = Int(min(Int64(chunkSize), st.st_size - total))
                var buf = Data()
                while buf.count < want {
                    guard let d = try input.read(upToCount: want - buf.count), !d.isEmpty else {
                        throw VaultError.message("읽는 동안 파일이 바뀌었습니다.")
                    }
                    buf.append(d)
                }
                hash.update(data: buf)
                let box = try AES.GCM.seal(buf, using: keys.content, nonce: chunkNonce(index))
                try out.write(contentsOf: box.ciphertext + box.tag)
                index += 1; total += Int64(want)
            }
        }
        if fcntl(ofd, F_FULLFSYNC) != 0 && fsync(ofd) != 0 { throw posixError("디스크에 저장하지 못했습니다") }
        try out.close()

        var check = SHA256()
        let reader = try ItemReader(url: tmp) { _ in keys }
        try reader.forEachBlock { check.update(data: $0) }
        guard reader.meta.size == total, check.finalize() == hash.finalize() else { throw VaultError.corrupted }
        guard rename(tmp.path, final.path) == 0 else { throw posixError("보관함에 저장하지 못했습니다") }

        if removeOriginal {
            try checkStillSameVault()
            var now = stat()
            guard lstat(file.path, &now) == 0, fingerprint(now) == fingerprint(st) else {
                throw VaultError.message("암호화하는 동안 파일이 바뀌었습니다.")
            }
            guard unlink(file.path) == 0 else { throw posixError("원본을 지울 수 없어 숨기지 못했습니다") }
        }
        finished = true
    }

    /// 선택한 폴더로 복호화해 내보냅니다. 기존 파일은 절대 덮어쓰지 않습니다.
    @discardableResult
    func export(_ item: VaultItem, to destination: URL, keepFolders: Bool,
                privateKey: Curve25519.KeyAgreement.PrivateKey) throws -> URL {
        let reader = try ItemReader(url: item.url, privateKey: privateKey)
        let fm = FileManager.default
        var dir = destination
        if keepFolders {
            for c in reader.meta.dir.split(separator: "/") where c != ".." && c != "." { dir.appendPathComponent(String(c)) }
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        var safe = reader.meta.name.replacingOccurrences(of: "/", with: "_")
        if safe.isEmpty || safe == "." || safe == ".." { safe = "파일" }
        let base = (safe as NSString).deletingPathExtension, ext = (safe as NSString).pathExtension
        var target = dir.appendingPathComponent(safe), n = 2, fd: Int32 = -1
        while true {
            fd = open(target.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
            if fd >= 0 { break }
            guard errno == EEXIST else { throw posixError("내보낼 수 없습니다") }
            target = dir.appendingPathComponent(ext.isEmpty ? "\(base) \(n)" : "\(base) \(n).\(ext)")
            n += 1
        }
        let out = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        do {
            try reader.forEachBlock { try out.write(contentsOf: $0) }
            try out.close()
        } catch {
            unlink(target.path)
            throw error
        }
        try? fm.setAttributes([.creationDate: reader.meta.created, .modificationDate: reader.meta.modified], ofItemAtPath: target.path)
        return target
    }
}

/// 지정 폴더에 새로 들어온 파일을 찾아 보관함으로 옮깁니다. (잠긴 상태에서도 동작)
final class FolderAbsorber {
    private let store: VaultStore
    private var seen: [String: (size: Int64, mtime: Int, nsec: Int, since: Date)] = [:]
    private var failed: [String: String] = [:]
    private(set) var problems: [String: String] = [:]
    private let settle: TimeInterval

    init(store: VaultStore, settle: TimeInterval = 1.5) { self.store = store; self.settle = settle }

    private static let ignored: Set<String> = [".DS_Store", ".localized", "Icon\r"]
    private static let downloading: Set<String> = ["crdownload", "part", "download", "partial"]

    private struct FileID: Hashable { let dev: UInt32, ino: UInt64 }
    private var openFiles: Set<FileID> = []
    private var openFilesAt = Date.distantPast

    /// 다른 앱이 아직 열고 있는(복사/저장 중인) 파일인지 확인.
    /// 파일마다 모든 프로세스를 뒤지면 느리므로 열린 파일 목록을 한 번에 읽어 최대 1초 동안 씁니다.
    private func inUse(_ st: stat) -> Bool {
        if Date().timeIntervalSince(openFilesAt) > 1 { openFiles = Self.snapshotOpenFiles(); openFilesAt = Date() }
        return openFiles.contains(FileID(dev: UInt32(bitPattern: st.st_dev), ino: st.st_ino))
    }

    private static func snapshotOpenFiles() -> Set<FileID> {
        var result: Set<FileID> = []
        var pids = [pid_t](repeating: 0, count: Int(max(proc_listallpids(nil, 0), 0)) + 256)
        let n = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
        let stride = MemoryLayout<proc_fdinfo>.stride
        for pid in pids.prefix(max(n, 0)) where pid > 0 && pid != getpid() {
            let need = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard need > 0 else { continue }
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(need) / stride + 32)
            let got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, Int32(fds.count * stride))
            guard got > 0 else { continue }
            for f in fds.prefix(Int(got) / stride) where f.proc_fdtype == UInt32(PROX_FDTYPE_VNODE) {
                var v = vnode_fdinfo()
                let size = Int32(MemoryLayout<vnode_fdinfo>.size)
                if proc_pidfdinfo(pid, f.proc_fd, PROC_PIDFDVNODEINFO, &v, size) == size {
                    result.insert(FileID(dev: v.pvi.vi_stat.vst_dev, ino: v.pvi.vi_stat.vst_ino))
                }
            }
        }
        return result
    }

    static func pendingFiles(in folder: URL) -> (files: [(url: URL, dir: String)], packages: [URL]) {
        var files: [(url: URL, dir: String)] = [], packages: [URL] = []
        let keys: [URLResourceKey] = [.isRegularFileKey, .isDirectoryKey, .isPackageKey, .isSymbolicLinkKey]
        func walk(_ d: URL, _ rel: String) {
            for u in (try? FileManager.default.contentsOfDirectory(at: d, includingPropertiesForKeys: keys)) ?? [] {
                let name = u.lastPathComponent
                if ignored.contains(name) || name == ".vault" { continue }
                guard let v = try? u.resourceValues(forKeys: Set(keys)), v.isSymbolicLink != true else { continue }
                if v.isPackage == true { packages.append(u) }
                else if v.isDirectory == true { walk(u, rel.isEmpty ? name : rel + "/" + name) }
                else if v.isRegularFile == true, !downloading.contains(u.pathExtension.lowercased()) { files.append((u, rel)) }
            }
        }
        walk(folder, "")
        return (files, packages)
    }

    /// 옮긴 파일 수를 돌려줍니다.
    func scan() -> Int {
        let (files, packages) = Self.pendingFiles(in: store.folder)
        var next = seen; next.removeAll()
        problems.removeAll()
        for p in packages { problems[p.lastPathComponent] = "앱·라이브러리 같은 패키지는 숨길 수 없습니다. zip으로 압축해 넣어 주세요." }
        var moved = 0
        openFilesAt = .distantPast
        let deadline = Date().addingTimeInterval(2) // 많을 때는 나눠 처리해 목록이 중간중간 갱신되게
        for (u, rel) in files {
            if moved > 0, Date() > deadline { next[u.path] = seen[u.path]; continue }
            var s = stat()
            guard lstat(u.path, &s) == 0 else { continue }
            let mt = Int(s.st_mtimespec.tv_sec), ns = Int(s.st_mtimespec.tv_nsec)
            let sig = "\(s.st_size)/\(mt)/\(ns)/\(s.st_ctimespec.tv_sec)"
            if let f = failed[u.path] {
                if f.hasPrefix(sig + "|") { problems[u.lastPathComponent] = String(f.dropFirst(sig.count + 1)); continue }
                failed[u.path] = nil
            }
            if let p = seen[u.path], p.size == s.st_size, p.mtime == mt, p.nsec == ns {
                if Date().timeIntervalSince(p.since) >= settle, !inUse(s) {
                    do {
                        try store.add(file: u, dir: rel, removeOriginal: true)
                        moved += 1
                        removeEmptyParents(of: u, depth: rel.split(separator: "/").count)
                    } catch {
                        failed[u.path] = sig + "|" + error.localizedDescription
                        problems[u.lastPathComponent] = error.localizedDescription
                    }
                } else { next[u.path] = p }
            } else { next[u.path] = (s.st_size, mt, ns, Date()) }
        }
        seen = next
        return moved
    }

    private func removeEmptyParents(of file: URL, depth: Int) {
        var d = file.deletingLastPathComponent()
        for _ in 0..<depth {
            let rest = (try? FileManager.default.contentsOfDirectory(atPath: d.path)) ?? ["?"]
            guard rest.allSatisfy({ $0 == ".DS_Store" }) else { return }
            unlink(d.appendingPathComponent(".DS_Store").path)
            guard rmdir(d.path) == 0 else { return }
            d.deleteLastPathComponent()
        }
    }
}
