import Foundation
import AVFoundation
import AppKit
import LocalAuthentication

var failures = 0
func check(_ name: String, _ ok: Bool) { print(ok ? "PASS" : "FAIL", name); if !ok { failures += 1 } }
func throwsError(_ f: () throws -> Void) -> Bool { do { try f(); return false } catch { return true } }

let root = URL(fileURLWithPath: CommandLine.arguments[1])
let fm = FileManager.default
let folder = root.appendingPathComponent("vault")
let store = try VaultStore.create(folder: folder, password: "비밀번호-test-1")
check("틀린 비밀번호 거부", throwsError { _ = try store.unlock(password: "wrong") })
let t0 = Date()
let key = try store.unlock(password: "비밀번호-test-1")
print("  잠금 해제 시간(초):", String(format: "%.2f", Date().timeIntervalSince(t0)))
check("분해형 한글 비밀번호도 동일 처리", !throwsError { _ = try store.unlock(password: "비밀번호-test-1".decomposedStringWithCanonicalMapping) })

// 크기 경계값 왕복
let src = root.appendingPathComponent("src"); try fm.createDirectory(at: src, withIntermediateDirectories: true)
let c = 256 * 1024
var originals: [String: Data] = [:]
for n in [0, 1, c - 1, c, c + 1, 3 * c + 777] {
    let d = Data((0..<n).map { _ in UInt8.random(in: 0...255) })
    let u = src.appendingPathComponent("크기\(n).bin"); try d.write(to: u); originals["크기\(n).bin"] = d
    try store.add(file: u, dir: "", removeOriginal: true)
}
var (items, bad) = try store.list(privateKey: key)
check("모든 크기 왕복 일치", items.count == 6 && bad == 0 && items.allSatisfy { (try? ItemReader(url: $0.url, privateKey: key).readAll()) == originals[$0.meta.name] })
check("원본 삭제됨", try fm.contentsOfDirectory(atPath: src.path).isEmpty)
let big = items.first { $0.meta.size > Int64(3 * c) }!
let br = try ItemReader(url: big.url, privateKey: key), bd = originals[big.meta.name]!
check("임의 구간 읽기", (0..<200).allSatisfy { _ in
    let o = Int.random(in: 0..<bd.count), l = Int.random(in: 1...(2 * c))
    return (try? br.read(offset: Int64(o), length: l)) == bd.subdata(in: o..<min(bd.count, o + l)) })

// 변조 / 잘림 감지
let tampered = root.appendingPathComponent("tampered")
var raw = try Data(contentsOf: big.url); raw[raw.count - 100] ^= 1; try raw.write(to: tampered)
check("변조 감지", throwsError { _ = try ItemReader(url: tampered, privateKey: key).readAll() })
try raw.prefix(raw.count - 5000).write(to: tampered)
check("잘림 감지", throwsError { _ = try ItemReader(url: tampered, privateKey: key).readAll() })

// 내보내기: 덮어쓰지 않음
let out = root.appendingPathComponent("out"); try fm.createDirectory(at: out, withIntermediateDirectories: true)
let e1 = try store.export(big, to: out, keepFolders: true, privateKey: key), e2 = try store.export(big, to: out, keepFolders: true, privateKey: key)
check("내보내기 일치·덮어쓰기 없음", e1 != e2 && (try? Data(contentsOf: e1)) == bd && (try? Data(contentsOf: e2)) == bd)

// 지정 폴더 자동 흡수 (개인키 없이)
let sub = folder.appendingPathComponent("여행/2026"); try fm.createDirectory(at: sub, withIntermediateDirectories: true)
let marker = "검색되면안되는문장XYZZY"
try Data(marker.utf8).write(to: sub.appendingPathComponent("비밀메모.txt"))
let busy = folder.appendingPathComponent("복사중.bin"); try Data(count: 10).write(to: busy)
let holder = Process(); holder.executableURL = URL(fileURLWithPath: "/usr/bin/tail"); holder.arguments = ["-f", busy.path]
holder.standardOutput = FileHandle.nullDevice; try holder.run()
let locked = folder.appendingPathComponent("잠긴파일.txt"); try Data("x".utf8).write(to: locked); chflags(locked.path, UInt32(UF_IMMUTABLE))
let ab = FolderAbsorber(store: store, settle: 0.3)
_ = ab.scan(); Thread.sleep(forTimeInterval: 0.5)
check("새 파일 자동 이동", ab.scan() == 1)
check("이동 후 빈 하위 폴더 정리", !fm.fileExists(atPath: folder.appendingPathComponent("여행").path))
check("사용 중인 파일은 건드리지 않음", fm.fileExists(atPath: busy.path))
check("지울 수 없는 파일은 원본 유지·알림", fm.fileExists(atPath: locked.path) && ab.problems["잠긴파일.txt"] != nil)
_ = ab.scan()
(items, bad) = try store.list(privateKey: key)
check("실패 시 중복 사본 없음", items.count == 7 && bad == 0)
check("하위 폴더 경로 보존", items.first { $0.meta.name == "비밀메모.txt" }?.meta.dir == "여행/2026")
holder.terminate(); holder.waitUntilExit(); chflags(locked.path, 0)
for _ in 0..<20 where !FolderAbsorber.pendingFiles(in: folder).files.isEmpty { Thread.sleep(forTimeInterval: 0.5); _ = ab.scan() }
check("풀린 뒤에는 이동", FolderAbsorber.pendingFiles(in: folder).files.isEmpty)

// 디스크에 이름·내용 평문이 없는지
var leak = false
for case let u as URL in fm.enumerator(at: folder, includingPropertiesForKeys: nil)! {
    if let d = try? Data(contentsOf: u) {
        if d.range(of: Data(marker.utf8)) != nil || d.range(of: Data("비밀메모".utf8)) != nil { leak = true }
    }
    if u.lastPathComponent.contains("비밀메모") { leak = true }
}
check("디스크에 평문 없음", !leak)

// 비밀번호 변경
try store.enrollDevice(key, requireUser: false)
let newCode = RecoveryCode.generate()
try store.setRecovery(code: newCode, privateKey: key)
let re = try VaultStore(folder: folder)
check("변경 후 옛 비밀번호 거부", throwsError { _ = try re.unlock(password: "비밀번호-test-1") })
let k2 = try re.unlock(recovery: newCode.lowercased().replacingOccurrences(of: "-", with: " "))
check("변경 후 기존 파일 열림", try re.list(privateKey: k2).damaged == 0)
check("보안 칩으로 감싼 키 왕복·재시작 후 유지", try re.unlockWithDevice(LAContext()).rawRepresentation == key.rawRepresentation)
try re.enrollDevice(k2)
let silent = LAContext(); silent.interactionNotAllowed = true
check("사용자 인증 없이는 칩이 키를 내주지 않음", throwsError { _ = try re.unlockWithDevice(silent) })
check("복구 코드는 매번 다름", Set((0..<200).map { _ in RecoveryCode.generate() }).count == 200)
// 같은 위치에 보관함이 새로 만들어졌을 때, 옛 키를 가진 앱이 원본을 지우지 않는지
let f2 = root.appendingPathComponent("again"), oldStore = try VaultStore.create(folder: f2, password: "first-vault")
for p in [f2.path, f2.path + "/.vault"] { let c = Process(); c.executableURL = URL(fileURLWithPath: "/bin/chmod"); c.arguments = ["-N", p]; try c.run(); c.waitUntilExit() }
try fm.removeItem(at: f2)
let newStore = try VaultStore.create(folder: f2, password: "second-vault")
let keep = f2.appendingPathComponent("소중한파일.txt"); try Data("원본".utf8).write(to: keep)
check("바뀐 보관함에는 옛 키로 저장하지 않음", throwsError { try oldStore.add(file: keep, dir: "", removeOriginal: true) } && (try? Data(contentsOf: keep)) == Data("원본".utf8))
try newStore.add(file: keep, dir: "", removeOriginal: true)
let nl = try newStore.list(privateKey: newStore.unlock(password: "second-vault"))
check("새 보관함은 정상 저장", nl.items.count == 1 && nl.damaged == 0)
check("폴더 삭제 방지", rename(folder.path, root.appendingPathComponent("moved").path) != 0)

print(failures == 0 ? "ALL PASS" : "\(failures) FAILED"); exit(failures == 0 ? 0 : 1)
