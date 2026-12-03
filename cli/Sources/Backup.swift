import Foundation
import CryptoKit
import SQLite3
import Darwin

struct Issue: LocalizedError {
    let errorDescription: String?
    let code: String?
    let extras: [String: Any]
    init(_ text: String, code: String? = nil, extras: [String: Any] = [:]) {
        self.errorDescription = text
        self.code = code
        self.extras = extras
    }
}

let files = FileManager.default
let sqliteHeader = Data("SQLite format 3\0".utf8)
let supportedPageSize = 4096
let supportedReserveSize = 80

func isPermissionError(_ error: Error) -> Bool {
    let ns = error as NSError
    if ns.domain == NSCocoaErrorDomain &&
        (ns.code == NSFileReadNoPermissionError || ns.code == NSFileWriteNoPermissionError) {
        return true
    }
    if ns.domain == NSPOSIXErrorDomain && (ns.code == Int(EACCES) || ns.code == Int(EPERM)) {
        return true
    }
    if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? Error {
        return isPermissionError(underlying)
    }
    return false
}

func permissionDeniedIssue(_ context: String? = nil) -> Issue {
    let prefix = context.map { "没有权限访问「\($0)」。" } ?? "没有权限读取该文件夹或文件。"
    return Issue(
        prefix + "请将备份复制到当前用户有权访问的目录后再试。",
        code: "permission_denied"
    )
}

func wrapFileOperation<T>(_ context: String? = nil, _ body: () throws -> T) throws -> T {
    do {
        return try body()
    } catch let issue as Issue {
        throw issue
    } catch {
        if isPermissionError(error) { throw permissionDeniedIssue(context) }
        throw error
    }
}

func lstatItem(_ url: URL) throws -> stat {
    var st = stat()
    if lstat(url.path, &st) != 0 {
        let code = errno
        if code == EACCES || code == EPERM {
            throw permissionDeniedIssue(url.lastPathComponent)
        }
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(code))
    }
    return st
}

func isRegularNoFollow(_ url: URL) throws -> Bool {
    let st = try lstatItem(url)
    return (st.st_mode & S_IFMT) == S_IFREG
}

func isDirectoryNoFollow(_ url: URL) throws -> Bool {
    let st = try lstatItem(url)
    return (st.st_mode & S_IFMT) == S_IFDIR
}

private let macOSSystemRootSymlinks: Set<String> = ["/tmp", "/var", "/etc"]

func assertNoSymlink(_ url: URL, stopAt ancestor: URL? = nil) throws {
    let originalPath = url.standardizedFileURL.path
    var currentPath = originalPath
    let boundary = ancestor?.standardizedFileURL.path
    while !currentPath.isEmpty {
        if files.fileExists(atPath: currentPath) {
            let st = try lstatItem(URL(fileURLWithPath: currentPath))
            if (st.st_mode & S_IFMT) == S_IFLNK {
                let isSystemRootLink = currentPath != originalPath &&
                    macOSSystemRootSymlinks.contains(currentPath) &&
                    st.st_uid == 0
                if !isSystemRootLink {
                    let name = (currentPath as NSString).lastPathComponent
                    throw Issue("检测到符号链接路径「\(name)」，出于安全考虑已拒绝操作。", code: "symlink_rejected")
                }
            }
        }
        if currentPath == "/" { break }
        if let boundary, currentPath == boundary { break }
        let parentPath = (currentPath as NSString).deletingLastPathComponent
        if parentPath.isEmpty || parentPath == currentPath { break }
        currentPath = parentPath
    }
}

func ensurePrivateDirectory(_ dir: URL) throws {
    try wrapFileOperation(dir.lastPathComponent) {
        if files.fileExists(atPath: dir.path) {
            let st = try lstatItem(dir)
            guard (st.st_mode & S_IFMT) == S_IFDIR else {
                throw Issue("目标路径不是有效目录：\(dir.lastPathComponent)")
            }
            guard st.st_uid == getuid(), (st.st_mode & 0o077) == 0 else {
                throw Issue("目录权限不安全（必须仅当前用户可读可写）：\(dir.lastPathComponent)", code: "insecure_directory")
            }
            return
        }
        try files.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        if chmod(dir.path, 0o700) != 0 {
            throw Issue("无法收紧私有目录权限：\(dir.lastPathComponent)")
        }
        let st = try lstatItem(dir)
        guard (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == getuid(), (st.st_mode & 0o077) == 0 else {
            throw Issue("无法建立仅本人可读写的私有目录：\(dir.lastPathComponent)", code: "insecure_directory")
        }
    }
}

func fsyncDescriptor(_ fd: Int32) throws {
    if fcntl(fd, F_FULLFSYNC) == 0 { return }
    if fsync(fd) == 0 { return }
    throw Issue("文件落盘校验失败（fsync 失败）。")
}

func fsyncDirectory(_ dir: URL) throws {
    let fd = open(dir.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    guard fd >= 0 else { throw Issue("无法打开目录以确认文件已落盘。") }
    defer { close(fd) }
    while fsync(fd) != 0 {
        if errno != EINTR { throw Issue("无法确认目录改动已落盘。") }
    }
}

func sha256Hex(of url: URL) throws -> String {
    return try wrapFileOperation(url.lastPathComponent) {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else {
            let code = errno
            if code == EACCES || code == EPERM { throw permissionDeniedIssue(url.lastPathComponent) }
            if code == ELOOP { throw Issue("检测到符号链接文件「\(url.lastPathComponent)」，已拒绝读取。", code: "symlink_rejected") }
            throw Issue("无法读取文件「\(url.lastPathComponent)」。")
        }
        defer { close(fd) }
        var hasher = SHA256()
        let chunkSize = 1024 * 1024
        let buffer = UnsafeMutableRawPointer.allocate(byteCount: chunkSize, alignment: 16)
        defer { buffer.deallocate() }
        while true {
            let n = read(fd, buffer, chunkSize)
            if n < 0 {
                if errno == EINTR { continue }
                throw Issue("读取文件「\(url.lastPathComponent)」时中断。")
            }
            if n == 0 { break }
            hasher.update(bufferPointer: UnsafeRawBufferPointer(start: buffer, count: n))
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

func copyFileWithFsyncAndHash(from src: URL, to dst: URL, permissions: mode_t = 0o600) throws -> (sha256: String, size: UInt64) {
    let inFd = open(src.path, O_RDONLY | O_NOFOLLOW)
    guard inFd >= 0 else {
        let code = errno
        if code == EACCES || code == EPERM { throw permissionDeniedIssue(src.lastPathComponent) }
        if code == ELOOP { throw Issue("源文件为符号链接「\(src.lastPathComponent)」，已拒绝复制。", code: "symlink_rejected") }
        throw Issue("无法打开源文件「\(src.lastPathComponent)」。")
    }
    defer { close(inFd) }

    let outFd = open(dst.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, permissions)
    guard outFd >= 0 else {
        let code = errno
        if code == EACCES || code == EPERM { throw permissionDeniedIssue(dst.lastPathComponent) }
        throw Issue("无法创建目标文件「\(dst.lastPathComponent)」。")
    }
    var closed = false
    defer { if !closed { close(outFd) } }
    _ = fchmod(outFd, permissions)

    var hasher = SHA256()
    var total: UInt64 = 0
    let chunkSize = 1024 * 1024
    let buffer = UnsafeMutableRawPointer.allocate(byteCount: chunkSize, alignment: 16)
    defer { buffer.deallocate() }

    do {
        while true {
            let n = read(inFd, buffer, chunkSize)
            if n < 0 {
                if errno == EINTR { continue }
                throw Issue("复制「\(src.lastPathComponent)」时读取失败。")
            }
            if n == 0 { break }
            hasher.update(bufferPointer: UnsafeRawBufferPointer(start: buffer, count: n))
            var written = 0
            while written < n {
                let w = write(outFd, buffer.advanced(by: written), n - written)
                if w < 0 {
                    if errno == EINTR { continue }
                    throw Issue("写入「\(dst.lastPathComponent)」失败，请检查磁盘空间与权限。")
                }
                written += w
            }
            total += UInt64(n)
        }
        try fsyncDescriptor(outFd)
        if close(outFd) != 0 {
            closed = true
            throw Issue("关闭写入文件「\(dst.lastPathComponent)」失败。")
        }
        closed = true
    } catch {
        if !closed { close(outFd); closed = true }
        try? files.removeItem(at: dst)
        throw error
    }
    let hex = hasher.finalize().map { String(format: "%02x", $0) }.joined()
    return (hex, total)
}

func atomicWriteData(_ data: Data, to destination: URL, permissions: mode_t = 0o600) throws {
    let parent = destination.deletingLastPathComponent()
    let temp = parent.appendingPathComponent(".\(destination.lastPathComponent).tmp-\(UUID().uuidString)")
    let fd = open(temp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, permissions)
    guard fd >= 0 else {
        let code = errno
        if code == EACCES || code == EPERM { throw permissionDeniedIssue(destination.lastPathComponent) }
        throw Issue("无法写入临时文件「\(destination.lastPathComponent)」。")
    }
    var closed = false
    defer { if !closed { close(fd) } }
    _ = fchmod(fd, permissions)
    do {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let w = write(fd, base.advanced(by: written), raw.count - written)
                if w < 0 {
                    if errno == EINTR { continue }
                    throw Issue("写入「\(destination.lastPathComponent)」失败。")
                }
                written += w
            }
        }
        try fsyncDescriptor(fd)
        if close(fd) != 0 {
            closed = true
            throw Issue("关闭临时文件失败。")
        }
        closed = true
        if rename(temp.path, destination.path) != 0 {
            throw Issue("原子替换文件「\(destination.lastPathComponent)」失败。")
        }
        try fsyncDirectory(parent)
    } catch {
        if !closed { close(fd); closed = true }
        try? files.removeItem(at: temp)
        throw error
    }
}

struct FileFingerprint: Codable, Equatable {
    let relativeName: String
    let path: String
    let sha256: String
    let size: UInt64
    let mtimeSeconds: Int64
    let mtimeNanoseconds: Int64
    let inode: UInt64
    let device: Int64
}

func fingerprintFile(_ url: URL, relativeName: String) throws -> FileFingerprint {
    let st = try lstatItem(url)
    guard (st.st_mode & S_IFMT) == S_IFREG else {
        throw Issue("目标文件不是普通文件（可能是符号链接或目录）：\(relativeName)", code: "not_regular_file")
    }
    let digest = try sha256Hex(of: url)
    return FileFingerprint(
        relativeName: relativeName,
        path: url.standardizedFileURL.path,
        sha256: digest,
        size: UInt64(st.st_size),
        mtimeSeconds: Int64(st.st_mtimespec.tv_sec),
        mtimeNanoseconds: Int64(st.st_mtimespec.tv_nsec),
        inode: UInt64(st.st_ino),
        device: Int64(st.st_dev)
    )
}

func snapshotTargetMessageDir(_ messageDir: URL) throws -> [FileFingerprint] {
    let children = try wrapFileOperation(messageDir.lastPathComponent) {
        try files.contentsOfDirectory(at: messageDir, includingPropertiesForKeys: nil, options: [])
    }
    let pattern = #"^message_[0-9]+\.db(-wal|-shm|-journal)?$"#
    let matched = children.filter {
        $0.lastPathComponent.range(of: pattern, options: .regularExpression) != nil
    }.sorted { lhs, rhs in
        let lNum = Location.shardNumberFromAnyName(lhs.lastPathComponent)
        let rNum = Location.shardNumberFromAnyName(rhs.lastPathComponent)
        if lNum != rNum { return (lNum ?? UInt64.max) < (rNum ?? UInt64.max) }
        return lhs.lastPathComponent < rhs.lastPathComponent
    }
    return try matched.map { try fingerprintFile($0, relativeName: $0.lastPathComponent) }
}

private func regular(_ url: URL) throws -> Bool {
    try isRegularNoFollow(url)
}

struct Stamp: Equatable {
    let size: UInt64
    let mtimeSeconds: Int64
    let mtimeNanoseconds: Int64
    let inode: UInt64
    let device: Int64

    init?(_ url: URL) throws {
        var st = stat()
        if lstat(url.path, &st) != 0 {
            let code = errno
            if code == ENOENT { return nil }
            if code == EACCES || code == EPERM { throw permissionDeniedIssue(url.lastPathComponent) }
            throw Issue("无法读取文件状态：\(url.lastPathComponent)")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw Issue("资料中有无法识别的文件或符号链接。请选择普通的备份文件夹。")
        }
        self.size = UInt64(st.st_size)
        self.mtimeSeconds = Int64(st.st_mtimespec.tv_sec)
        self.mtimeNanoseconds = Int64(st.st_mtimespec.tv_nsec)
        self.inode = UInt64(st.st_ino)
        self.device = Int64(st.st_dev)
    }
}

struct Location: Identifiable, Equatable {
    let id: String
    let root: URL
    let messageDir: URL
    let shards: [URL]
    let contact: URL?
    var title: String { root.lastPathComponent }

    static func shardNumber(_ url: URL) -> UInt64? {
        let name = url.lastPathComponent
        guard name.hasPrefix("message_"), name.hasSuffix(".db") else { return nil }
        let middle = name.dropFirst("message_".count).dropLast(".db".count)
        guard !middle.isEmpty, middle.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
        return UInt64(middle)
    }

    static func shardNumberFromAnyName(_ name: String) -> UInt64? {
        guard name.hasPrefix("message_") else { return nil }
        let rest = name.dropFirst("message_".count)
        guard let dot = rest.firstIndex(of: ".") else { return nil }
        let digits = rest[..<dot]
        guard !digits.isEmpty, digits.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
        return UInt64(digits)
    }

    static func shards(in dir: URL) throws -> [URL] {
        let children = try wrapFileOperation(dir.lastPathComponent) {
            try files.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil,
                                          options: .skipsHiddenFiles)
        }
        let filtered = children.filter {
            $0.lastPathComponent.range(of: #"^message_[0-9]+\.db$"#, options: .regularExpression) != nil
        }
        let verified = try filtered.map { url -> URL in
            guard try regular(url) else { throw Issue("消息文件不是普通文件。") }
            return url
        }
        return verified.sorted { lhs, rhs in
            let ln = shardNumber(lhs) ?? UInt64.max
            let rn = shardNumber(rhs) ?? UInt64.max
            if ln != rn { return ln < rn }
            return lhs.lastPathComponent < rhs.lastPathComponent
        }
    }

    static func discover(_ selected: URL) throws -> [Location] {
        guard let path = realpath(selected.standardizedFileURL.path, nil) else {
            if errno == EACCES || errno == EPERM {
                throw permissionDeniedIssue(selected.lastPathComponent)
            }
            throw Issue("请选择包含微信聊天资料的文件夹。")
        }
        let url = URL(fileURLWithPath: String(cString: path), isDirectory: true)
        free(path)
        var isDir: ObjCBool = false
        guard files.fileExists(atPath: url.path, isDirectory: &isDir) else {
            // Check whether existence check failed due to permission denial on parent
            var st = stat()
            if lstat(url.path, &st) != 0 && (errno == EACCES || errno == EPERM) {
                throw permissionDeniedIssue(url.lastPathComponent)
            }
            throw Issue("请选择包含微信聊天资料的文件夹。")
        }
        guard isDir.boolValue else {
            throw Issue("请选择包含微信聊天资料的文件夹。")
        }
        // Check direct read permission on the selected folder up front.
        do {
            _ = try files.contentsOfDirectory(at: url, includingPropertiesForKeys: nil, options: .skipsHiddenFiles)
        } catch {
            if isPermissionError(error) { throw permissionDeniedIssue(url.lastPathComponent) }
            throw error
        }

        var seen = Set<String>(), found: [Location] = []
        var sawPermissionDenied = false

        func folder(_ item: URL) -> Bool {
            var st = stat()
            if lstat(item.path, &st) != 0 {
                if errno == EACCES || errno == EPERM { sawPermissionDenied = true }
                return false
            }
            return (st.st_mode & S_IFMT) == S_IFDIR
        }

        func descendant(_ base: URL, _ path: String, isFile: Bool = false) -> URL? {
            var current = base
            let parts = path.split(separator: "/")
            for (index, part) in parts.enumerated() {
                current.appendPathComponent(String(part))
                if isFile && index == parts.count - 1 {
                    do {
                        guard try regular(current) else { return nil }
                    } catch {
                        if isPermissionError(error) { sawPermissionDenied = true }
                        return nil
                    }
                } else if !folder(current) {
                    return nil
                }
            }
            return current
        }

        func inspect(_ candidate: URL) throws -> Bool {
            for suffix in ["db_storage/message", "message", ""] {
                guard let dir = descendant(candidate, suffix), folder(dir) else { continue }
                let shards: [URL]
                let identity: String
                do {
                    let directory = try lstatItem(dir)
                    guard (directory.st_mode & S_IFMT) == S_IFDIR else { continue }
                    identity = "\(directory.st_dev):\(directory.st_ino)"
                    shards = try Self.shards(in: dir)
                } catch {
                    if isPermissionError(error) || (error as? Issue)?.code == "permission_denied" {
                        sawPermissionDenied = true
                        continue
                    }
                    throw error
                }
                guard !shards.isEmpty else { continue }
                guard seen.insert(identity).inserted else { return true }
                var root = candidate
                if root.lastPathComponent == "message" { root.deleteLastPathComponent() }
                if root.lastPathComponent == "db_storage" { root.deleteLastPathComponent() }
                let contact = ["db_storage/contact/contact.db", "contact/contact.db", "contact.db"]
                    .compactMap { descendant(root, $0, isFile: true) }
                    .first { $0.standardizedFileURL.path.hasPrefix(url.standardizedFileURL.path + "/") }
                found.append(Location(id: identity, root: root, messageDir: dir, shards: shards, contact: contact))
                return true
            }
            return false
        }

        var roots = [url]
        for sub in ["xwechat_files", "Documents/xwechat_files", "Data/Documents/xwechat_files"] {
            if let p = descendant(url, sub) { roots.append(p) }
        }
        for root in roots {
            if try inspect(root) { continue }
            let children: [URL]
            do {
                children = try files.contentsOfDirectory(at: root, includingPropertiesForKeys: [.isDirectoryKey], options: .skipsHiddenFiles)
            } catch {
                if isPermissionError(error) {
                    sawPermissionDenied = true
                    continue
                }
                throw error
            }
            for child in children where folder(child) {
                do {
                    _ = try inspect(child)
                } catch {
                    if isPermissionError(error) || (error as? Issue)?.code == "permission_denied" {
                        sawPermissionDenied = true
                        continue
                    }
                    throw error
                }
            }
        }
        guard !found.isEmpty else {
            if sawPermissionDenied {
                throw permissionDeniedIssue(url.lastPathComponent)
            }
            throw Issue("没有找到支持的 Mac 微信消息库。请选择账号文件夹、其上一级或存放 message_0.db 的文件夹。iPhone 官方备份包暂不支持。")
        }
        return found.sorted { $0.id < $1.id }
    }
}

final class SecretBytes {
    private var storage: UnsafeMutablePointer<UInt8>?
    let count: Int

    init(hex: String) throws {
        func nibble(_ byte: UInt8) -> UInt8? {
            switch byte {
            case 48...57: return byte - 48
            case 65...70: return byte - 55
            case 97...102: return byte - 87
            default: return nil
            }
        }
        let invalidKey = Issue("密钥文件中有无效的数据库名称或密钥。")
        count = 32
        guard hex.utf8.count == count * 2 else { throw invalidKey }
        let ptr = UnsafeMutablePointer<UInt8>.allocate(capacity: count)
        ptr.initialize(repeating: 0, count: count)
        storage = ptr
        var bytes = hex.utf8.makeIterator()
        for index in 0..<count {
            guard let hi = bytes.next().flatMap(nibble), let lo = bytes.next().flatMap(nibble) else {
                wipe()
                throw invalidKey
            }
            ptr[index] = (hi << 4) | lo
        }
    }

    #if CHAT_RECOVERY_TEST_HOOKS
    var isWiped: Bool { storage == nil }
    #endif

    func withUnsafePointer<T>(_ body: (UnsafePointer<UInt8>) throws -> T) throws -> T {
        guard let storage else {
            throw Issue("密钥已从内存中清除，请重新提供密钥文件。")
        }
        return try body(UnsafePointer(storage))
    }

    func wipe() {
        if let ptr = storage {
            recovery_zero_bytes(ptr, count)
            ptr.deallocate()
            storage = nil
        }
    }

    deinit {
        wipe()
    }
}

final class Keys {
    static let maximumFileSize = 4 * 1024 * 1024
    private struct KeyEntry: Decodable {
        let value: SecretBytes

        private enum CodingKeys: String, CodingKey { case enc_key }

        init(from decoder: Decoder) throws {
            let item = try decoder.container(keyedBy: CodingKeys.self)
            value = try SecretBytes(hex: item.decode(String.self, forKey: .enc_key))
        }
    }

    private struct KeyFile: Decodable {
        let keys: [String: KeyEntry]
    }

    private var entries: [String: SecretBytes] = [:]

    init() {}

    init(file: URL) throws {
        try wrapFileOperation(file.lastPathComponent) {
            try assertNoSymlink(file)
            let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else {
                if errno == EACCES || errno == EPERM { throw permissionDeniedIssue(file.lastPathComponent) }
                throw Issue("无法读取密钥 JSON，请选择普通的本地文件。")
            }
            let reader = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            defer { try? reader.close() }
            var info = stat()
            guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
                  info.st_size <= Self.maximumFileSize else {
                throw Issue("请选择不超过 4 MB 的普通密钥 JSON 文件。")
            }
            var rawData = try reader.read(upToCount: Self.maximumFileSize + 1) ?? Data()
            defer {
                rawData.withUnsafeMutableBytes { buf in
                    if let base = buf.baseAddress { recovery_zero_bytes(base, buf.count) }
                }
            }
            guard rawData.count <= Self.maximumFileSize else { throw Issue("密钥 JSON 超过 4 MB。") }
            let items: [String: KeyEntry]
            do {
                items = try JSONDecoder().decode(KeyFile.self, from: rawData).keys
            } catch let issue as Issue {
                throw issue
            } catch {
                throw Issue("密钥文件格式不匹配。请选择包含 keys 的 JSON 文件。")
            }
            guard !items.isEmpty, items.keys.allSatisfy({
                !$0.isEmpty && !$0.hasPrefix("/") && !$0.split(separator: "/").contains("..")
            }) else {
                throw Issue("密钥文件中有无效的数据库名称或密钥。")
            }
            entries = items.mapValues(\.value)
        }
    }

    private func matchingRule(for url: URL) throws -> (key: String, value: SecretBytes)? {
        let path = url.standardizedFileURL.path
        let matches = entries.filter { path.hasSuffix("/" + $0.key) }
        if matches.count > 1 {
            throw Issue(
                "密钥规则存在冲突：多条密钥路径同时匹配「\(url.lastPathComponent)」，请只保留唯一一条对应规则。",
                code: "key_rule_conflict"
            )
        }
        return matches.first
    }

    func key(for url: URL) throws -> SecretBytes? {
        try matchingRule(for: url)?.value
    }

    func wipe() {
        for value in entries.values {
            value.wipe()
        }
        entries.removeAll(keepingCapacity: false)
    }

    deinit {
        wipe()
    }
}

#if CHAT_RECOVERY_TEST_HOOKS
func verifyKeyLifecycle(file: URL, database: URL) throws -> Bool {
    let keys = try Keys(file: file)
    guard let key = try keys.key(for: database), !key.isWiped else { return false }
    keys.wipe()
    guard key.isWiped, try keys.key(for: database) == nil else { return false }

    func keyAfterScope() throws -> SecretBytes? {
        let scopedKeys = try Keys(file: file)
        return try scopedKeys.key(for: database)
    }
    return try keyAfterScope()?.isWiped == true
}
#endif

func isDemoMessageDirectory(_ dir: URL) -> Bool {
    (try? isRegularNoFollow(dir.appendingPathComponent(".wechat-recovery-demo"))) == true
}

private func word(_ data: Data, _ i: Int, big: Bool = true) -> UInt32 {
    data.withUnsafeBytes { raw in
        let value = raw.loadUnaligned(fromByteOffset: i, as: UInt32.self)
        return big ? UInt32(bigEndian: value) : UInt32(littleEndian: value)
    }
}

private struct WALSum: Equatable {
    var a: UInt32 = 0, b: UInt32 = 0
    mutating func add(_ data: Data, length: Int, big: Bool) {
        data.withUnsafeBytes { raw in
            for i in stride(from: 0, to: length, by: 8) {
                let x = raw.loadUnaligned(fromByteOffset: i, as: UInt32.self)
                let y = raw.loadUnaligned(fromByteOffset: i + 4, as: UInt32.self)
                a = a &+ (big ? UInt32(bigEndian: x) : UInt32(littleEndian: x)) &+ b
                b = b &+ (big ? UInt32(bigEndian: y) : UInt32(littleEndian: y)) &+ a
            }
        }
    }
}

private struct WALPair: Decodable {
    let databaseSha256: String
    let walSha256: String
}

private func walValidationIssue() -> Issue {
    Issue("写入日志损坏、尚未提交或无法核对配对。请使用同一次完整备份的主库和日志，或重新取得已合并日志的备份。", code: "invalid_wal")
}

// Validate this generation before replaying committed pages onto the private copy.
private func mergeLog(into main: URL, wal: URL, shm: URL, pair: URL) throws {
    let log = try FileHandle(forReadingFrom: wal)
    defer { try? log.close() }
    let header = try log.read(upToCount: 32) ?? Data()
    let error = walValidationIssue()
    guard header.count == 32 else { throw error }
    let magic = word(header, 0), pg = Int(word(header, 8)), big = magic == 0x377f0683
    guard [0x377f0682, 0x377f0683].contains(magic), word(header, 4) == 3007000,
          (512...65536).contains(pg), pg.nonzeroBitCount == 1 else { throw error }
    let store = try FileHandle(forUpdating: main)
    defer { try? store.close() }
    let size = try store.seekToEnd()
    guard size > 0, size % UInt64(pg) == 0 else { throw error }
    try store.seek(toOffset: 0)
    guard let mainHeader = try store.read(upToCount: 100), mainHeader.count == 100 else { throw error }
    let plain = mainHeader.starts(with: sqliteHeader)
    let encodedPageSize = Int(mainHeader[16]) * 256 + Int(mainHeader[17])
    guard pg == (plain ? (encodedPageSize == 1 ? 65536 : encodedPageSize) : supportedPageSize) else { throw error }
    var sum = WALSum()
    sum.add(header, length: 24, big: big)
    guard sum.a == word(header, 24), sum.b == word(header, 28) else { throw error }
    var pending: [UInt32: UInt64] = [:], committed: [UInt32: UInt64] = [:]
    var pages: UInt32 = 0, frame: UInt32 = 0, last: UInt32 = 0
    var needsTailConfirmation = false
    while let fh = try log.read(upToCount: 24), !fh.isEmpty {
        guard fh.count == 24 else { throw error }
        let offset = try log.offset()
        let page = try log.read(upToCount: pg) ?? Data()
        let complete = page.count == pg
        let storedSum = WALSum(a: word(fh, 16), b: word(fh, 20))
        var next = sum
        if complete {
            next.add(fh, length: 8, big: big)
            next.add(page, length: pg, big: big)
        }
        if fh[8..<16] != header[16..<24] {
            // Frame salts are outside the checksum. A matching result is evidence of a damaged current frame.
            guard !complete || next != storedSum else { throw error }
            needsTailConfirmation = true
            break
        }
        let n = word(fh, 0), commit = word(fh, 4)
        guard complete, n > 0, frame < UInt32.max, next == storedSum else { throw error }
        sum = next
        frame += 1
        pending[n] = offset
        if commit > 0 {
            committed.merge(pending) { _, next in next }
            if commit < pages || pending.keys.contains(where: { $0 > commit }) {
                committed = committed.filter { $0.key <= commit }
            }
            pending.removeAll(keepingCapacity: true)
            pages = commit
            last = frame
        }
    }
    guard last == frame else {
        let message = isWeChatRunning()
            ? "写入日志里还有未提交的记录。检测到微信正在运行，请先彻底退出微信（⌘Q）后再重试。"
            : "写入日志里还有未提交的记录。请重新取得完整备份后再试。"
        throw Issue(message, code: "wal_uncommitted")
    }
    if files.fileExists(atPath: shm.path) {
        let handle = try FileHandle(forReadingFrom: shm)
        defer { try? handle.close() }
        let s = try handle.read(upToCount: 96) ?? Data()
        guard s.count == 96, s.prefix(48).elementsEqual(s[48..<96]), s[12] == 1,
              s[32..<40] == header[16..<24], word(s, 0, big: false) == 3007000,
              word(s, 16, big: false) == last else { throw error }
        var check = WALSum()
        check.add(s, length: 40, big: false)
        guard check.a == word(s, 40, big: false), check.b == word(s, 44, big: false) else { throw error }
        if last > 0 {
            let indexedSize = Int(s[14]) + Int(s[15]) * 256
            guard s[13] == (big ? 1 : 0), (indexedSize == 1 ? 65536 : indexedSize) == pg,
                  word(s, 20, big: false) == pages, word(s, 24, big: false) == sum.a,
                  word(s, 28, big: false) == sum.b else { throw error }
        }
    } else if needsTailConfirmation {
        throw Issue("写入日志出现无法确认的旧尾。请取得同一次备份的索引（-shm），或重新取得日志已并入主库的完整备份。",
                    code: "wal_tail_unconfirmed")
    } else if last == 0 {
        throw error
    }
    if let stamp = try Stamp(pair) {
        guard stamp.size <= 4096,
              let proof = try? JSONDecoder().decode(WALPair.self, from: Data(contentsOf: pair)),
              try sha256Hex(of: main) == proof.databaseSha256,
              try sha256Hex(of: wal) == proof.walSha256 else { throw error }
    }
    guard last > 0 else { return }
    let old = size / UInt64(pg)
    if UInt64(pages) > old {
        guard UInt64(pages) - old == UInt64(committed.keys.filter { UInt64($0) > old }.count) else { throw error }
    }
    if let offset = committed[1] {
        try log.seek(toOffset: offset)
        guard let firstPage = try log.read(upToCount: pg), firstPage.count == pg,
              firstPage.starts(with: mainHeader.prefix(16)) else { throw error }
        if plain {
            guard firstPage[16..<24] == mainHeader[16..<24],
                  word(firstPage, 24) &- word(mainHeader, 24) <= UInt32.max / 2 else { throw error }
        }
    }
    for (n, offset) in committed {
        try log.seek(toOffset: offset)
        guard let page = try log.read(upToCount: pg), page.count == pg else { throw error }
        try store.seek(toOffset: UInt64(n - 1) * UInt64(pg))
        try store.write(contentsOf: page)
    }
    try store.truncate(atOffset: UInt64(pages) * UInt64(pg))
}

func decodeEncryptedDB(_ input: URL, output: URL, key: SecretBytes, displayName: String? = nil) throws {
    let label = displayName ?? input.lastPathComponent
    let genericError = Issue("密钥与消息库不匹配，或备份文件已损坏。", code: "decrypt_failed")
    let legacyError = Issue(
        "「\(label)」疑似为微信 3.x 或非标准页面布局的旧加密库（仅支持 Mac 微信 4.x 的 4096 字节页与 80 字节预留区），当前版本暂不支持，请勿误判为密钥错误或文件损坏。",
        code: "unsupported_legacy_encrypted_db"
    )
    let reader = try FileHandle(forReadingFrom: input)
    defer { try? reader.close() }

    let totalSize = try reader.seekToEnd()
    guard totalSize > 0 else { throw genericError }
    try reader.seek(toOffset: 0)

    if totalSize % UInt64(supportedPageSize) != 0 {
        // Distinguish non-4096 legacy WeChat 3.x encrypted databases (e.g. 1024-byte SQLCipher 3 pages)
        // from arbitrary truncated files.
        let sample = try reader.read(upToCount: min(Int(totalSize), supportedPageSize)) ?? Data()
        if totalSize >= 1024 && totalSize % 1024 == 0 {
            throw legacyError
        }
        let isLegacy3 = try key.withUnsafePointer { keyPtr in
            sample.withUnsafeBytes { raw -> Bool in
                guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
                return recovery_is_legacy_sqlcipher3_page(base, raw.count, keyPtr) != 0
            }
        }
        if isLegacy3 { throw legacyError }
        throw genericError
    }

    guard files.createFile(atPath: output.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
        throw Issue("无法建立临时副本。")
    }
    let writer = try FileHandle(forWritingTo: output)
    defer { try? writer.close() }

    var mac = [UInt8](repeating: 0, count: 32)
    var outputPage = [UInt8](repeating: 0, count: supportedPageSize)
    defer {
        mac.withUnsafeMutableBytes { if let p = $0.baseAddress { recovery_zero_bytes(p, $0.count) } }
        outputPage.withUnsafeMutableBytes { if let p = $0.baseAddress { recovery_zero_bytes(p, $0.count) } }
    }

    var n: UInt32 = 0
    do {
        while let page = try reader.read(upToCount: supportedPageSize), !page.isEmpty {
            guard page.count == supportedPageSize, n < UInt32.max else { throw genericError }
            n += 1
            let status: Int32 = try key.withUnsafePointer { keyPtr in
                page.withUnsafeBytes { raw -> Int32 in
                    let ptr = raw.bindMemory(to: UInt8.self).baseAddress!
                    if n == 1, recovery_mac_key(keyPtr, ptr, &mac) == 0 { return 0 }
                    let rc = recovery_decode_page(ptr, n, keyPtr, mac, &outputPage)
                    if n == 1 && rc == 0 {
                        if recovery_is_legacy_sqlcipher3_page(ptr, page.count, keyPtr) != 0 {
                            return -2
                        }
                    }
                    return rc
                }
            }
            if status == -2 { throw legacyError }
            guard status == 1 else { throw genericError }
            try writer.write(contentsOf: Data(outputPage))
        }
        guard n > 0 else { throw genericError }
    } catch {
        try? files.removeItem(at: output)
        throw error
    }
}

func validatePlainSQLiteHeader(_ page: Data, expectedPageCount: UInt32? = nil, requireReserve80: Bool = true) throws {
    guard page.count == supportedPageSize, page.prefix(16) == sqliteHeader else {
        throw Issue("明文数据库文件头无效。")
    }
    guard page[16] == 0x10 && page[17] == 0x00 else {
        throw Issue("数据库页大小不是 4096 字节，无法安全重加密。", code: "unsupported_page_layout")
    }
    if requireReserve80 && page[20] != UInt8(supportedReserveSize) {
        throw Issue("数据库每页预留区不是 80 字节，无法安全重加密。", code: "unsupported_page_layout")
    }
    guard (page[18] == 1 || page[18] == 2), page[19] == page[18],
          page[21] == 64, page[22] == 32, page[23] == 32 else {
        throw Issue("数据库头格式字段不受支持。")
    }
    let schemaFormat = word(page, 44)
    guard (1...4).contains(schemaFormat) else { throw Issue("数据库结构版本号不受支持。") }
    let textEncoding = word(page, 56)
    guard (1...3).contains(textEncoding) else { throw Issue("数据库字符编码不受支持。") }
    if let expectedPageCount {
        let headerPages = word(page, 28)
        guard headerPages == expectedPageCount, page[24..<28] == page[92..<96] else {
            throw Issue("明文数据库文件头页数或修改计数未同步，可能仍有未落盘事务。")
        }
    }
}

func encodeEncryptedDB(plainInput: URL, referenceEncrypted: URL, output: URL, key: SecretBytes) throws -> (pageCount: UInt32, salt: Data) {
    for suffix in ["-wal", "-journal"] {
        let sidecar = URL(fileURLWithPath: plainInput.path + suffix)
        if let st = try Stamp(sidecar), st.size > 0 {
            throw Issue("明文副本仍有未合并的日志，已中止重加密。")
        }
    }
    let plainReader = try FileHandle(forReadingFrom: plainInput)
    defer { try? plainReader.close() }
    let plainSize = try plainReader.seekToEnd()
    guard plainSize >= UInt64(supportedPageSize), plainSize % UInt64(supportedPageSize) == 0 else {
        throw Issue("明文副本不是完整的 4096 字节页，无法重加密。")
    }
    let pages64 = plainSize / UInt64(supportedPageSize)
    guard pages64 <= 0xFFFFFFFE else { throw Issue("数据库页数超出支持范围。") }
    let pageCount = UInt32(pages64)
    try plainReader.seek(toOffset: 0)
    guard let plainFirst = try plainReader.read(upToCount: supportedPageSize),
          plainFirst.count == supportedPageSize else {
        throw Issue("无法读取明文副本首页。")
    }
    try validatePlainSQLiteHeader(plainFirst, expectedPageCount: pageCount, requireReserve80: true)

    let refReader = try FileHandle(forReadingFrom: referenceEncrypted)
    defer { try? refReader.close() }
    let refSize = try refReader.seekToEnd()
    guard refSize >= UInt64(supportedPageSize), refSize % UInt64(supportedPageSize) == 0 else {
        throw Issue("参考加密库页长无效。")
    }
    try refReader.seek(toOffset: 0)
    guard let refFirst = try refReader.read(upToCount: supportedPageSize),
          refFirst.count == supportedPageSize,
          !refFirst.starts(with: sqliteHeader) else {
        throw Issue("参考加密库无效。")
    }

    let salt = Data(refFirst.prefix(16))
    var mac = [UInt8](repeating: 0, count: 32)
    var refDecoded = [UInt8](repeating: 0, count: supportedPageSize)
    var outPage = [UInt8](repeating: 0, count: supportedPageSize)
    defer {
        mac.withUnsafeMutableBytes { if let p = $0.baseAddress { recovery_zero_bytes(p, $0.count) } }
        refDecoded.withUnsafeMutableBytes { if let p = $0.baseAddress { recovery_zero_bytes(p, $0.count) } }
        outPage.withUnsafeMutableBytes { if let p = $0.baseAddress { recovery_zero_bytes(p, $0.count) } }
    }

    let refOK: Int32 = try key.withUnsafePointer { keyPtr in
        refFirst.withUnsafeBytes { refRaw -> Int32 in
            let refPtr = refRaw.bindMemory(to: UInt8.self).baseAddress!
            if recovery_mac_key(keyPtr, refPtr, &mac) == 0 { return 0 }
            return recovery_decode_page(refPtr, 1, keyPtr, mac, &refDecoded)
        }
    }
    guard refOK == 1 else {
        throw Issue("参考加密库密钥认证失败，已中止重加密。")
    }
    let decodedRefData = Data(refDecoded)
    try validatePlainSQLiteHeader(decodedRefData, expectedPageCount: nil, requireReserve80: true)
    // Storage profile must match reference encrypted DB (same checks as encrypt_one_db.py).
    for range in [16..<18, 20..<24, 56..<60, 68..<72] {
        guard plainFirst[range] == decodedRefData[range] else {
            throw Issue("重加密前的数据库存储参数与原目标加密库不一致，已中止。")
        }
    }

    let outFd = open(output.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard outFd >= 0 else { throw Issue("无法创建重加密输出文件。") }
    var closed = false
    defer { if !closed { close(outFd) } }
    _ = fchmod(outFd, 0o600)

    do {
        try plainReader.seek(toOffset: 0)
        for pageNum in 1...pageCount {
            guard let plainPage = try plainReader.read(upToCount: supportedPageSize),
                  plainPage.count == supportedPageSize else {
                throw Issue("重加密期间读取明文页失败。")
            }
            let encodedOK: Int32 = try key.withUnsafePointer { keyPtr in
                plainPage.withUnsafeBytes { plainRaw in
                    salt.withUnsafeBytes { saltRaw in
                        let plainPtr = plainRaw.bindMemory(to: UInt8.self).baseAddress!
                        let saltPtr = saltRaw.bindMemory(to: UInt8.self).baseAddress!
                        return recovery_encode_page(plainPtr, pageNum, keyPtr, mac, saltPtr, &outPage)
                    }
                }
            }
            guard encodedOK == 1 else {
                throw Issue("逐页重加密失败（第 \(pageNum) 页）。")
            }
            try outPage.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < supportedPageSize {
                    let w = write(outFd, base.advanced(by: written), supportedPageSize - written)
                    if w < 0 {
                        if errno == EINTR { continue }
                        throw Issue("写入重加密页面失败。")
                    }
                    written += w
                }
            }
        }
        if let trailing = try plainReader.read(upToCount: 1), !trailing.isEmpty {
            throw Issue("明文副本在重加密期间长度发生变化。")
        }
        try fsyncDescriptor(outFd)
        if close(outFd) != 0 {
            closed = true
            throw Issue("关闭重加密输出文件失败。")
        }
        closed = true
    } catch {
        if !closed { close(outFd); closed = true }
        try? files.removeItem(at: output)
        throw error
    }
    return (pageCount, salt)
}

final class SessionSpace {
    static let current = Result { try SessionSpace() }
    let folder: URL
    private let lease: Int32
    private init() throws {
        let base = files.temporaryDirectory.appendingPathComponent("wechat-chat-recovery-cli-work", isDirectory: true)
        try ensurePrivateDirectory(base)
        for old in try files.contentsOfDirectory(at: base, includingPropertiesForKeys: nil) where UUID(uuidString: old.lastPathComponent) != nil {
            guard (try? isDirectoryNoFollow(old)) == true else { continue }
            let fd = open(old.appendingPathComponent("lease").path, O_RDWR | O_NOFOLLOW)
            if fd >= 0 {
                if flock(fd, LOCK_EX | LOCK_NB) == 0 { try? files.removeItem(at: old) }
                close(fd)
            }
        }
        let name = UUID().uuidString
        folder = base.appendingPathComponent(name, isDirectory: true)
        let staging = base.appendingPathComponent("." + name)
        try files.createDirectory(at: staging, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        lease = open(staging.appendingPathComponent("lease").path, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW, 0o600)
        guard lease >= 0, flock(lease, LOCK_EX | LOCK_NB) == 0 else {
            throw Issue("无法建立临时目录的使用标记。")
        }
        try files.moveItem(at: staging, to: folder)
        atexit { if case .success(let session) = SessionSpace.current { try? files.removeItem(at: session.folder) } }
    }
}

struct PreparedShard {
    let original: URL
    let mergedCopy: URL   // WAL-merged copy (encrypted if original was encrypted, else plain)
    let readableURL: URL  // Decrypted plain SQLite copy
    let encrypted: Bool
}

final class WorkCopy {
    let folder: URL
    init() throws {
        folder = try SessionSpace.current.get().folder.appendingPathComponent(UUID().uuidString)
        try files.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    }
    deinit { try? files.removeItem(at: folder) }

    func prepareDetailed(_ inputs: [URL], keys: Keys) throws -> [PreparedShard] {
        let sides = ["", "-wal", "-shm", "-journal", "-wal-pair.json"]
        func stamps() throws -> [[Stamp?]] {
            try inputs.map { db in try sides.map { try Stamp(URL(fileURLWithPath: db.path + $0)) } }
        }
        let before = try stamps()
        var ready: [PreparedShard] = []
        for (index, original) in inputs.enumerated() {
            guard before[index][0] != nil, (before[index][3]?.size ?? 0) == 0 else {
                throw Issue("备份中的消息库不完整，或仍有未完成的写入。请重新选择完整备份。")
            }
            let db = folder.appendingPathComponent("copy-\(UUID().uuidString).db")
            try wrapFileOperation(original.lastPathComponent) {
                try files.copyItem(at: original, to: db)
                try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: db.path)
            }
            let fh = try FileHandle(forReadingFrom: db)
            let head = try fh.read(upToCount: 16)
            try fh.close()
            let key: SecretBytes?
            if head == sqliteHeader {
                key = nil
            } else {
                guard let matchingKey = try keys.key(for: original) else {
                    throw Issue("「\(original.lastPathComponent)」已加密。请用 --keys 或对应的 --source-keys / --target-keys 参数提供匹配的 JSON 密钥文件。", code: "missing_database_key")
                }
                key = matchingKey
            }
            if (before[index][1]?.size ?? 0) > 0 {
                let wal = db.appendingPathExtension("wal-copy"), shm = db.appendingPathExtension("shm-copy")
                try wrapFileOperation(original.lastPathComponent) {
                    try files.copyItem(at: URL(fileURLWithPath: original.path + "-wal"), to: wal)
                    if before[index][2] != nil { try files.copyItem(at: URL(fileURLWithPath: original.path + "-shm"), to: shm) }
                }
                let pair = URL(fileURLWithPath: original.path + "-wal-pair.json")
                try mergeLog(into: db, wal: wal, shm: shm, pair: pair)
                try? files.removeItem(at: wal)
                try? files.removeItem(at: shm)
            }
            guard let key else {
                ready.append(PreparedShard(original: original, mergedCopy: db, readableURL: db, encrypted: false))
                continue
            }
            let plain = db.appendingPathExtension("readable")
            try decodeEncryptedDB(db, output: plain, key: key, displayName: original.lastPathComponent)
            ready.append(PreparedShard(original: original, mergedCopy: db, readableURL: plain, encrypted: true))
        }
        guard try before == stamps() else {
            throw Issue("复制期间微信资料有更新。请重试，或选择已保存的备份。")
        }
        return ready
    }

    func prepare(_ inputs: [URL], keys: Keys) throws -> [URL] {
        try prepareDetailed(inputs, keys: keys).map(\.readableURL)
    }
}

final class DB {
    private let handle: OpaquePointer
    init(_ file: URL) throws {
        var ptr: OpaquePointer?
        guard sqlite3_open_v2(file.absoluteString + "?mode=ro&immutable=1", &ptr,
                              SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_PRIVATECACHE, nil) == SQLITE_OK, let ptr else {
            if let ptr { sqlite3_close(ptr) }
            throw Issue("无法读取数据库副本。")
        }
        handle = ptr
        guard sqlite3_exec(ptr, "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY", nil, nil, nil) == SQLITE_OK else {
            throw Issue("无法设定只读模式。")
        }
    }
    deinit { sqlite3_close(handle) }
    func rows(_ sql: String, parameter: String? = nil, _ visit: (OpaquePointer) throws -> Void) throws {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(handle, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw Issue("此微信数据库的字段与已支持的版本不同。")
        }
        defer { sqlite3_finalize(stmt) }
        if let parameter {
            let copied = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
            guard sqlite3_bind_text(stmt, 1, parameter, -1, copied) == SQLITE_OK else { throw Issue("无法核对聊天对象。") }
        }
        while true {
            let r = sqlite3_step(stmt)
            if r == SQLITE_DONE { return }
            guard r == SQLITE_ROW else { throw Issue("消息库读取中断，请检查备份。") }
            try visit(stmt)
        }
    }
    func strings(_ sql: String, parameter: String? = nil) throws -> [String] {
        var items: [String] = []
        try rows(sql, parameter: parameter) { items.append(dbText($0, 0)) }
        return items
    }
    func verify() throws {
        guard try strings("PRAGMA integrity_check") == ["ok"] else { throw Issue("数据库完整性检查失败。") }
    }
}

func dbText(_ statement: OpaquePointer, _ col: Int32) -> String {
    sqlite3_column_text(statement, col).map { String(cString: $0) } ?? ""
}
