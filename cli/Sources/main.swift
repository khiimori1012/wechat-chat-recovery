import Foundation

private func writeJSON<T: Encodable>(_ value: T) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    let data = try encoder.encode(value) + Data([10])
    FileHandle.standardOutput.write(data)
}

func readAccount(_ path: String, keys: Keys) throws -> Account {
    let found = try Location.discover(URL(fileURLWithPath: path))
    guard found.count == 1 else { throw Issue("此路径包含多个账号，请指定其中一个账号文件夹。") }
    return try Account(found[0], keys: keys)
}

func readAccount(_ path: String, keyFile: String?) throws -> Account {
    let keys = try keyFile.map { try Keys(file: URL(fileURLWithPath: $0)) } ?? Keys()
    defer { keys.wipe() }
    return try readAccount(path, keys: keys)
}

private func resolvePair(source a: Account, target b: Account, peerFlag: String?, targetPeerFlag: String?) throws -> Pair {
    let p: Pair?
    if let targetPeer = targetPeerFlag {
        guard a.owner == nil || b.owner == nil, let peer = peerFlag,
              a.chats[peer] != nil, b.chats[targetPeer] != nil else {
            throw Issue("所选的手动配对与账号或联系人不符。")
        }
        p = Pair(source: peer, target: targetPeer, targetPresent: true, manual: true)
    } else {
        let choices = try pairs(a, b)
        p = peerFlag.flatMap { uid in choices.first { $0.source == uid } }
            ?? (peerFlag == nil && choices.count == 1 ? choices[0] : nil)
    }
    guard let p else { throw Issue("请用 --peer 指定可唯一匹配的来源聊天对象。") }
    return p
}

func listChats(_ args: [String]) throws {
    guard args.count == 1 || (args.count == 3 && args[1] == "--keys") else {
        throw Issue("请提供一个账号文件夹，需要密钥时使用 --keys 指定文件。")
    }
    let account = try readAccount(args[0], keyFile: args.count == 3 ? args[2] : nil)
    let chats = account.chats.keys.sorted().map { ["id": $0, "name": account.label($0)] }
    let data: [String: Any] = ["version": 1, "chats": chats, "owner": account.owner as Any? ?? NSNull(), "name": account.title]
    FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: data, options: [.prettyPrinted, .sortedKeys]) + Data([10]))
}

func compareCommand(_ args: [String]) throws {
    guard args.count >= 2 else { throw Issue("请依次提供来源和目标账号文件夹。") }
    var flags: [String: String] = [:]
    var n = 2
    while n < args.count {
        guard n + 1 < args.count,
              ["--peer", "--target-peer", "--source-keys", "--target-keys"].contains(args[n]),
              flags[args[n]] == nil else {
            throw Issue("命令参数不匹配。")
        }
        flags[args[n]] = args[n + 1]; n += 2
    }
    let a = try readAccount(args[0], keyFile: flags["--source-keys"])
    let b = try readAccount(args[1], keyFile: flags["--target-keys"])
    let p = try resolvePair(source: a, target: b, peerFlag: flags["--peer"], targetPeerFlag: flags["--target-peer"])
    let report = try compare(a, b, pair: p)
    let sample = isDemoMessageDirectory(a.location.messageDir) || isDemoMessageDirectory(b.location.messageDir)
    try writeJSON(Summary(sample: sample, counts: report.counts))
}

func buildCopyCommand(_ args: [String]) throws {
    guard args.count >= 2 else { throw Issue("请依次提供来源和目标账号文件夹。") }
    var flags: [String: String] = [:]
    var n = 2
    while n < args.count {
        guard n + 1 < args.count,
              ["--peer", "--target-peer", "--source-keys", "--target-keys", "--output"].contains(args[n]),
              flags[args[n]] == nil else {
            throw Issue("命令参数不匹配。")
        }
        flags[args[n]] = args[n + 1]; n += 2
    }
    let sourceKeys = try flags["--source-keys"].map { try Keys(file: URL(fileURLWithPath: $0)) } ?? Keys()
    defer { sourceKeys.wipe() }
    let targetKeys = try flags["--target-keys"].map { try Keys(file: URL(fileURLWithPath: $0)) } ?? Keys()
    defer { targetKeys.wipe() }
    let a = try readAccount(args[0], keys: sourceKeys)
    let b = try readAccount(args[1], keys: targetKeys)
    let p = try resolvePair(source: a, target: b, peerFlag: flags["--peer"], targetPeerFlag: flags["--target-peer"])
    let outDir = flags["--output"].map { URL(fileURLWithPath: $0) }
    let plan = try buildRestoreCopy(source: a, target: b, pair: p, targetKeys: targetKeys, outputDirectory: outDir)
    try writeJSON(plan)
}

func applyCommand(_ args: [String]) throws {
    guard args.count >= 1 else { throw Issue("请提供 --build-copy 生成的恢复方案路径（plan.json 或副本目录）。") }
    var flags: [String: String] = [:]
    var n = 1
    while n < args.count {
        guard n + 1 < args.count,
              ["--backup-root"].contains(args[n]),
              flags[args[n]] == nil else {
            throw Issue("命令参数不匹配。")
        }
        flags[args[n]] = args[n + 1]; n += 2
    }
    let backupRoot = flags["--backup-root"].map { URL(fileURLWithPath: $0) }
    let result = try applyRestorePlan(planInput: URL(fileURLWithPath: args[0]), backupRootOverride: backupRoot)
    try writeJSON(result)
}

func rollbackCommand(_ args: [String]) throws {
    guard args.count >= 1 else { throw Issue("请提供要回退的备份编号、备份目录或 manifest.json 路径。") }
    var backupRoot: URL? = nil
    var forceAfterChange = false
    var n = 1
    while n < args.count {
        if args[n] == "--force-after-change" {
            guard !forceAfterChange else { throw Issue("命令参数不匹配。") }
            forceAfterChange = true
            n += 1
        } else if args[n] == "--backup-root" {
            guard n + 1 < args.count, backupRoot == nil else { throw Issue("命令参数不匹配。") }
            backupRoot = URL(fileURLWithPath: args[n + 1])
            n += 2
        } else {
            throw Issue("命令参数不匹配。")
        }
    }
    let result = try rollbackBackup(identifier: args[0], backupRootOverride: backupRoot, forceAfterChange: forceAfterChange)
    try writeJSON(result)
}

func listBackupsCommand(_ args: [String]) throws {
    var backupRoot: URL? = nil
    var n = 0
    while n < args.count {
        guard args[n] == "--backup-root", n + 1 < args.count, backupRoot == nil else {
            throw Issue("命令参数不匹配。")
        }
        backupRoot = URL(fileURLWithPath: args[n + 1])
        n += 2
    }
    let result = try listBackups(backupRootOverride: backupRoot)
    try writeJSON(result)
}

let cliStages: [String: String] = [
    "--compare": "read_only_comparison",
    "--list-chats": "chat_list",
    "--build-copy": "build_copy",
    "--apply": "apply",
    "--rollback": "rollback",
    "--list-backups": "list_backups"
]

let args = Array(CommandLine.arguments.dropFirst())
#if CHAT_RECOVERY_TEST_HOOKS
if args.first == "--test-key-lifecycle", args.count == 3 {
    let cleared = (try? verifyKeyLifecycle(file: URL(fileURLWithPath: args[1]),
                                            database: URL(fileURLWithPath: args[2]))) ?? false
    try writeJSON(["cleared": cleared])
    exit(cleared ? 0 : 2)
}
#endif

if let first = args.first, let stage = cliStages[first] {
    do {
        let rest = Array(args.dropFirst())
        switch first {
        case "--compare": try compareCommand(rest)
        case "--list-chats": try listChats(rest)
        case "--build-copy": try buildCopyCommand(rest)
        case "--apply": try applyCommand(rest)
        case "--rollback": try rollbackCommand(rest)
        case "--list-backups": try listBackupsCommand(rest)
        default: break
        }
        exit(0)
    } catch {
        var payload: [String: Any] = [
            "version": 1,
            "stage": stage,
            "error": error.localizedDescription
        ]
        if let issue = error as? Issue {
            if let code = issue.code { payload["code"] = code }
            for (k, v) in issue.extras { payload[k] = v }
        }
        let errorData = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys])
        FileHandle.standardError.write((errorData ?? Data()) + Data([10]))
        exit(2)
    }
}

let usage = """
用法
  wechat-chat-recovery --list-chats 账号目录 [--keys 密钥文件]
  wechat-chat-recovery --compare 来源目录 目标目录 [会话与密钥参数]
  wechat-chat-recovery --build-copy 来源目录 目标目录 [会话与密钥参数] [--output 副本目录]
  wechat-chat-recovery --apply 方案文件或副本目录 [--backup-root 备份根目录]
  wechat-chat-recovery --rollback 备份编号或账本路径 [--backup-root 备份根目录] [--force-after-change]
  wechat-chat-recovery --list-backups [--backup-root 备份根目录]

会话与密钥参数
  --peer 来源会话标识
  --target-peer 目标会话标识（仅在无法识别账号归属时手动配对）
  --source-keys 来源密钥文件
  --target-keys 目标密钥文件
"""
if args == ["--help"] || args == ["-h"] {
    print(usage)
    exit(0)
}
FileHandle.standardError.write(Data((usage + "\n").utf8))
exit(2)
