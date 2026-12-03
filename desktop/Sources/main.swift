import AppKit
import SwiftUI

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
    let demo = Bundle.main.resourceURL?.appendingPathComponent("Demo").resolvingSymlinksInPath().path
    let sample = demo.map { a.location.root.path.hasPrefix($0 + "/") && b.location.root.path.hasPrefix($0 + "/") } ?? false
    FileHandle.standardOutput.write(try summaryData(report, sample: sample) + Data([10]))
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
    let targetKeys = try flags["--target-keys"].map { try Keys(file: URL(fileURLWithPath: $0)) } ?? Keys()
    defer {
        sourceKeys.wipe()
        targetKeys.wipe()
    }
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

final class AppDelegate: NSObject, NSApplicationDelegate {
    var window: NSWindow?
    let desk = Desk()
    let args: [String]
    init(_ args: [String]) { self.args = args }
    func applicationDidFinishLaunching(_ notification: Notification) {
        let main = NSMenu()
        let appItem = NSMenuItem(); main.addItem(appItem)
        let app = NSMenu()
        app.addItem(withTitle: "关于微信聊天恢复助手", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(withTitle: "退出微信聊天恢复助手", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = app
        let fileItem = NSMenuItem(); main.addItem(fileItem)
        let file = NSMenu(title: "文件")
        file.addItem(withTitle: "打开备份文件夹…", action: #selector(pick), keyEquivalent: "o").target = self
        file.addItem(withTitle: "保存核对摘要…", action: #selector(save), keyEquivalent: "s").target = self
        file.addItem(withTitle: "历史备份与回退", action: #selector(openBackups), keyEquivalent: "b").target = self
        file.addItem(.separator())
        file.addItem(withTitle: "关闭", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        fileItem.submenu = file
        let editItem = NSMenuItem(); main.addItem(editItem)
        let edit = NSMenu(title: "编辑")
        for (name, action, key) in [("剪切", "cut:", "x"), ("复制", "copy:", "c"), ("粘贴", "paste:", "v"), ("全选", "selectAll:", "a")] {
            edit.addItem(withTitle: name, action: NSSelectorFromString(action), keyEquivalent: key)
        }
        editItem.submenu = edit; NSApp.mainMenu = main
        let view = NSHostingView(rootView: DeskWindow(desk: desk))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1080, height: 790),
                              styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                              backing: .buffered, defer: false)
        self.window = window
        window.title = "微信聊天恢复助手"; window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true; window.isMovableByWindowBackground = false
        window.isReleasedWhenClosed = false; window.minSize = CGSize(width: 920, height: 640)
        window.contentView = view
        window.setContentSize(NSSize(width: 1080, height: 790)); window.center()
        window.makeKeyAndOrderFront(nil)
        desk.start(demoOnly: args.contains("--demo"))
    }
    func applicationWillTerminate(_ notification: Notification) {
        desk.clearSecretsForExit()
    }
    @objc func pick() { desk.pickFolder(local: false) }
    @objc func save() { desk.save() }
    @objc func openBackups() { desk.openBackupsPanel() }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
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
    do {
        let cleared = try Desk.verifyKeyLifecycle(
            keyFile: URL(fileURLWithPath: args[1]), database: URL(fileURLWithPath: args[2]))
        try writeJSON(["cleared": cleared])
        exit(cleared ? 0 : 2)
    } catch {
        exit(2)
    }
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

let app = NSApplication.shared, delegate = AppDelegate(args)
app.setActivationPolicy(.regular); app.delegate = delegate; app.run()
