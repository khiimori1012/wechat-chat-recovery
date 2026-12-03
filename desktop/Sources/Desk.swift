import AppKit
import SwiftUI
import UniformTypeIdentifiers

func summaryData(_ report: Report, sample: Bool) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    return try encoder.encode(Summary(sample: sample, counts: report.counts))
}

enum WorkspaceTab: String {
    case restore
    case backups
}

final class Desk: ObservableObject {
    @Published var activeTab: WorkspaceTab = .restore
    @Published var locations: [Location] = []
    @Published var from = ""
    @Published var to = ""
    @Published var source: Account?
    @Published var target: Account?
    @Published var options: [Pair] = []
    @Published var pairID = ""
    @Published var manualSource = ""
    @Published var manualTarget = ""
    @Published var report: Report?
    @Published var builtPlan: RestorePlan?
    @Published var planTargetUnchanged = true
    @Published var applyResult: ApplyResult?
    @Published var wechatRunning = false
    @Published var backups: [BackupListItem] = []
    @Published var backupRootPath: String = defaultBackupRoot().path
    @Published var lastRollbackResult: RollbackResult?
    @Published var pendingApplyConfirm = false
    @Published var pendingRollbackItem: BackupListItem?
    @Published var busy = false
    @Published var busyMessage = "正在读取并核对副本…"
    @Published var sample = true
    @Published var notice = ""
    @Published var noticeIsError = false

    private var keys: [String: Keys] = [:]
    private var generation = UUID()
    private let bookmarks = "recovery.selectedRoots.v1"
    private let worker = DispatchQueue(label: "io.github.khiimori1012.wechat-chat-recovery.work", qos: .userInitiated)

    var appVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0.0"
    }
    var needsManual: Bool { source != nil && target != nil && (source?.owner == nil || target?.owner == nil) }
    var pair: Pair? {
        if needsManual, source?.chats[manualSource] != nil, target?.chats[manualTarget] != nil {
            return Pair(source: manualSource, target: manualTarget, targetPresent: true, manual: true)
        }
        return options.first { $0.id == pairID }
    }
    var activeLocations: [Location] { locations.filter { $0.id == from || $0.id == to } }
    var rollbackableCount: Int { backups.filter(\.canRollback).count }

    /// 1 = 选择与核对, 2 = 生成恢复副本, 3 = 安全写回, 4 = 核验与回退
    var currentStep: Int {
        if applyResult?.applied == true { return 4 }
        if builtPlan != nil { return 3 }
        if report != nil { return 2 }
        return 1
    }

    var canRequestApply: Bool {
        guard let plan = builtPlan else { return false }
        return !busy && !sample && !plan.sample && !plan.upToDate && plan.counts.inserted > 0 && !wechatRunning && planTargetUnchanged
    }

    deinit {
        wipeSecrets()
    }

    private func wipeSecrets() {
        for keyStore in keys.values {
            keyStore.wipe()
        }
        keys.removeAll(keepingCapacity: false)
    }

    func clearSecretsForExit() {
        wipeSecrets()
        // In-flight operations own separate copies and clear them before leaving the queue.
        worker.sync {}
    }

    func start(demoOnly: Bool) {
        refreshWeChatStatus()
        if !demoOnly {
            refreshBackups()
            if let saved = UserDefaults.standard.array(forKey: bookmarks) as? [Data], !saved.isEmpty {
                var stale = false
                let roots = saved.compactMap { try? URL(resolvingBookmarkData: $0, options: [.withoutUI], relativeTo: nil, bookmarkDataIsStale: &stale) }
                if !roots.isEmpty { loadRoots(roots, asSample: false, append: false); return }
            }
        }
        demo()
    }

    func demo() {
        activeTab = .restore
        guard let root = Bundle.main.resourceURL?.appendingPathComponent("Demo") else { return }
        loadRoots([root], asSample: true, append: false)
    }

    func openBackupsPanel() {
        activeTab = .backups
        refreshWeChatStatus()
        refreshBackups()
    }

    func refreshWeChatStatus() {
        wechatRunning = isWeChatRunning()
        if let plan = builtPlan {
            let targetDir = URL(fileURLWithPath: plan.targetMessageDir)
            worker.async {
                let unchanged = (try? snapshotTargetMessageDir(targetDir)) == plan.targetFingerprints
                DispatchQueue.main.async {
                    if self.builtPlan?.planId == plan.planId {
                        self.planTargetUnchanged = unchanged
                    }
                }
            }
        }
    }

    func refreshBackups() {
        worker.async {
            let result = Result { try listBackups(backupRootOverride: nil) }
            DispatchQueue.main.async {
                if case .success(let list) = result {
                    self.backupRootPath = list.backupRoot
                    self.backups = list.backups
                }
            }
        }
    }

    func pickFolder(local: Bool) {
        activeTab = .restore
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true; panel.canChooseFiles = false; panel.allowsMultipleSelection = !local
        panel.prompt = "加载账号"; panel.title = local ? "加载本机微信账号" : "打开微信备份文件夹"
        panel.message = "请选择你有权读取的账号资料目录。工具会列出其中的账号。"
        if local {
            let home = files.homeDirectoryForCurrentUser
            let paths = ["Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files",
                         "Library/Containers/com.tencent.xinWeChat/Data/Documents",
                         "Documents/xwechat_files"]
            panel.directoryURL = paths.map { home.appendingPathComponent($0) }.first { files.fileExists(atPath: $0.path) } ?? home
        }
        guard panel.runModal() == .OK else { return }
        loadRoots(panel.urls, asSample: false, append: !sample, remember: true)
    }

    private func invalidate() -> UUID {
        generation = UUID()
        report = nil
        builtPlan = nil
        planTargetUnchanged = true
        applyResult = nil
        pendingApplyConfirm = false
        source = nil
        target = nil
        options = []
        pairID = ""
        notice = ""
        noticeIsError = false
        manualSource = ""
        manualTarget = ""
        return generation
    }

    private func clearPlanOnly() {
        builtPlan = nil
        planTargetUnchanged = true
        applyResult = nil
        pendingApplyConfirm = false
    }

    private func loadRoots(_ roots: [URL], asSample: Bool, append: Bool, remember: Bool = false) {
        let token = invalidate(), existing = append ? locations : []
        let previousFrom = append ? from : "", previousTo = append ? to : ""
        if !append {
            locations = []; from = ""; to = ""
            wipeSecrets()
        }
        busy = true
        busyMessage = "正在扫描文件夹中的微信账号…"
        sample = asSample
        worker.async {
            let result = Result { try roots.flatMap(Location.discover) }
            DispatchQueue.main.async {
                guard self.generation == token else { return }
                self.busy = false
                switch result {
                case .failure(let error):
                    self.notice = error.localizedDescription
                    self.noticeIsError = true
                case .success(let fresh):
                    var seen = Set<String>()
                    self.locations = (existing + fresh).filter { seen.insert($0.id).inserted }
                    if remember {
                        let old = append ? (UserDefaults.standard.array(forKey: self.bookmarks) as? [Data] ?? []) : []
                        let extra = roots.compactMap { try? $0.bookmarkData(options: .minimalBookmark, includingResourceValuesForKeys: nil, relativeTo: nil) }
                        UserDefaults.standard.set(Array(Set(old + extra)), forKey: self.bookmarks)
                    }
                    self.from = previousFrom; self.to = previousTo
                    if self.locations.count <= 2 {
                        if self.from.isEmpty { self.from = self.locations.first?.id ?? "" }
                        if self.to.isEmpty { self.to = self.locations.first { $0.id != self.from }?.id ?? "" }
                    }
                    self.readAccounts(autoCompare: asSample)
                }
            }
        }
    }

    func select(_ id: String, sourceSide: Bool) {
        if sourceSide {
            if id == to { to = from }
            from = id
        } else {
            if id == from { from = to }
            to = id
        }
        for keyID in Array(keys.keys) where keyID != from && keyID != to {
            keys.removeValue(forKey: keyID)?.wipe()
        }
        readAccounts(autoCompare: false)
    }

    func swap() {
        let old = from; from = to; to = old
        readAccounts(autoCompare: false)
    }

    func setKey(sourceSide: Bool) {
        let id = sourceSide ? from : to
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]; panel.prompt = "使用密钥"; panel.title = "选择该账号的密钥文件"
        guard !id.isEmpty, panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let freshKeys = try Keys(file: url)
            keys[id]?.wipe()
            keys[id] = freshKeys
            readAccounts(autoCompare: false)
        } catch {
            notice = error.localizedDescription
            noticeIsError = true
        }
    }

    func recheckAfterApply() {
        activeTab = .restore
        readAccounts(autoCompare: true)
    }

    private func readAccounts(autoCompare: Bool) {
        let token = invalidate()
        guard let a = locations.first(where: { $0.id == from }), let b = locations.first(where: { $0.id == to }), a.id != b.id else {
            busy = false
            notice = locations.count == 1 ? "已找到一份账号资料。再打开另一份备份即可配对。" : "请选择来源账号和目标账号。"
            noticeIsError = false
            return
        }
        let ak = keys[a.id]?.clone() ?? Keys(), bk = keys[b.id]?.clone() ?? Keys()
        busy = true
        busyMessage = "正在只读复制并核验消息库…"
        worker.async {
            defer {
                ak.wipe()
                bk.wipe()
            }
            let result = Result { () -> (Account, Account, [Pair]) in
                let source: Account, target: Account
                do { source = try Account(a, keys: ak) } catch { throw Issue("来源账号 · " + error.localizedDescription) }
                do { target = try Account(b, keys: bk) } catch { throw Issue("目标账号 · " + error.localizedDescription) }
                let choices = source.owner == nil || target.owner == nil ? [] : try pairs(source, target)
                return (source, target, choices)
            }
            DispatchQueue.main.async {
                guard self.generation == token else { return }
                self.busy = false
                switch result {
                case .failure(let e):
                    self.notice = e.localizedDescription
                    self.noticeIsError = true
                case .success(let (a, b, options)):
                    self.source = a; self.target = b; self.options = options
                    self.pairID = options.count == 1 ? options[0].id : ""
                    self.notice = a.contactNote ?? b.contactNote ?? ""
                    self.noticeIsError = false
                    if self.needsManual {
                        self.notice = "账号归属需要确认。请在两边各选一位联系人，工具会用双方已有的同一条普通文字消息核对。"
                    } else if options.isEmpty {
                        self.notice = "来源中没有可核对的一对一聊天。"
                    }
                    if autoCompare, self.pair != nil { self.run() }
                }
            }
        }
    }

    func selectPair(_ id: String) {
        generation = UUID(); pairID = id; report = nil; clearPlanOnly(); busy = false
    }

    func selectManual(_ id: String, sourceSide: Bool) {
        if sourceSide { manualSource = id } else { manualTarget = id }
        generation = UUID(); report = nil; clearPlanOnly(); busy = false
    }

    // Step 1: Read-only comparison
    func run() {
        guard let a = source, let b = target, let p = pair else { return }
        let token = UUID(); generation = token
        busy = true; busyMessage = "正在比对两边聊天差异…"
        report = nil; clearPlanOnly()
        notice = a.contactNote ?? b.contactNote ?? ""
        noticeIsError = false
        worker.async {
            let result = Result { try compare(a, b, pair: p) }
            DispatchQueue.main.async {
                guard self.generation == token else { return }
                self.busy = false
                switch result {
                case .success(let report):
                    self.report = report
                    self.refreshWeChatStatus()
                case .failure(let e):
                    self.notice = e.localizedDescription
                    self.noticeIsError = true
                }
            }
        }
    }

    // Step 2: Offline restore copy + independent round-trip verification
    func buildCopy() {
        guard let a = source, let b = target, let p = pair else { return }
        let token = UUID(); generation = token
        busy = true; busyMessage = "正在私有临时目录生成恢复副本并做独立回读验签…"
        clearPlanOnly()
        notice = ""
        noticeIsError = false
        let targetKeys = keys[b.location.id]?.clone() ?? Keys()
        worker.async {
            defer { targetKeys.wipe() }
            let result = Result {
                try buildRestoreCopy(source: a, target: b, pair: p, targetKeys: targetKeys, outputDirectory: nil)
            }
            DispatchQueue.main.async {
                guard self.generation == token else { return }
                self.busy = false
                switch result {
                case .success(let plan):
                    self.builtPlan = plan
                    self.planTargetUnchanged = true
                    self.wechatRunning = isWeChatRunning()
                    self.notice = plan.upToDate
                        ? "核验完成：目标中已包含所有可补回的消息，无需生成新副本。"
                        : "恢复副本已生成并通过独立回读核验，当前原微信文件一字节未改动。"
                    self.noticeIsError = false
                case .failure(let e):
                    self.notice = e.localizedDescription
                    self.noticeIsError = true
                }
            }
        }
    }

    // Step 3: Request confirmation before safe write-back
    func requestApply() {
        refreshWeChatStatus()
        guard let plan = builtPlan else { return }
        if sample || plan.sample {
            notice = "内置虚构示例仅用于安全演练，已禁止写回。"
            noticeIsError = true
            return
        }
        if wechatRunning {
            notice = "检测到微信仍在运行。请先彻底退出微信（⌘Q），再点击「重新检测」后继续。"
            noticeIsError = true
            return
        }
        guard planTargetUnchanged else {
            notice = "目标消息库在生成副本后发生了变动，请先重新生成恢复副本。"
            noticeIsError = true
            return
        }
        pendingApplyConfirm = true
    }

    func confirmApply() {
        pendingApplyConfirm = false
        guard let plan = builtPlan else { return }
        let token = UUID(); generation = token
        busy = true; busyMessage = "正在自动备份原微信并执行原子写回校验…"
        notice = ""
        noticeIsError = false
        let planURL = URL(fileURLWithPath: plan.planPath)
        worker.async {
            let result = Result {
                try applyRestorePlan(planInput: planURL, backupRootOverride: nil)
            }
            DispatchQueue.main.async {
                guard self.generation == token else { return }
                self.busy = false
                self.wechatRunning = isWeChatRunning()
                self.refreshBackups()
                switch result {
                case .success(let applied):
                    self.applyResult = applied
                    self.notice = applied.message
                    self.noticeIsError = false
                case .failure(let e):
                    self.notice = e.localizedDescription
                    self.noticeIsError = true
                    self.refreshWeChatStatus()
                }
            }
        }
    }

    // Step 4: One-click cross-restart rollback
    func requestRollback(_ item: BackupListItem) {
        refreshWeChatStatus()
        if isWeChatRunning() {
            notice = "检测到微信仍在运行。请先彻底退出微信（⌘Q）后再执行一键回退。"
            noticeIsError = true
            return
        }
        pendingRollbackItem = item
    }

    func confirmRollback(forceAfterChange: Bool) {
        guard let item = pendingRollbackItem else { return }
        pendingRollbackItem = nil
        let token = UUID(); generation = token
        busy = true
        busyMessage = forceAfterChange ? "正在先保存当前应急快照，再完整还原原微信库…" : "正在从备份完整还原原微信库并核对哈希…"
        notice = ""
        noticeIsError = false
        worker.async {
            let result = Result {
                try rollbackBackup(identifier: item.manifestPath, backupRootOverride: nil, forceAfterChange: forceAfterChange)
            }
            DispatchQueue.main.async {
                guard self.generation == token else { return }
                self.busy = false
                self.refreshBackups()
                self.refreshWeChatStatus()
                switch result {
                case .success(let res):
                    self.lastRollbackResult = res
                    self.notice = res.message
                    self.noticeIsError = false
                case .failure(let e):
                    self.notice = e.localizedDescription
                    self.noticeIsError = true
                }
            }
        }
    }

    func save() {
        guard let report else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]; panel.nameFieldStringValue = sample ? "示例核对摘要.json" : "聊天核对摘要.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try summaryData(report, sample: sample).write(to: url, options: .atomic)
            notice = "已保存核对摘要，仅包含统计数量和核对阶段。"
            noticeIsError = false
        } catch {
            notice = "未能保存摘要。"
            noticeIsError = true
        }
    }

    func locationLabel(_ id: String) -> String {
        if source?.location.id == id { return source!.title }
        if target?.location.id == id { return target!.title }
        return locations.first { $0.id == id }?.title ?? "选择账号"
    }

    func forget() {
        wipeSecrets()
        UserDefaults.standard.removeObject(forKey: bookmarks)
        demo()
    }

    #if CHAT_RECOVERY_TEST_HOOKS
    static func verifyKeyLifecycle(keyFile: URL, database: URL) throws -> Bool {
        let desk = Desk()
        desk.from = "source"
        desk.to = "target"
        let sourceKeys = try Keys(file: keyFile)
        let targetKeys = try Keys(file: keyFile)
        desk.keys = ["source": sourceKeys, "target": targetKeys]
        guard let sourceKey = try sourceKeys.key(for: database),
              let targetKey = try targetKeys.key(for: database) else { return false }
        desk.select("replacement", sourceSide: true)
        let clearedOnSwitch = sourceKey.isWiped && desk.keys["source"] == nil && !targetKey.isWiped
        desk.clearSecretsForExit()
        return clearedOnSwitch && targetKey.isWiped && desk.keys.isEmpty
    }
    #endif
}
