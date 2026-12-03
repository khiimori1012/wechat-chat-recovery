import Foundation
import AppKit
import Darwin

// MARK: - Gate 1: Strong WeChat Process Detection

func isWeChatRunning() -> Bool {
    #if CHAT_RECOVERY_TEST_HOOKS
    if let override = ProcessInfo.processInfo.environment["WECHAT_RECOVERY_TEST_WECHAT_RUNNING"]?.lowercased() {
        if override == "1" || override == "true" || override == "yes" { return true }
        if override == "0" || override == "false" || override == "no" { return false }
    }
    #endif
    // Layer 1: AppKit running applications (GUI / bundle identifier check)
    for app in NSWorkspace.shared.runningApplications {
        if let bid = app.bundleIdentifier {
            if bid == "com.tencent.xinWeChat" || bid.hasPrefix("com.tencent.xinWeChat.") {
                return true
            }
        }
        if let exe = app.executableURL?.lastPathComponent,
           exe == "WeChat" || exe == "WeChatAppEx" || exe == "WeChatHelper" {
            return true
        }
        if let path = app.bundleURL?.path, path.contains("/WeChat.app") {
            return true
        }
    }
    // Layer 2: Kernel process table via libproc (catches headless helpers/daemons)
    return recovery_wechat_process_running() != 0
}

func assertWeChatNotRunning() throws {
    if isWeChatRunning() {
        throw Issue(
            "检测到微信仍在运行。请先彻底退出微信（⌘Q），确认程序坞和菜单栏中的微信已完全关闭后再试。",
            code: "wechat_running"
        )
    }
}

// MARK: - Disk Space & Path Safety Helpers

private func availableDiskSpace(at url: URL) throws -> UInt64 {
    var probePath = url.standardizedFileURL.path
    while !files.fileExists(atPath: probePath) {
        if probePath == "/" || probePath.isEmpty { break }
        let parentPath = (probePath as NSString).deletingLastPathComponent
        if parentPath.isEmpty || parentPath == probePath { break }
        probePath = parentPath
    }
    var stats = statvfs()
    guard statvfs(probePath, &stats) == 0 else {
        throw Issue("无法查询磁盘剩余空间。")
    }
    let blockSize = UInt64(stats.f_frsize > 0 ? stats.f_frsize : stats.f_bsize)
    let blocks = UInt64(stats.f_bavail)
    let (bytes, overflow) = blocks.multipliedReportingOverflow(by: blockSize)
    return overflow ? UInt64.max : bytes
}

private func sameFilesystemObject(_ a: URL, _ b: URL) -> Bool {
    let pa = a.standardizedFileURL.resolvingSymlinksInPath().path
    let pb = b.standardizedFileURL.resolvingSymlinksInPath().path
    if pa == pb { return true }
    var sa = stat(), sb = stat()
    if lstat(pa, &sa) == 0 && lstat(pb, &sb) == 0 {
        return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino
    }
    return false
}

private func isInsideDemoResource(_ url: URL) -> Bool {
    guard let demo = Bundle.main.resourceURL?.appendingPathComponent("Demo").standardizedFileURL.resolvingSymlinksInPath().path else {
        return false
    }
    let target = url.standardizedFileURL.resolvingSymlinksInPath().path
    return target == demo || target.hasPrefix(demo + "/")
}

#if CHAT_RECOVERY_TEST_HOOKS
private func testInjectedFailure(_ step: String) throws {
    if let targetStep = ProcessInfo.processInfo.environment["WECHAT_RECOVERY_TEST_FAIL_STEP"],
       targetStep == step {
        throw Issue("测试注入故障：在阶段「\(step)」模拟中断。", code: "injected_test_failure")
    }
}
#endif

private func atomicReplaceFile(from source: URL, to destination: URL, expectedSha256: String, allowTestFailure: Bool = false) throws {
    let dir = destination.deletingLastPathComponent()
    let staging = dir.appendingPathComponent(".wechat-recovery-staging-\(UUID().uuidString).tmp")
    defer { try? files.removeItem(at: staging) }

    let copied = try copyFileWithFsyncAndHash(from: source, to: staging, permissions: 0o600)
    guard copied.sha256 == expectedSha256 else {
        throw Issue("写入临时文件校验不一致，已中止替换。")
    }
    #if CHAT_RECOVERY_TEST_HOOKS
    if allowTestFailure {
        try testInjectedFailure("after_staging")
    }
    #endif

    if rename(staging.path, destination.path) != 0 {
        let err = errno
        throw Issue("原子替换目标文件「\(destination.lastPathComponent)」失败（错误码 \(err)）。")
    }
    try fsyncDirectory(dir)
}

private func lockTargetDirectory(_ directory: URL) throws -> Int32 {
    let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else {
        throw Issue("无法锁定目标消息目录。")
    }
    guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
        close(fd)
        throw Issue("已有写回或回退正在操作此目录，请稍后重试。", code: "target_busy")
    }
    return fd
}

// MARK: - Backup Manifest & Results Models

struct BackupFileRecord: Codable, Equatable {
    let relativeName: String
    let targetPath: String
    let backupRelativePath: String
    let sha256: String
    let size: UInt64
    let mtimeSeconds: Int64
    let mtimeNanoseconds: Int64
}

struct ShardBackupRecord: Codable, Equatable {
    let relativeName: String
    let targetPath: String
    var expectedAppliedSha256: String
    var appliedSha256: String?
    var appliedSize: UInt64?
    let originalFiles: [BackupFileRecord]
}

struct RollbackAudit: Codable, Equatable {
    let rolledBackAt: String
    let autoRolledBack: Bool
    let changedBeforeRollback: Bool
    let emergencySnapshotDir: String?
    let reason: String?
}

struct BackupManifest: Codable, Equatable {
    let version: Int
    let backupId: String
    let planId: String
    let createdAt: String
    var updatedAt: String
    var status: String  // backing_up -> applying -> applied -> rolled_back
    let targetRoot: String
    let targetMessageDir: String
    var affectedShards: [ShardBackupRecord]
    var failureReason: String?
    var rollback: RollbackAudit?
}

struct ApplyResult: Encodable {
    let version = 1
    let stage = "apply"
    let applied: Bool
    let upToDate: Bool
    let planId: String
    let backupId: String?
    let backupDir: String?
    let manifestPath: String?
    let writtenFiles: Int
    let counts: RestoreCounts
    let message: String
}

struct BackupListItem: Encodable {
    let backupId: String
    let status: String
    let createdAt: String
    let updatedAt: String
    let targetRoot: String
    let targetMessageDir: String
    let manifestPath: String
    let affectedShards: [String]
    let canRollback: Bool
    let changedSinceApply: Bool
}

struct BackupListResult: Encodable {
    let version = 1
    let stage = "list_backups"
    let backupRoot: String
    let backups: [BackupListItem]
}

struct RollbackResult: Encodable {
    let version = 1
    let stage = "rollback"
    let rolledBack: Bool
    let backupId: String
    let manifestPath: String
    let restoredFiles: [String]
    let changedBeforeRollback: Bool
    let emergencySnapshotDir: String?
    let message: String
}

struct EmergencySnapshotManifest: Codable {
    let version: Int
    let createdAt: String
    let backupId: String
    let targetMessageDir: String
    let files: [BackupFileRecord]
}

// MARK: - Plan & Manifest Resolution

func defaultBackupRoot() -> URL {
    defaultAppSupportRoot().appendingPathComponent("Backups", isDirectory: true)
}

private func loadRestorePlan(from path: URL) throws -> RestorePlan {
    let standardized = path.standardizedFileURL
    try assertNoSymlink(standardized)
    let resolved = standardized.resolvingSymlinksInPath()
    let planURL: URL
    if (try? isDirectoryNoFollow(resolved)) == true {
        planURL = resolved.appendingPathComponent("plan.json")
    } else {
        planURL = resolved
    }
    guard (try? isRegularNoFollow(planURL)) == true else {
        throw Issue("找不到恢复方案文件 plan.json，请先执行 --build-copy 生成恢复副本。", code: "plan_not_found")
    }
    let data = try wrapFileOperation(planURL.lastPathComponent) { try Data(contentsOf: planURL) }
    do {
        return try JSONDecoder().decode(RestorePlan.self, from: data)
    } catch {
        throw Issue("恢复方案文件格式损坏或版本不兼容。", code: "invalid_plan")
    }
}

private func saveManifest(_ manifest: BackupManifest, to manifestURL: URL) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    let data = try encoder.encode(manifest) + Data([10])
    #if CHAT_RECOVERY_TEST_HOOKS
    if manifest.status == "applied" {
        try testInjectedFailure("save_applied_manifest")
    }
    #endif
    try atomicWriteData(data, to: manifestURL, permissions: 0o600)
}

private func loadManifest(from manifestURL: URL) throws -> BackupManifest {
    try assertNoSymlink(manifestURL)
    guard (try? isRegularNoFollow(manifestURL)) == true else {
        throw Issue("找不到备份账本 manifest.json。", code: "manifest_not_found")
    }
    let data = try wrapFileOperation(manifestURL.lastPathComponent) { try Data(contentsOf: manifestURL) }
    do {
        return try JSONDecoder().decode(BackupManifest.self, from: data)
    } catch {
        throw Issue("备份账本 manifest.json 格式无效。", code: "invalid_manifest")
    }
}

// MARK: - Core Restore From Backup Directory (Shared by Auto-Rollback and User Rollback)

private func restoreAllOriginalFiles(
    manifest: BackupManifest,
    backupDir: URL
) throws -> [String] {
    let targetDir = URL(fileURLWithPath: manifest.targetMessageDir)
    var restoredNames: [String] = []
    let allSidecarSuffixes = ["-wal", "-shm", "-journal"]

    // Step 1: Verify every backup file exists and matches its recorded SHA-256 BEFORE mutating target.
    for shard in manifest.affectedShards {
        for rec in shard.originalFiles {
            let bURL = backupDir.appendingPathComponent(rec.backupRelativePath)
            try assertNoSymlink(bURL, stopAt: backupDir)
            guard (try? isRegularNoFollow(bURL)) == true else {
                throw Issue("备份文件缺失，无法执行还原：\(rec.relativeName)", code: "backup_file_missing")
            }
            let currentHash = try sha256Hex(of: bURL)
            guard currentHash == rec.sha256 else {
                throw Issue("备份文件「\(rec.relativeName)」完整性校验失败，已中止还原。", code: "backup_corrupted")
            }
        }
    }

    // Step 2: Restore each shard's main DB and original sidecars atomically; remove non-original sidecars.
    for shard in manifest.affectedShards {
        let originalByName = Dictionary(uniqueKeysWithValues: shard.originalFiles.map { ($0.relativeName, $0) })

        // First restore main DB, then original sidecars.
        let orderedNames = [shard.relativeName] + allSidecarSuffixes.map { shard.relativeName + $0 }
        for name in orderedNames {
            let targetFile = targetDir.appendingPathComponent(name)
            if let rec = originalByName[name] {
                let bURL = backupDir.appendingPathComponent(rec.backupRelativePath)
                try atomicReplaceFile(from: bURL, to: targetFile, expectedSha256: rec.sha256)
                restoredNames.append(name)
            } else {
                if files.fileExists(atPath: targetFile.path) {
                    try assertNoSymlink(targetFile, stopAt: targetDir)
                    try files.removeItem(at: targetFile)
                }
            }
        }
    }

    // Remove any leftover staging temp files in target directory.
    if let entries = try? files.contentsOfDirectory(at: targetDir, includingPropertiesForKeys: nil) {
        for item in entries where item.lastPathComponent.hasPrefix(".wechat-recovery-staging-") {
            try? files.removeItem(at: item)
        }
    }
    try fsyncDirectory(targetDir)

    // Step 3: Read-back SHA-256 verification for every restored file and absence check for removed sidecars.
    for shard in manifest.affectedShards {
        let originalByName = Dictionary(uniqueKeysWithValues: shard.originalFiles.map { ($0.relativeName, $0) })
        let orderedNames = [shard.relativeName] + allSidecarSuffixes.map { shard.relativeName + $0 }
        for name in orderedNames {
            let targetFile = targetDir.appendingPathComponent(name)
            if let rec = originalByName[name] {
                let actual = try sha256Hex(of: targetFile)
                guard actual == rec.sha256 else {
                    throw Issue("还原后回读校验失败：「\(name)」哈希与原始备份不一致。", code: "rollback_verify_failed")
                }
            } else {
                if files.fileExists(atPath: targetFile.path) {
                    throw Issue("还原后未能清理多余日志：「\(name)」。", code: "rollback_verify_failed")
                }
            }
        }
    }
    return restoredNames
}

// MARK: - Apply Plan With 4 Safety Gates

func applyRestorePlan(planInput: URL, backupRootOverride: URL?) throws -> ApplyResult {
    let plan = try loadRestorePlan(from: planInput)

    // Gate 1: Strong WeChat process check.
    try assertWeChatNotRunning()

    // Gate 4 (Part A): Path safety — forbid built-in demo, forbid same source & target, forbid symlinks & verify writable.
    let sourceRootURL = URL(fileURLWithPath: plan.sourceRoot)
    let targetRootURL = URL(fileURLWithPath: plan.targetRoot)
    let targetDirURL = URL(fileURLWithPath: plan.targetMessageDir)

    if plan.sample || isInsideDemoResource(targetRootURL) || isInsideDemoResource(targetDirURL) {
        throw Issue("禁止对内置示例资料执行写回操作。", code: "demo_target_forbidden")
    }
    if sameFilesystemObject(sourceRootURL, targetRootURL) ||
        sameFilesystemObject(sourceRootURL, targetDirURL) {
        throw Issue("来源与目标指向同一份资料，已禁止写回。", code: "same_source_target")
    }

    try assertNoSymlink(targetDirURL)
    guard (try? isDirectoryNoFollow(targetDirURL)) == true else {
        throw Issue("目标消息目录不存在或不是有效目录。")
    }
    guard access(targetDirURL.path, R_OK | W_OK | X_OK) == 0 else {
        throw permissionDeniedIssue(targetDirURL.lastPathComponent)
    }
    let targetLock = try lockTargetDirectory(targetDirURL)
    defer { close(targetLock) }

    // Gate 2: Full pre-apply anti-drift verification (SHA-256 + nanosecond mtime + size + inode).
    let currentFingerprints = try snapshotTargetMessageDir(targetDirURL)
    guard currentFingerprints == plan.targetFingerprints else {
        throw Issue(
            "目标微信目录在生成恢复副本后发生了变动，已拒绝写回。请确认微信已完全退出并重新执行 --build-copy 生成恢复副本。",
            code: "target_drifted"
        )
    }

    // Gate 3: Idempotency — if nothing to write, return immediately without touching target or creating backup.
    if plan.upToDate || plan.counts.inserted == 0 || plan.artifacts.isEmpty {
        return ApplyResult(
            applied: false,
            upToDate: true,
            planId: plan.planId,
            backupId: nil,
            backupDir: nil,
            manifestPath: nil,
            writtenFiles: 0,
            counts: plan.counts,
            message: "目标消息已全部补齐，无需改写任何文件。"
        )
    }

    // Validate every artifact & affected target path before backing up.
    var totalRelatedBytes: UInt64 = 0
    for art in plan.artifacts {
        let copyURL = URL(fileURLWithPath: art.copyPath)
        let targetFileURL = URL(fileURLWithPath: art.targetPath)
        try assertNoSymlink(copyURL)
        try assertNoSymlink(targetFileURL, stopAt: targetDirURL)
        guard targetFileURL.deletingLastPathComponent().standardizedFileURL.path == targetDirURL.standardizedFileURL.path else {
            throw Issue("恢复方案中的目标路径与目标消息目录不匹配。")
        }
        guard (try? isRegularNoFollow(copyURL)) == true else {
            throw Issue("找不到待写回的恢复副本文件「\(art.relativeName)」。")
        }
        guard (try? isRegularNoFollow(targetFileURL)) == true else {
            throw Issue("目标消息文件「\(art.relativeName)」不存在或不是普通文件。")
        }
        guard access(targetFileURL.path, R_OK | W_OK) == 0 else {
            throw permissionDeniedIssue(art.relativeName)
        }
        let copyDigest = try sha256Hex(of: copyURL)
        guard copyDigest == art.sha256 else {
            throw Issue("恢复副本「\(art.relativeName)」校验哈希已变化，请重新生成恢复副本。", code: "artifact_corrupted")
        }
        totalRelatedBytes += art.size
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let candidate = URL(fileURLWithPath: targetFileURL.path + suffix)
            if let st = try Stamp(candidate) {
                totalRelatedBytes += st.size
            }
        }
    }

    // Prepare private backup directory root (0700).
    let backupRoot: URL
    if let backupRootOverride {
        try assertNoSymlink(backupRootOverride)
        backupRoot = backupRootOverride.standardizedFileURL.resolvingSymlinksInPath()
        try ensurePrivateDirectory(backupRoot)
    } else {
        try ensurePrivateDirectory(defaultAppSupportRoot())
        backupRoot = defaultBackupRoot()
        try ensurePrivateDirectory(backupRoot)
    }

    // Gate 4 (Part B): Disk free space >= 3x total related files size (both target volume and backup volume).
    let requiredBytes = max(totalRelatedBytes, UInt64(supportedPageSize)) * 3
    let targetFree = try availableDiskSpace(at: targetDirURL)
    guard targetFree >= requiredBytes else {
        throw Issue("目标磁盘剩余空间不足（需要至少 \(requiredBytes) 字节，当前可用 \(targetFree) 字节），已拒绝写回。", code: "insufficient_disk_space")
    }
    let backupFree = try availableDiskSpace(at: backupRoot)
    guard backupFree >= requiredBytes else {
        throw Issue("备份目录所在磁盘剩余空间不足（需要至少 \(requiredBytes) 字节，当前可用 \(backupFree) 字节），已拒绝写回。", code: "insufficient_disk_space")
    }

    // Create isolated backup folder (0700) + files subdir (0700) + initial manifest ("backing_up").
    let backupId = compactTimestampNow() + "-" + UUID().uuidString
    let backupDir = backupRoot.appendingPathComponent(backupId, isDirectory: true)
    let backupFilesDir = backupDir.appendingPathComponent("files", isDirectory: true)
    let manifestURL = backupDir.appendingPathComponent("manifest.json")
    try ensurePrivateDirectory(backupDir)
    try ensurePrivateDirectory(backupFilesDir)

    let now = isoTimestampNow()
    var manifest = BackupManifest(
        version: 1,
        backupId: backupId,
        planId: plan.planId,
        createdAt: now,
        updatedAt: now,
        status: "backing_up",
        targetRoot: plan.targetRoot,
        targetMessageDir: plan.targetMessageDir,
        affectedShards: [],
        failureReason: nil,
        rollback: nil
    )
    try saveManifest(manifest, to: manifestURL)

    // Step 1: Full backup of each affected shard + its existing -wal/-shm/-journal with SHA-256 & fsync verification.
    var shardRecords: [ShardBackupRecord] = []
    for art in plan.artifacts {
        var originals: [BackupFileRecord] = []
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let name = art.relativeName + suffix
            let srcFile = targetDirURL.appendingPathComponent(name)
            guard files.fileExists(atPath: srcFile.path) else { continue }
            let st = try lstatItem(srcFile)
            guard (st.st_mode & S_IFMT) == S_IFREG else {
                throw Issue("目标配套文件「\(name)」不是普通文件，已中止备份。")
            }
            let originalHashBefore = try sha256Hex(of: srcFile)
            let dstFile = backupFilesDir.appendingPathComponent(name)
            let copied = try copyFileWithFsyncAndHash(from: srcFile, to: dstFile, permissions: 0o600)
            let backupHashVerify = try sha256Hex(of: dstFile)
            let originalHashAfter = try sha256Hex(of: srcFile)
            guard copied.sha256 == originalHashBefore,
                  backupHashVerify == originalHashBefore,
                  originalHashAfter == originalHashBefore,
                  copied.size == UInt64(st.st_size) else {
                throw Issue("备份「\(name)」时原件与备份哈希校验不一致，已中止写回。")
            }
            originals.append(
                BackupFileRecord(
                    relativeName: name,
                    targetPath: srcFile.standardizedFileURL.path,
                    backupRelativePath: "files/\(name)",
                    sha256: originalHashBefore,
                    size: copied.size,
                    mtimeSeconds: Int64(st.st_mtimespec.tv_sec),
                    mtimeNanoseconds: Int64(st.st_mtimespec.tv_nsec)
                )
            )
        }
        shardRecords.append(
            ShardBackupRecord(
                relativeName: art.relativeName,
                targetPath: art.targetPath,
                expectedAppliedSha256: art.sha256,
                appliedSha256: nil,
                appliedSize: nil,
                originalFiles: originals
            )
        )
    }
    try fsyncDirectory(backupFilesDir)

    manifest.affectedShards = shardRecords
    manifest.status = "applying"
    manifest.updatedAt = isoTimestampNow()
    try saveManifest(manifest, to: manifestURL)

    // Re-verify Gate 1 & Gate 2 immediately before replacing target files.
    do {
        try assertWeChatNotRunning()
        let rightBefore = try snapshotTargetMessageDir(targetDirURL)
        guard rightBefore == plan.targetFingerprints else {
            throw Issue("备份完成后写回前检测到目标微信目录发生变动，已拒绝写回。", code: "target_drifted")
        }
    } catch {
        manifest.status = "rolled_back"
        manifest.failureReason = error.localizedDescription
        manifest.updatedAt = isoTimestampNow()
        manifest.rollback = RollbackAudit(
            rolledBackAt: manifest.updatedAt,
            autoRolledBack: true,
            changedBeforeRollback: false,
            emergencySnapshotDir: nil,
            reason: error.localizedDescription
        )
        try? saveManifest(manifest, to: manifestURL)
        throw error
    }

    // Step 2: Atomic replacement + old sidecar cleanup + read-back verification; auto-rollback on ANY failure.
    do {
        for (idx, art) in plan.artifacts.enumerated() {
            let copyURL = URL(fileURLWithPath: art.copyPath)
            let targetFileURL = URL(fileURLWithPath: art.targetPath)

            // Copy to hidden staging file in same dir, fsync, and atomically rename over target DB.
            try atomicReplaceFile(from: copyURL, to: targetFileURL, expectedSha256: art.sha256, allowTestFailure: true)
            #if CHAT_RECOVERY_TEST_HOOKS
            try testInjectedFailure("after_replace")
            #endif

            // Clean up stale -wal / -shm / -journal belonging to the replaced shard.
            for suffix in ["-wal", "-shm", "-journal"] {
                let sidecar = URL(fileURLWithPath: targetFileURL.path + suffix)
                if files.fileExists(atPath: sidecar.path) {
                    try assertNoSymlink(sidecar, stopAt: targetDirURL)
                    try files.removeItem(at: sidecar)
                }
            }
            try fsyncDirectory(targetDirURL)
            #if CHAT_RECOVERY_TEST_HOOKS
            try testInjectedFailure("after_sidecar_cleanup")
            #endif

            // Read-back SHA-256 verification + ensure no stale sidecars remain.
            let appliedHash = try sha256Hex(of: targetFileURL)
            guard appliedHash == art.sha256 else {
                throw Issue("写回后回读校验失败：「\(art.relativeName)」哈希不匹配。")
            }
            for suffix in ["-wal", "-shm", "-journal"] {
                let sidecar = URL(fileURLWithPath: targetFileURL.path + suffix)
                if files.fileExists(atPath: sidecar.path) {
                    throw Issue("写回后仍残留旧日志文件：\(sidecar.lastPathComponent)")
                }
            }
            #if CHAT_RECOVERY_TEST_HOOKS
            try testInjectedFailure("after_verify")
            #endif

            let appliedStat = try lstatItem(targetFileURL)
            manifest.affectedShards[idx].appliedSha256 = appliedHash
            manifest.affectedShards[idx].appliedSize = UInt64(appliedStat.st_size)
        }
        manifest.status = "applied"
        manifest.updatedAt = isoTimestampNow()
        try saveManifest(manifest, to: manifestURL)
    } catch let applyError {
        // Restore automatically only if every file still matches a state produced by this apply.
        do {
            try assertWeChatNotRunning()
            try verifyAutoRollbackState(manifest)
            _ = try restoreAllOriginalFiles(manifest: manifest, backupDir: backupDir)
            manifest.status = "rolled_back"
            manifest.failureReason = applyError.localizedDescription
            manifest.updatedAt = isoTimestampNow()
            manifest.rollback = RollbackAudit(
                rolledBackAt: manifest.updatedAt,
                autoRolledBack: true,
                changedBeforeRollback: false,
                emergencySnapshotDir: nil,
                reason: applyError.localizedDescription
            )
            try saveManifest(manifest, to: manifestURL)
            throw Issue(
                "写回中途发生异常（\(applyError.localizedDescription)），已自动从备份完整回滚并核验原文件无损。",
                code: "apply_failed_rolled_back",
                extras: ["autoRolledBack": true, "backupId": backupId]
            )
        } catch let rollbackError as Issue where rollbackError.code == "apply_failed_rolled_back" {
            throw rollbackError
        } catch let rollbackError {
            manifest.status = "applying"
            manifest.failureReason = "写回失败：\(applyError.localizedDescription)；自动回滚失败：\(rollbackError.localizedDescription)"
            manifest.updatedAt = isoTimestampNow()
            try? saveManifest(manifest, to: manifestURL)
            throw Issue(
                "写回失败且自动回滚时遇到异常（\(rollbackError.localizedDescription)），原完整备份仍保存在「\(backupDir.path)」，请检查权限后手动执行 --rollback。",
                code: "apply_and_rollback_failed",
                extras: ["backupId": backupId, "backupDir": backupDir.path]
            )
        }
    }

    return ApplyResult(
        applied: true,
        upToDate: false,
        planId: plan.planId,
        backupId: backupId,
        backupDir: backupDir.standardizedFileURL.path,
        manifestPath: manifestURL.standardizedFileURL.path,
        writtenFiles: plan.artifacts.count,
        counts: plan.counts,
        message: "已完成自动备份、原子替换写回和回读校验。原始文件保留在备份目录中，可随时一键回退。"
    )
}

// MARK: - Detect Post-Apply Changes, List Backups & One-Click Rollback

private func canRollback(_ manifest: BackupManifest) -> Bool {
    ["applied", "applying", "rolling_back"].contains(manifest.status) && !manifest.affectedShards.isEmpty
}

private func verifyAutoRollbackState(_ manifest: BackupManifest) throws {
    let error = Issue("目标文件状态已变化，请核查现有文件及原始备份，确认后再回退。")
    for shard in manifest.affectedShards {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let path = URL(fileURLWithPath: shard.targetPath + suffix)
            let original = shard.originalFiles.first { $0.targetPath == path.path }
            guard try Stamp(path) != nil else {
                if suffix.isEmpty { throw error }
                continue
            }
            let hash = try sha256Hex(of: path)
            guard hash == original?.sha256 || (suffix.isEmpty && hash == shard.expectedAppliedSha256) else {
                throw error
            }
        }
    }
}

private func detectChangesSinceApply(_ manifest: BackupManifest) -> Bool {
    guard canRollback(manifest) else { return false }
    // After interruption the final set of replaced files may never have reached the ledger.
    guard manifest.status == "applied" else { return true }
    for shard in manifest.affectedShards {
        let mainURL = URL(fileURLWithPath: shard.targetPath)
        guard let expectedHash = shard.appliedSha256 else { return true }
        guard let currentHash = try? sha256Hex(of: mainURL), currentHash == expectedHash else {
            return true
        }
        // If WeChat was opened after apply, a -wal or -journal may have appeared even before checkpoint.
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = URL(fileURLWithPath: shard.targetPath + suffix)
            do {
                if try Stamp(sidecar) != nil { return true }
            } catch {
                return true
            }
        }
    }
    return false
}

func listBackups(backupRootOverride: URL?) throws -> BackupListResult {
    let root: URL
    if let backupRootOverride {
        try assertNoSymlink(backupRootOverride)
        root = backupRootOverride.standardizedFileURL.resolvingSymlinksInPath()
    } else {
        root = defaultBackupRoot().standardizedFileURL
    }
    var items: [BackupListItem] = []
    if files.fileExists(atPath: root.path) {
        let children = try wrapFileOperation(root.lastPathComponent) {
            try files.contentsOfDirectory(at: root, includingPropertiesForKeys: nil, options: .skipsHiddenFiles)
        }
        for child in children {
            guard (try? isDirectoryNoFollow(child)) == true else { continue }
            let mURL = child.appendingPathComponent("manifest.json")
            guard let manifest = try? loadManifest(from: mURL) else { continue }
            let eligible = canRollback(manifest)
            let changed = detectChangesSinceApply(manifest)
            items.append(
                BackupListItem(
                    backupId: manifest.backupId,
                    status: manifest.status,
                    createdAt: manifest.createdAt,
                    updatedAt: manifest.updatedAt,
                    targetRoot: manifest.targetRoot,
                    targetMessageDir: manifest.targetMessageDir,
                    manifestPath: mURL.standardizedFileURL.path,
                    affectedShards: manifest.affectedShards.map(\.relativeName),
                    canRollback: eligible,
                    changedSinceApply: changed
                )
            )
        }
    }
    items.sort { $0.createdAt > $1.createdAt }
    return BackupListResult(backupRoot: root.path, backups: items)
}

private func resolveBackupDirectory(identifier: String, backupRootOverride: URL?) throws -> (dir: URL, manifestURL: URL) {
    let asURL = URL(fileURLWithPath: identifier).standardizedFileURL
    if files.fileExists(atPath: asURL.path) {
        try assertNoSymlink(asURL)
        let resolved = asURL.resolvingSymlinksInPath()
        if (try? isDirectoryNoFollow(resolved)) == true {
            let m = resolved.appendingPathComponent("manifest.json")
            guard (try? isRegularNoFollow(m)) == true else {
                throw Issue("指定目录中找不到 manifest.json。")
            }
            return (resolved, m)
        } else {
            return (resolved.deletingLastPathComponent(), resolved)
        }
    }
    guard !identifier.contains("/"), identifier != "..", identifier != "." else {
        throw Issue("找不到指定的备份记录：\(identifier)", code: "backup_not_found")
    }
    let root = (backupRootOverride ?? defaultBackupRoot()).standardizedFileURL
    let candidate = root.appendingPathComponent(identifier, isDirectory: true)
    let m = candidate.appendingPathComponent("manifest.json")
    guard (try? isRegularNoFollow(m)) == true else {
        throw Issue("找不到编号为「\(identifier)」的备份记录。", code: "backup_not_found")
    }
    return (candidate, m)
}

private func createEmergencySnapshot(
    manifest: BackupManifest,
    backupDir: URL
) throws -> URL {
    let snapName = "emergency-snapshot-" + compactTimestampNow() + "-" + UUID().uuidString
    let snapDir = backupDir.appendingPathComponent(snapName, isDirectory: true)
    let snapFiles = snapDir.appendingPathComponent("files", isDirectory: true)
    try ensurePrivateDirectory(snapDir)
    try ensurePrivateDirectory(snapFiles)

    let targetDir = URL(fileURLWithPath: manifest.targetMessageDir)
    var records: [BackupFileRecord] = []

    for shard in manifest.affectedShards {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let name = shard.relativeName + suffix
            let src = targetDir.appendingPathComponent(name)
            guard let stamp = try Stamp(src) else { continue }
            let dst = snapFiles.appendingPathComponent(name)
            let copied = try copyFileWithFsyncAndHash(from: src, to: dst, permissions: 0o600)
            let readBack = try sha256Hex(of: dst)
            guard readBack == copied.sha256, copied.size == stamp.size,
                  try sha256Hex(of: src) == readBack, try Stamp(src) == stamp else {
                throw Issue("保存应急快照时校验失败：「\(name)」。")
            }
            records.append(
                BackupFileRecord(
                    relativeName: name,
                    targetPath: src.standardizedFileURL.path,
                    backupRelativePath: "files/\(name)",
                    sha256: copied.sha256,
                    size: copied.size,
                    mtimeSeconds: stamp.mtimeSeconds,
                    mtimeNanoseconds: stamp.mtimeNanoseconds
                )
            )
        }
    }
    try fsyncDirectory(snapFiles)
    let snapManifest = EmergencySnapshotManifest(
        version: 1,
        createdAt: isoTimestampNow(),
        backupId: manifest.backupId,
        targetMessageDir: manifest.targetMessageDir,
        files: records
    )
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    try atomicWriteData(try encoder.encode(snapManifest) + Data([10]),
                        to: snapDir.appendingPathComponent("emergency-manifest.json"),
                        permissions: 0o600)
    try fsyncDirectory(snapDir)
    try fsyncDirectory(backupDir)
    return snapDir
}

func rollbackBackup(
    identifier: String,
    backupRootOverride: URL?,
    forceAfterChange: Bool
) throws -> RollbackResult {
    let (backupDir, manifestURL) = try resolveBackupDirectory(identifier: identifier, backupRootOverride: backupRootOverride)
    var manifest = try loadManifest(from: manifestURL)
    guard canRollback(manifest) else { throw rollbackUnavailable(manifest) }
    try assertWeChatNotRunning()

    let targetDir = URL(fileURLWithPath: manifest.targetMessageDir)
    try assertNoSymlink(targetDir)
    guard (try? isDirectoryNoFollow(targetDir)) == true else {
        throw Issue("目标微信消息目录不存在，无法执行回退。")
    }
    guard access(targetDir.path, R_OK | W_OK | X_OK) == 0 else {
        throw permissionDeniedIssue(targetDir.lastPathComponent)
    }
    let targetLock = try lockTargetDirectory(targetDir)
    defer { close(targetLock) }
    manifest = try loadManifest(from: manifestURL)
    guard canRollback(manifest) else { throw rollbackUnavailable(manifest) }
    guard manifest.targetMessageDir == targetDir.path else {
        throw Issue("备份账本关联的目标目录已经变化，请重新打开备份列表。")
    }

    // Check whether target files changed after apply (e.g. WeChat was opened and received new messages).
    let changedSinceApply = detectChangesSinceApply(manifest)
    if changedSinceApply && !forceAfterChange {
        throw Issue(
            "目标消息库已变化，或上次操作中断使当前状态无法确认。若确认仍要回退，请加上 --force-after-change，工具会先为您另存当前状态的应急快照再还原原库。",
            code: "target_changed_after_apply",
            extras: [
                "warning": "target_changed_after_apply",
                "requiresForceConfirmation": true,
                "backupId": manifest.backupId
            ]
        )
    }

    // Verify sufficient disk space before creating emergency snapshot and restoring.
    let neededBytes: UInt64 = manifest.affectedShards.reduce(UInt64(0)) { sum, shard in
        sum + shard.originalFiles.reduce(UInt64(0)) { $0 + $1.size }
    }
    let minSpace = max(neededBytes, UInt64(supportedPageSize)) * 2
    guard try availableDiskSpace(at: targetDir) >= minSpace else {
        throw Issue("目标磁盘剩余空间不足，无法安全执行回退。", code: "insufficient_disk_space")
    }
    if changedSinceApply {
        guard try availableDiskSpace(at: backupDir) >= minSpace else {
            throw Issue("备份目录所在磁盘剩余空间不足，无法保存应急快照。", code: "insufficient_disk_space")
        }
    }

    // If changed after apply & user explicitly confirmed, capture an emergency snapshot first.
    var emergencyDirPath: String? = nil
    let beforeRollback = try snapshotTargetMessageDir(targetDir)
    if changedSinceApply {
        let snapDir = try createEmergencySnapshot(manifest: manifest, backupDir: backupDir)
        emergencyDirPath = snapDir.standardizedFileURL.path
    }

    guard try snapshotTargetMessageDir(targetDir) == beforeRollback,
          changedSinceApply || !detectChangesSinceApply(manifest) else {
        throw Issue("回退前目标文件又发生变化，请重新确认后再试。", code: "target_drifted")
    }
    manifest.status = "rolling_back"
    manifest.updatedAt = isoTimestampNow()
    try saveManifest(manifest, to: manifestURL)
    try assertWeChatNotRunning()
    guard try snapshotTargetMessageDir(targetDir) == beforeRollback else {
        throw Issue("回退前目标文件又发生变化，请重新确认后再试。", code: "target_drifted")
    }

    // Atomically restore all original files (main DB + original -wal/-shm/-journal) and verify SHA-256.
    let restoredFiles = try restoreAllOriginalFiles(manifest: manifest, backupDir: backupDir)

    let now = isoTimestampNow()
    manifest.status = "rolled_back"
    manifest.updatedAt = now
    manifest.rollback = RollbackAudit(
        rolledBackAt: now,
        autoRolledBack: false,
        changedBeforeRollback: changedSinceApply,
        emergencySnapshotDir: emergencyDirPath,
        reason: changedSinceApply ? "user_confirmed_rollback_after_change" : "user_rollback"
    )
    try saveManifest(manifest, to: manifestURL)

    return RollbackResult(
        rolledBack: true,
        backupId: manifest.backupId,
        manifestPath: manifestURL.standardizedFileURL.path,
        restoredFiles: restoredFiles,
        changedBeforeRollback: changedSinceApply,
        emergencySnapshotDir: emergencyDirPath,
        message: changedSinceApply
            ? "已先将当前状态另存为应急快照，并将原始消息库与原日志逐字节完整还原。"
            : "已将原始消息库与原日志逐字节完整还原，并通过 SHA-256 核验。"
    )
}

private func rollbackUnavailable(_ manifest: BackupManifest) -> Issue {
    if manifest.status == "rolled_back" {
        return Issue("该备份已经回退过，无法重复回退。", code: "backup_already_rolled_back")
    }
    return Issue("该备份当前没有可回退的文件记录。", code: "backup_not_rollbackable")
}
