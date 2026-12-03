import Foundation
import CryptoKit
import SQLite3
import Darwin

let safeMessageColumns: Set<String> = [
    "local_id",
    "server_id",
    "local_type",
    "sort_seq",
    "real_sender_id",
    "create_time",
    "status",
    "upload_status",
    "download_status",
    "server_seq",
    "origin_source",
    "source",
    "message_content",
    "compress_content",
    "packed_info_data",
    "WCDB_CT_message_content",
    "WCDB_CT_source"
]

private let requiredMessageColumns: [String] = [
    "local_id",
    "server_id",
    "create_time",
    "local_type",
    "real_sender_id",
    "message_content"
]

private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

enum SQLiteValue: Equatable {
    case null
    case integer(Int64)
    case real(Double)
    case text(Data)
    case blob(Data)

    static func read(from stmt: OpaquePointer, column: Int32) -> SQLiteValue {
        switch sqlite3_column_type(stmt, column) {
        case SQLITE_NULL:
            return .null
        case SQLITE_INTEGER:
            return .integer(sqlite3_column_int64(stmt, column))
        case SQLITE_FLOAT:
            return .real(sqlite3_column_double(stmt, column))
        case SQLITE_TEXT:
            let count = Int(sqlite3_column_bytes(stmt, column))
            if count > 0, let ptr = sqlite3_column_text(stmt, column) {
                return .text(Data(bytes: ptr, count: count))
            }
            return .text(Data())
        case SQLITE_BLOB:
            let count = Int(sqlite3_column_bytes(stmt, column))
            if count > 0, let ptr = sqlite3_column_blob(stmt, column) {
                return .blob(Data(bytes: ptr, count: count))
            }
            return .blob(Data())
        default:
            return .null
        }
    }

    func bind(to stmt: OpaquePointer, index: Int32) -> Int32 {
        switch self {
        case .null:
            return sqlite3_bind_null(stmt, index)
        case .integer(let v):
            return sqlite3_bind_int64(stmt, index, v)
        case .real(let v):
            return sqlite3_bind_double(stmt, index, v)
        case .text(let data):
            if data.isEmpty {
                return "".withCString { sqlite3_bind_text(stmt, index, $0, 0, sqliteTransient) }
            }
            return data.withUnsafeBytes { raw in
                let ptr = raw.baseAddress!.assumingMemoryBound(to: CChar.self)
                return sqlite3_bind_text(stmt, index, ptr, Int32(data.count), sqliteTransient)
            }
        case .blob(let data):
            if data.isEmpty {
                var empty: UInt8 = 0
                return sqlite3_bind_blob(stmt, index, &empty, 0, sqliteTransient)
            }
            return data.withUnsafeBytes { raw in
                return sqlite3_bind_blob(stmt, index, raw.baseAddress, Int32(data.count), sqliteTransient)
            }
        }
    }

    var int64Value: Int64? {
        if case .integer(let v) = self { return v }
        return nil
    }

    var rawBytes: Data? {
        switch self {
        case .text(let d), .blob(let d): return d
        default: return nil
        }
    }

    func hashInto(_ hasher: inout SHA256) {
        switch self {
        case .null:
            hasher.update(data: Data([0]))
        case .integer(let v):
            hasher.update(data: Data([1]))
            var le = v.littleEndian
            withUnsafeBytes(of: &le) { hasher.update(bufferPointer: $0) }
        case .real(let v):
            hasher.update(data: Data([2]))
            var bits = v.bitPattern.littleEndian
            withUnsafeBytes(of: &bits) { hasher.update(bufferPointer: $0) }
        case .text(let d):
            hasher.update(data: Data([3]))
            var len = UInt64(d.count).littleEndian
            withUnsafeBytes(of: &len) { hasher.update(bufferPointer: $0) }
            hasher.update(data: d)
        case .blob(let d):
            hasher.update(data: Data([4]))
            var len = UInt64(d.count).littleEndian
            withUnsafeBytes(of: &len) { hasher.update(bufferPointer: $0) }
            hasher.update(data: d)
        }
    }
}

// MARK: - Protobuf Varint Remapping for packed_info_data

private func decodeVarint(_ data: Data, index: inout Int) -> UInt64? {
    var result: UInt64 = 0
    var shift: UInt64 = 0
    var bytesRead = 0
    while index < data.count {
        let byte = data[index]
        index += 1
        bytesRead += 1
        if bytesRead > 10 { return nil }
        if bytesRead == 10 && byte > 1 { return nil }
        result |= UInt64(byte & 0x7f) << shift
        if (byte & 0x80) == 0 {
            return result
        }
        shift += 7
    }
    return nil
}

private func encodeVarint(_ value: UInt64) -> Data {
    var v = value
    var out = Data()
    while true {
        var byte = UInt8(v & 0x7f)
        v >>= 7
        if v != 0 { byte |= 0x80 }
        out.append(byte)
        if v == 0 { break }
    }
    return out
}

enum PackedInfoRemapResult {
    case mapped(SQLiteValue)
    case unverified(String)
}

func remapPackedInfoData(
    _ value: SQLiteValue,
    expectedSourceSenderId: Int64,
    sourceRowIdToUser: [Int64: String],
    participants: Set<String>,
    targetUserToRowId: [String: Int64]
) -> PackedInfoRemapResult {
    switch value {
    case .null:
        return .mapped(.null)
    case .blob(let data):
        if data.isEmpty { return .mapped(.blob(Data())) }
        return remapPackedInfoBytes(
            data,
            expectedSourceSenderId: expectedSourceSenderId,
            sourceRowIdToUser: sourceRowIdToUser,
            participants: participants,
            targetUserToRowId: targetUserToRowId
        )
    default:
        return .unverified("packed_info_data 类型非 BLOB")
    }
}

private func remapPackedInfoBytes(
    _ data: Data,
    expectedSourceSenderId: Int64,
    sourceRowIdToUser: [Int64: String],
    participants: Set<String>,
    targetUserToRowId: [String: Int64]
) -> PackedInfoRemapResult {
    var idx = 0
    var seenTags = Set<UInt64>()
    var fields: [(UInt64, UInt64)] = []

    while idx < data.count {
        guard let key = decodeVarint(data, index: &idx) else {
            return .unverified("packed_info_data 变长标签解析失败或已截断")
        }
        let wireType = key & 0x07
        let fieldNumber = key >> 3
        guard wireType == 0 else {
            return .unverified("packed_info_data 包含非变长整数编码字段（wireType=\(wireType)）")
        }
        guard fieldNumber == 1 || fieldNumber == 2 || fieldNumber == 11 else {
            return .unverified("packed_info_data 包含未验证字段标签（tag=\(fieldNumber)）")
        }
        guard seenTags.insert(fieldNumber).inserted else {
            return .unverified("packed_info_data 存在重复标签（tag=\(fieldNumber)）")
        }
        guard let rawVal = decodeVarint(data, index: &idx) else {
            return .unverified("packed_info_data 变长数值解析失败或已截断")
        }
        fields.append((fieldNumber, rawVal))
    }

    guard seenTags.contains(1) && seenTags.contains(2) else {
        return .unverified("packed_info_data 缺少已验证的发信人或收信人标签")
    }

    var senderUser: String?
    var receiverUser: String?
    var out = Data()

    for (tag, rawVal) in fields {
        switch tag {
        case 1:
            guard rawVal <= UInt64(Int64.max) else {
                return .unverified("packed_info_data 发信人编号越界")
            }
            let srcSenderId = Int64(rawVal)
            guard srcSenderId == expectedSourceSenderId,
                  let user = sourceRowIdToUser[srcSenderId],
                  participants.contains(user),
                  let targetId = targetUserToRowId[user],
                  targetId > 0 else {
                return .unverified("packed_info_data 发信人标签与 real_sender_id 或目标 Name2Id 不一致")
            }
            senderUser = user
            out.append(encodeVarint((1 << 3) | 0))
            out.append(encodeVarint(UInt64(targetId)))
        case 2:
            guard rawVal <= UInt64(Int64.max) else {
                return .unverified("packed_info_data 收信人编号越界")
            }
            let srcReceiverId = Int64(rawVal)
            guard let user = sourceRowIdToUser[srcReceiverId],
                  participants.contains(user),
                  let targetId = targetUserToRowId[user],
                  targetId > 0 else {
                return .unverified("packed_info_data 收信人标签无法映射到目标双方账号")
            }
            receiverUser = user
            out.append(encodeVarint((2 << 3) | 0))
            out.append(encodeVarint(UInt64(targetId)))
        case 11:
            guard rawVal == 0 else {
                return .unverified("packed_info_data 标签 11 为非零未验证值")
            }
            out.append(encodeVarint((11 << 3) | 0))
            out.append(encodeVarint(0))
        default:
            return .unverified("packed_info_data 包含未知标签")
        }
    }

    guard let s = senderUser, let r = receiverUser, s != r, Set([s, r]) == participants else {
        return .unverified("packed_info_data 收发双方账号不完整或冲突")
    }
    return .mapped(.blob(out))
}

// MARK: - Plan & Result Models

struct RestoreCounts: Codable, Equatable {
    var sourceTotal = 0
    var targetTotal = 0
    var missing = 0
    var inserted = 0
    var skipped = 0
    var review = 0
}

struct ReviewBreakdown: Codable, Equatable {
    var invalidOrDuplicateId = 0
    var invalidSenderOrTime = 0
    var conflict = 0
    var unknownPackedInfo = 0
    var unsupportedType = 0
}

struct CopyArtifact: Codable, Equatable {
    let relativeName: String
    let targetPath: String
    let copyPath: String
    let sha256: String
    let size: UInt64
    let encrypted: Bool
    let pageCount: UInt32
}

struct RestorePlan: Codable, Equatable {
    let version: Int
    let stage: String
    let planId: String
    let createdAt: String
    let sample: Bool
    let sourceRoot: String
    let targetRoot: String
    let targetMessageDir: String
    let affectedShard: String
    let targetEncrypted: Bool
    let upToDate: Bool
    let verified: Bool
    let independentDecryptionVerified: Bool
    let planPath: String
    let copyDir: String
    let counts: RestoreCounts
    let reviewSummary: ReviewBreakdown
    let copiedColumns: [String]
    let targetFingerprints: [FileFingerprint]
    let artifacts: [CopyArtifact]
}

// MARK: - Helpers

func defaultAppSupportRoot() -> URL {
    files.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/WeChatChatRecovery", isDirectory: true)
}

func isoTimestampNow() -> String {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return f.string(from: Date())
}

func compactTimestampNow() -> String {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.timeZone = TimeZone(secondsFromGMT: 0)
    f.dateFormat = "yyyyMMdd-HHmmss"
    return f.string(from: Date())
}

private struct TableColumnInfo {
    let name: String
    let notNull: Bool
    let hasDefault: Bool
    let primaryKey: Bool
}

private func loadTableColumns(_ db: DB, table: String) throws -> [TableColumnInfo] {
    var cols: [TableColumnInfo] = []
    try db.rows("PRAGMA table_info(\"\(table)\")") { stmt in
        let name = dbText(stmt, 1)
        let notNull = sqlite3_column_int(stmt, 3) != 0
        let hasDefault = sqlite3_column_type(stmt, 4) != SQLITE_NULL
        let pk = sqlite3_column_int(stmt, 5) != 0
        cols.append(TableColumnInfo(name: name, notNull: notNull, hasDefault: hasDefault, primaryKey: pk))
    }
    return cols
}

private func loadName2IdMap(_ db: DB) throws -> (idToUser: [Int64: String], userToIds: [String: [Int64]]) {
    var idToUser: [Int64: String] = [:]
    var userToIds: [String: [Int64]] = [:]
    try db.rows("SELECT rowid, user_name FROM Name2Id") { stmt in
        let rowId = sqlite3_column_int64(stmt, 0)
        let user = dbText(stmt, 1)
        idToUser[rowId] = user
        userToIds[user, default: []].append(rowId)
    }
    return (idToUser, userToIds)
}

private func resolveParticipants(_ source: Account, _ target: Account, pair: Pair) throws -> Set<String> {
    if !pair.manual {
        guard let a = source.owner, let b = target.owner else {
            throw Issue("无法确定账号归属，已中止生成恢复副本。")
        }
        if a != b {
            return Set([a, b])
        } else {
            guard a != pair.source else { throw Issue("对话双方账号相同，无法补回。") }
            return Set([a, pair.source])
        }
    }
    // Manual pair
    if pair.source != pair.target {
        return Set([pair.source, pair.target])
    }
    if let knownOwner = source.owner ?? target.owner, knownOwner != pair.source {
        return Set([knownOwner, pair.source])
    }
    // Fallback: inspect unique non-peer sender from shared verified text records
    let srcRecords = try messages(source, peer: pair.source)
    let others = Set(srcRecords.filter { $0.kind == 1 && !$0.sender.isEmpty && $0.sender != pair.source }.map(\.sender))
    guard others.count == 1, let inferred = others.first else {
        throw Issue("手动配对下无法唯一确定对话双方账号，已中止生成恢复副本。")
    }
    return Set([inferred, pair.source])
}

private struct SourceMessageRow {
    let shardIndex: Int
    let localId: Int64
    let serverId: Int64
    let createTime: Int64
    let localType: Int64
    let sourceSenderRowId: Int64
    let senderUser: String
    let valuesByColumn: [String: SQLiteValue]
}

private struct TargetMessageSummary {
    let shardIndex: Int
    let localId: Int64
    let serverId: Int64
    let createTime: Int64
    let localType: Int64
    let senderUser: String
    let valuesByColumn: [String: SQLiteValue]
}

private struct DatabaseBaseline {
    let schemaSQL: [String]
    let targetRowsByLocalId: [Int64: [SQLiteValue]]
    let maxLocalId: Int64
    let sequenceBefore: Int64?
    let nonTargetTableDigests: [String: String]
}

private func captureBaseline(dbURL: URL, targetTable: String, targetColumns: [String]) throws -> DatabaseBaseline {
    let db = try DB(dbURL)
    try db.verify()
    let schema = try db.strings("SELECT type || '|' || name || '|' || COALESCE(tbl_name,'') || '|' || COALESCE(sql,'') FROM sqlite_schema ORDER BY type, name")
    let colList = targetColumns.map { "\"\($0)\"" }.joined(separator: ",")
    var targetRows: [Int64: [SQLiteValue]] = [:]
    var maxId: Int64 = 0
    try db.rows("SELECT \(colList) FROM \"\(targetTable)\" ORDER BY local_id ASC") { stmt in
        var row: [SQLiteValue] = []
        row.reserveCapacity(targetColumns.count)
        for i in 0..<targetColumns.count {
            row.append(SQLiteValue.read(from: stmt, column: Int32(i)))
        }
        let lid = row[0].int64Value ?? 0
        if lid > maxId { maxId = lid }
        targetRows[lid] = row
    }
    var seqVal: Int64? = nil
    let tables = try db.strings("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
    if tables.contains("sqlite_sequence") {
        try db.rows("SELECT seq FROM sqlite_sequence WHERE LOWER(name)=LOWER(?)", parameter: targetTable) { stmt in
            if sqlite3_column_type(stmt, 0) == SQLITE_INTEGER {
                seqVal = sqlite3_column_int64(stmt, 0)
            }
        }
    }
    var nonTargetDigests: [String: String] = [:]
    for table in tables {
        if table.lowercased() == targetTable.lowercased() || table == "sqlite_sequence" { continue }
        let cols = try loadTableColumns(db, table: table)
        guard !cols.isEmpty else { continue }
        let selectCols = cols.map { "\"\($0.name)\"" }.joined(separator: ",")
        var hasher = SHA256()
        var rowCount: UInt64 = 0
        try db.rows("SELECT \(selectCols) FROM \"\(table)\" ORDER BY rowid ASC") { stmt in
            rowCount += 1
            for i in 0..<cols.count {
                SQLiteValue.read(from: stmt, column: Int32(i)).hashInto(&hasher)
            }
        }
        var countLE = rowCount.littleEndian
        withUnsafeBytes(of: &countLE) { hasher.update(bufferPointer: $0) }
        nonTargetDigests[table] = hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
    return DatabaseBaseline(
        schemaSQL: schema,
        targetRowsByLocalId: targetRows,
        maxLocalId: maxId,
        sequenceBefore: seqVal,
        nonTargetTableDigests: nonTargetDigests
    )
}

private func verifyModifiedDatabase(
    dbURL: URL,
    targetTable: String,
    targetColumns: [String],
    baseline: DatabaseBaseline,
    expectedInsertedServerIds: [Int64]
) throws {
    let after = try captureBaseline(dbURL: dbURL, targetTable: targetTable, targetColumns: targetColumns)
    guard after.schemaSQL == baseline.schemaSQL else {
        throw Issue("写回验证失败：数据库表结构定义发生变化。")
    }
    guard after.nonTargetTableDigests == baseline.nonTargetTableDigests else {
        throw Issue("写回验证失败：非目标表内容发生意外变化。")
    }
    guard after.targetRowsByLocalId.count == baseline.targetRowsByLocalId.count + expectedInsertedServerIds.count else {
        throw Issue("写回验证失败：目标会话表记录总数与预期不符。")
    }
    // Verify every single original row is untouched byte-for-byte.
    for (origId, origRow) in baseline.targetRowsByLocalId {
        guard let currentRow = after.targetRowsByLocalId[origId], currentRow == origRow else {
            throw Issue("写回验证失败：原有目标消息被意外改动。")
        }
    }
    // Verify newly inserted rows have strictly larger local_id and match all expected server_ids.
    let minAllowedNewId = max(baseline.maxLocalId, baseline.sequenceBefore ?? 0)
    guard let serverIdColIdx = targetColumns.firstIndex(of: "server_id") else {
        throw Issue("写回验证失败：缺少 server_id 列。")
    }
    var insertedServerIds: [Int64] = []
    for (lid, row) in after.targetRowsByLocalId where baseline.targetRowsByLocalId[lid] == nil {
        guard lid > minAllowedNewId else {
            throw Issue("写回验证失败：新消息的 local_id 未严格大于原已用编号。")
        }
        guard let sid = row[serverIdColIdx].int64Value else {
            throw Issue("写回验证失败：新消息缺少有效 server_id。")
        }
        insertedServerIds.append(sid)
    }
    guard Set(insertedServerIds) == Set(expectedInsertedServerIds),
          insertedServerIds.count == expectedInsertedServerIds.count else {
        throw Issue("写回验证失败：新增消息的 server_id 集合与预期不一致。")
    }
}

private func filesByteEqual(_ a: URL, _ b: URL) throws -> Bool {
    let fa = try FileHandle(forReadingFrom: a)
    defer { try? fa.close() }
    let fb = try FileHandle(forReadingFrom: b)
    defer { try? fb.close() }
    let sa = try fa.seekToEnd()
    let sb = try fb.seekToEnd()
    guard sa == sb else { return false }
    try fa.seek(toOffset: 0)
    try fb.seek(toOffset: 0)
    while true {
        let ca = try fa.read(upToCount: 65536) ?? Data()
        let cb = try fb.read(upToCount: 65536) ?? Data()
        if ca != cb { return false }
        if ca.isEmpty { return true }
    }
}

private func isInsideDemoBundle(_ url: URL) -> Bool {
    guard let demo = Bundle.main.resourceURL?.appendingPathComponent("Demo").standardizedFileURL.resolvingSymlinksInPath().path else {
        return false
    }
    let resolved = url.standardizedFileURL.resolvingSymlinksInPath().path
    return resolved == demo || resolved.hasPrefix(demo + "/")
}

// MARK: - Main Offline Copy Builder

func buildRestoreCopy(
    source: Account,
    target: Account,
    pair: Pair,
    targetKeys: Keys,
    outputDirectory: URL?
) throws -> RestorePlan {
    guard source.location.id != target.location.id else {
        throw Issue("来源和目标选中了同一份资料。")
    }
    // Verify manual pair consistency first.
    let srcBasic = try messages(source, peer: pair.source)
    let dstBasic = try messages(target, peer: pair.target)
    try verifyManualPair(source, target, pair: pair, sourceRecords: srcBasic, targetRecords: dstBasic)

    // Snapshot target message directory before touching anything.
    let fingerprintsBefore = try snapshotTargetMessageDir(target.location.messageDir)
    guard !fingerprintsBefore.isEmpty else {
        throw Issue("目标消息目录为空，无法生成恢复副本。")
    }

    // Verify source and target chats exist.
    guard let sourceChat = source.chats[pair.source], !sourceChat.shards.isEmpty else {
        throw Issue("来源账号中找不到对应的会话表。")
    }
    guard let targetChat = target.chats[pair.target], !targetChat.shards.isEmpty else {
        throw Issue("目标账号中不存在对应会话表（\(tableFor(pair.target))），当前版本不支持新建会话表。", code: "target_table_missing")
    }

    // Target shards are sorted numerically by Location.shards; append into the latest shard holding this chat.
    let targetShardIndex = targetChat.shards.last!
    let targetShardOriginalURL = target.location.shards[targetShardIndex]
    let affectedShardName = targetShardOriginalURL.lastPathComponent

    // Resolve exact two participants.
    let participants = try resolveParticipants(source, target, pair: pair)
    guard participants.count == 2 else {
        throw Issue("无法唯一确定对话双方账号，已中止生成恢复副本。")
    }

    // Prepare a dedicated private WorkCopy for the target affected shard (WAL merged + decrypted if encrypted).
    let workCopy = try WorkCopy()
    let preparedAffected = try workCopy.prepareDetailed([targetShardOriginalURL], keys: targetKeys)[0]

    // Verify target affected shard integrity, table presence, ZERO triggers, and unique Name2Id mappings.
    let affectedDB = try DB(preparedAffected.readableURL)
    try affectedDB.verify()

    // Check triggers across all target shards containing this chat (and especially the affected shard).
    for shardIdx in targetChat.shards {
        let checkDB = try DB(target.dbs[shardIdx])
        let triggers = try checkDB.strings("SELECT name FROM sqlite_schema WHERE type='trigger'")
        if !triggers.isEmpty {
            throw Issue("目标消息库「\(target.location.shards[shardIdx].lastPathComponent)」存在数据库触发器，为避免未知副作用已中止生成恢复副本。", code: "target_has_trigger")
        }
    }
    let affectedTriggers = try affectedDB.strings("SELECT name FROM sqlite_schema WHERE type='trigger'")
    if !affectedTriggers.isEmpty {
        throw Issue("目标消息库「\(affectedShardName)」存在数据库触发器，为避免未知副作用已中止生成恢复副本。", code: "target_has_trigger")
    }

    let affectedTables = Set(try affectedDB.strings("SELECT name FROM sqlite_schema WHERE type='table'"))
    guard affectedTables.contains(targetChat.table) else {
        throw Issue("目标受影响分片中不存在会话表 \(targetChat.table)。", code: "target_table_missing")
    }
    guard affectedTables.contains("Name2Id") else {
        throw Issue("目标消息库缺少 Name2Id 表。")
    }

    let (_, targetUserToIds) = try loadName2IdMap(affectedDB)
    var targetUserToRowId: [String: Int64] = [:]
    for person in participants.sorted() {
        let ids = targetUserToIds[person] ?? []
        if ids.isEmpty {
            throw Issue("目标消息库的 Name2Id 中缺少参与账号的编号映射，无法安全补回。", code: "target_name2id_missing")
        }
        if ids.count > 1 {
            throw Issue("目标消息库的 Name2Id 中存在重复的账号编号映射，已中止生成恢复副本。", code: "target_name2id_duplicate")
        }
        targetUserToRowId[person] = ids[0]
    }

    // Inspect target table schema and validate required columns.
    let targetColInfos = try loadTableColumns(affectedDB, table: targetChat.table)
    let targetColNames = targetColInfos.map(\.name)
    let targetColSet = Set(targetColNames)
    for req in requiredMessageColumns {
        guard targetColSet.contains(req) else {
            throw Issue("目标会话表缺少必要字段：\(req)")
        }
    }

    // Determine common safe columns across all source shards and target affected shard.
    var commonSafeSet = targetColSet.intersection(safeMessageColumns)
    for srcIdx in sourceChat.shards {
        let srcDB = try DB(source.dbs[srcIdx])
        let srcCols = Set(try loadTableColumns(srcDB, table: sourceChat.table).map(\.name))
        commonSafeSet.formIntersection(srcCols)
    }
    for req in requiredMessageColumns {
        guard commonSafeSet.contains(req) else {
            throw Issue("来源与目标会话表缺少共有的必要字段：\(req)")
        }
    }
    let commonSafeColumns = targetColNames.filter { commonSafeSet.contains($0) }

    // Ensure target table has no unpopulated NOT NULL column without default outside commonSafeColumns.
    for info in targetColInfos where !commonSafeSet.contains(info.name) {
        if info.notNull && !info.hasDefault && !info.primaryKey {
            throw Issue("目标会话表包含未支持且非空无默认值的字段「\(info.name)」，无法安全写入。", code: "unsupported_required_column")
        }
    }

    // Load all existing target messages across ALL target shards of this chat (for global server_id dedup).
    var targetByServerId: [Int64: [TargetMessageSummary]] = [:]
    var totalTargetMessages = 0
    for shardIdx in targetChat.shards {
        let dbURL = (shardIdx == targetShardIndex) ? preparedAffected.readableURL : target.dbs[shardIdx]
        let tdb = try DB(dbURL)
        let (tIdToUser, _) = try loadName2IdMap(tdb)
        let shardCols = Set(try loadTableColumns(tdb, table: targetChat.table).map(\.name))
        let queryCols = commonSafeColumns.filter { shardCols.contains($0) }
        let selectSQL = queryCols.map { "\"\($0)\"" }.joined(separator: ",")
        try tdb.rows("SELECT \(selectSQL) FROM \"\(targetChat.table)\"") { stmt in
            var map: [String: SQLiteValue] = [:]
            for (i, col) in queryCols.enumerated() {
                map[col] = SQLiteValue.read(from: stmt, column: Int32(i))
            }
            let lid = map["local_id"]?.int64Value ?? 0
            let sid = map["server_id"]?.int64Value ?? 0
            let ctime = map["create_time"]?.int64Value ?? 0
            let ltype = map["local_type"]?.int64Value ?? 0
            let senderId = map["real_sender_id"]?.int64Value ?? 0
            let senderUser = tIdToUser[senderId] ?? ""
            targetByServerId[sid, default: []].append(
                TargetMessageSummary(
                    shardIndex: shardIdx,
                    localId: lid,
                    serverId: sid,
                    createTime: ctime,
                    localType: ltype,
                    senderUser: senderUser,
                    valuesByColumn: map
                )
            )
            totalTargetMessages += 1
        }
    }

    // Load all source messages across ALL source shards (sorted numerically), remembering each shard's Name2Id.
    var sourceNameMaps: [Int: [Int64: String]] = [:]
    var sourceRows: [SourceMessageRow] = []
    for srcIdx in sourceChat.shards {
        let sdb = try DB(source.dbs[srcIdx])
        let (sIdToUser, _) = try loadName2IdMap(sdb)
        sourceNameMaps[srcIdx] = sIdToUser
        let selectSQL = commonSafeColumns.map { "\"\($0)\"" }.joined(separator: ",")
        try sdb.rows("SELECT \(selectSQL) FROM \"\(sourceChat.table)\"") { stmt in
            var map: [String: SQLiteValue] = [:]
            for (i, col) in commonSafeColumns.enumerated() {
                map[col] = SQLiteValue.read(from: stmt, column: Int32(i))
            }
            let lid = map["local_id"]?.int64Value ?? 0
            let sid = map["server_id"]?.int64Value ?? 0
            let ctime = map["create_time"]?.int64Value ?? 0
            let ltype = map["local_type"]?.int64Value ?? 0
            let senderId = map["real_sender_id"]?.int64Value ?? 0
            let senderUser = sIdToUser[senderId] ?? ""
            sourceRows.append(
                SourceMessageRow(
                    shardIndex: srcIdx,
                    localId: lid,
                    serverId: sid,
                    createTime: ctime,
                    localType: ltype,
                    sourceSenderRowId: senderId,
                    senderUser: senderUser,
                    valuesByColumn: map
                )
            )
        }
    }

    // Sort chronologically ascending so auto-increment local_id follows message time order.
    sourceRows.sort { lhs, rhs in
        if lhs.createTime != rhs.createTime { return lhs.createTime < rhs.createTime }
        if lhs.serverId != rhs.serverId { return lhs.serverId < rhs.serverId }
        if lhs.shardIndex != rhs.shardIndex { return lhs.shardIndex < rhs.shardIndex }
        return lhs.localId < rhs.localId
    }

    let sourceSidCounts = sourceRows.reduce(into: [Int64: Int]()) { $0[$1.serverId, default: 0] += 1 }

    var counts = RestoreCounts()
    counts.sourceTotal = sourceRows.count
    counts.targetTotal = totalTargetMessages
    var reviewSummary = ReviewBreakdown()

    struct PendingInsert {
        let serverId: Int64
        let values: [SQLiteValue] // aligned with commonSafeColumns
    }
    var pendingInserts: [PendingInsert] = []
    let hasPackedInfo = commonSafeColumns.contains("packed_info_data")

    for row in sourceRows {
        let targetMatches = targetByServerId[row.serverId] ?? []
        if row.serverId <= 0 || sourceSidCounts[row.serverId] != 1 || targetMatches.count > 1 {
            counts.review += 1
            reviewSummary.invalidOrDuplicateId += 1
            continue
        }
        if row.createTime <= 0 || row.senderUser.isEmpty || !participants.contains(row.senderUser) {
            counts.review += 1
            reviewSummary.invalidSenderOrTime += 1
            continue
        }

        // If already in target, verify consistency; skip if identical, else flag conflict & NEVER overwrite.
        if let existing = targetMatches.first {
            if row.createTime != existing.createTime ||
                row.localType != existing.localType ||
                row.senderUser != existing.senderUser {
                counts.review += 1
                reviewSummary.conflict += 1
                continue
            }
            if row.localType == 1 {
                let sBytes = row.valuesByColumn["message_content"]?.rawBytes
                let tBytes = existing.valuesByColumn["message_content"]?.rawBytes
                if sBytes == nil || sBytes != tBytes {
                    counts.review += 1
                    reviewSummary.conflict += 1
                    continue
                }
            }
            if let sSort = row.valuesByColumn["sort_seq"], let tSort = existing.valuesByColumn["sort_seq"],
               sSort != .null && tSort != .null && sSort != tSort {
                counts.review += 1
                reviewSummary.conflict += 1
                continue
            }
            if hasPackedInfo,
               let sPacked = row.valuesByColumn["packed_info_data"],
               let tPacked = existing.valuesByColumn["packed_info_data"],
               sPacked != .null && tPacked != .null {
                let remapped = remapPackedInfoData(
                    sPacked,
                    expectedSourceSenderId: row.sourceSenderRowId,
                    sourceRowIdToUser: sourceNameMaps[row.shardIndex] ?? [:],
                    participants: participants,
                    targetUserToRowId: targetUserToRowId
                )
                switch remapped {
                case .unverified:
                    counts.review += 1
                    reviewSummary.unknownPackedInfo += 1
                    continue
                case .mapped(let mappedVal):
                    if mappedVal != tPacked {
                        counts.review += 1
                        reviewSummary.conflict += 1
                        continue
                    }
                }
            }
            counts.skipped += 1
            continue
        }

        // Missing in target: check supported type & non-null text.
        guard supportedRestoreMessageKinds.contains(row.localType),
              row.localType != 1 || row.valuesByColumn["message_content"]?.rawBytes != nil else {
            counts.review += 1
            reviewSummary.unsupportedType += 1
            continue
        }

        guard let targetSenderId = targetUserToRowId[row.senderUser] else {
            counts.review += 1
            reviewSummary.invalidSenderOrTime += 1
            continue
        }

        // Remap packed_info_data if present; unverified structure goes to review and is NEVER written.
        var remappedPacked: SQLiteValue = .null
        if hasPackedInfo {
            let rawPacked = row.valuesByColumn["packed_info_data"] ?? .null
            switch remapPackedInfoData(
                rawPacked,
                expectedSourceSenderId: row.sourceSenderRowId,
                sourceRowIdToUser: sourceNameMaps[row.shardIndex] ?? [:],
                participants: participants,
                targetUserToRowId: targetUserToRowId
            ) {
            case .unverified:
                counts.review += 1
                reviewSummary.unknownPackedInfo += 1
                continue
            case .mapped(let mappedVal):
                remappedPacked = mappedVal
            }
        }

        // Build row values aligned with commonSafeColumns.
        var rowValues: [SQLiteValue] = []
        rowValues.reserveCapacity(commonSafeColumns.count)
        for col in commonSafeColumns {
            switch col {
            case "local_id":
                rowValues.append(.null) // Auto-increment by SQLite
            case "real_sender_id":
                rowValues.append(.integer(targetSenderId))
            case "packed_info_data":
                rowValues.append(remappedPacked)
            default:
                rowValues.append(row.valuesByColumn[col] ?? .null)
            }
        }
        counts.missing += 1
        pendingInserts.append(PendingInsert(serverId: row.serverId, values: rowValues))
    }

    // Prepare plan output directory (0700 private directory).
    let planId = compactTimestampNow() + "-" + UUID().uuidString
    let planDir: URL
    if let outputDirectory {
        try assertNoSymlink(outputDirectory)
        planDir = outputDirectory.standardizedFileURL.resolvingSymlinksInPath()
        try ensurePrivateDirectory(planDir)
    } else {
        let plansRoot = defaultAppSupportRoot().appendingPathComponent("Plans", isDirectory: true)
        try ensurePrivateDirectory(defaultAppSupportRoot())
        try ensurePrivateDirectory(plansRoot)
        planDir = plansRoot.appendingPathComponent(planId, isDirectory: true)
        try ensurePrivateDirectory(planDir)
    }
    let planPath = planDir.appendingPathComponent("plan.json")
    let sample = isInsideDemoBundle(source.location.root) || isInsideDemoBundle(target.location.root)

    var artifacts: [CopyArtifact] = []
    var independentDecryptionVerified = false

    if !pendingInserts.isEmpty {
        // Capture pre-write baseline (original target rows + non-target tables + schema).
        let baseline = try captureBaseline(
            dbURL: preparedAffected.readableURL,
            targetTable: targetChat.table,
            targetColumns: targetColNames
        )

        // Read original plaintext header bytes to check reserve size before mutation.
        let originalPlainHeader: Data = try {
            let fh = try FileHandle(forReadingFrom: preparedAffected.readableURL)
            defer { try? fh.close() }
            guard let head = try fh.read(upToCount: supportedPageSize), head.count >= 100 else {
                throw Issue("无法读取目标数据库页头。")
            }
            return head
        }()
        let originalReserve = originalPlainHeader[20]
        if preparedAffected.encrypted {
            guard originalPlainHeader[16] == 0x10 && originalPlainHeader[17] == 0x00 &&
                  originalReserve == UInt8(supportedReserveSize) else {
                throw Issue("目标加密库页大小或预留区不符合 4096/80 规范。")
            }
        }

        // Create a dedicated mutable plaintext file inside our 0700 WorkCopy.
        let mutablePlain = workCopy.folder.appendingPathComponent("rebuilt-plain-\(UUID().uuidString).db")
        _ = try copyFileWithFsyncAndHash(from: preparedAffected.readableURL, to: mutablePlain, permissions: 0o600)
        defer { try? files.removeItem(at: mutablePlain) }

        // Open read-write, enforce DELETE journal mode, insert in one transaction, verify page settings, close.
        var rwHandle: OpaquePointer?
        guard sqlite3_open_v2(mutablePlain.path, &rwHandle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_PRIVATECACHE, nil) == SQLITE_OK,
              let db = rwHandle else {
            if let rwHandle { sqlite3_close(rwHandle) }
            throw Issue("无法以读写模式打开离线工作副本。")
        }
        var closedDB = false
        defer {
            if !closedDB { _ = sqlite3_close_v2(db) }
        }

        func execSQL(_ sql: String) throws {
            var errMsg: UnsafeMutablePointer<CChar>?
            let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
            if let errMsg { sqlite3_free(errMsg) }
            guard rc == SQLITE_OK else {
                throw Issue("离线写入执行失败（SQLite 错误码 \(rc)）。")
            }
        }

        func querySingleText(_ sql: String) throws -> String {
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                throw Issue("离线副本状态查询失败。")
            }
            defer { sqlite3_finalize(stmt) }
            guard sqlite3_step(stmt) == SQLITE_ROW else { return "" }
            return dbText(stmt, 0)
        }

        try execSQL("PRAGMA trusted_schema=OFF;")
        try execSQL("PRAGMA foreign_keys=OFF;")
        try execSQL("PRAGMA journal_mode=DELETE;")
        try execSQL("PRAGMA synchronous=FULL;")

        // Verify reserve bytes remain intact on the open connection when encrypted or originally 80.
        if preparedAffected.encrypted || originalReserve == UInt8(supportedReserveSize) {
            var reserve: Int32 = -1
            let frc = sqlite3_file_control(db, "main", 38 /* SQLITE_FCNTL_RESERVE_BYTES */, &reserve)
            guard frc == SQLITE_OK && reserve == Int32(supportedReserveSize) else {
                throw Issue("目标数据库预留区未能保持 80 字节，已中止写入。")
            }
        }

        let colList = commonSafeColumns.map { "\"\($0)\"" }.joined(separator: ",")
        let placeholders = Array(repeating: "?", count: commonSafeColumns.count).joined(separator: ",")
        let insertSQL = "INSERT INTO \"\(targetChat.table)\" (\(colList)) VALUES (\(placeholders))"

        try execSQL("BEGIN IMMEDIATE;")
        do {
            var insertStmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, insertSQL, -1, &insertStmt, nil) == SQLITE_OK, let insertStmt else {
                throw Issue("准备插入语句失败。")
            }
            defer { sqlite3_finalize(insertStmt) }

            for item in pendingInserts {
                sqlite3_reset(insertStmt)
                sqlite3_clear_bindings(insertStmt)
                for (idx, val) in item.values.enumerated() {
                    guard val.bind(to: insertStmt, index: Int32(idx + 1)) == SQLITE_OK else {
                        throw Issue("绑定消息字段失败。")
                    }
                }
                guard sqlite3_step(insertStmt) == SQLITE_DONE else {
                    throw Issue("向离线副本写入消息失败。")
                }
            }
            try execSQL("COMMIT;")
        } catch {
            try? execSQL("ROLLBACK;")
            throw error
        }

        let journalModeAfter = try querySingleText("PRAGMA journal_mode;").lowercased()
        guard journalModeAfter == "delete" else {
            throw Issue("关闭前 journal_mode 不是 DELETE（实际：\(journalModeAfter)）。")
        }
        let pageSizeAfter = try querySingleText("PRAGMA page_size;")
        guard pageSizeAfter == "\(supportedPageSize)" else {
            throw Issue("关闭前页大小不是 4096 字节（实际：\(pageSizeAfter)）。")
        }

        guard sqlite3_close_v2(db) == SQLITE_OK else {
            closedDB = true
            throw Issue("关闭离线数据库副本失败。")
        }
        closedDB = true

        // Clean up any empty sidecars left by SQLite and verify no non-empty sidecars remain.
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = URL(fileURLWithPath: mutablePlain.path + suffix)
            if let st = try Stamp(sidecar) {
                if st.size > 0 && suffix != "-shm" {
                    throw Issue("离线写入完成后仍存在未合并日志，已中止。")
                }
                try? files.removeItem(at: sidecar)
            }
        }

        // Verify plaintext header & page count / reserve bytes.
        let rebuiltSize: UInt64 = try {
            let fh = try FileHandle(forReadingFrom: mutablePlain)
            defer { try? fh.close() }
            let sz = try fh.seekToEnd()
            try fh.seek(toOffset: 0)
            guard sz >= UInt64(supportedPageSize), sz % UInt64(supportedPageSize) == 0 else {
                throw Issue("离线副本不是完整的 4096 字节页。")
            }
            guard let head = try fh.read(upToCount: supportedPageSize), head.count == supportedPageSize else {
                throw Issue("无法读取离线副本首页。")
            }
            let require80 = preparedAffected.encrypted || originalReserve == UInt8(supportedReserveSize)
            try validatePlainSQLiteHeader(head, expectedPageCount: UInt32(sz / UInt64(supportedPageSize)), requireReserve80: require80)
            if !require80 && head[20] != originalReserve {
                throw Issue("离线副本每页预留区发生意外变化。")
            }
            return sz
        }()

        // Independently verify plaintext database integrity, untouched original rows, inserted rows, untouched non-target tables.
        try verifyModifiedDatabase(
            dbURL: mutablePlain,
            targetTable: targetChat.table,
            targetColumns: targetColNames,
            baseline: baseline,
            expectedInsertedServerIds: pendingInserts.map(\.serverId)
        )

        let artifactURL = planDir.appendingPathComponent(affectedShardName)
        if files.fileExists(atPath: artifactURL.path) {
            throw Issue("输出目录已存在同名恢复副本「\(affectedShardName)」，请选择新的输出目录。")
        }

        let finalSha256: String
        let finalSize: UInt64
        let finalPages = UInt32(rebuiltSize / UInt64(supportedPageSize))

        if preparedAffected.encrypted {
            guard let key = try targetKeys.key(for: targetShardOriginalURL) else {
                throw Issue("缺少目标加密库「\(affectedShardName)」的密钥。")
            }
            let (encPages, originalSalt) = try encodeEncryptedDB(
                plainInput: mutablePlain,
                referenceEncrypted: preparedAffected.mergedCopy,
                output: artifactURL,
                key: key
            )
            guard encPages == finalPages else {
                try? files.removeItem(at: artifactURL)
                throw Issue("重加密页数与明文副本不一致。")
            }

            // Mandatory independent decryption read-back verification!
            let verifyPlain = workCopy.folder.appendingPathComponent("verify-roundtrip-\(UUID().uuidString).db")
            defer { try? files.removeItem(at: verifyPlain) }
            do {
                // Verify preserved salt in the newly encrypted output.
                let encFH = try FileHandle(forReadingFrom: artifactURL)
                let newSalt = try encFH.read(upToCount: 16) ?? Data()
                try encFH.close()
                guard newSalt == originalSalt else {
                    throw Issue("重加密后首页盐值与原加密库不一致。")
                }
                // Decode every single page independently via recovery_decode_page.
                try decodeEncryptedDB(artifactURL, output: verifyPlain, key: key, displayName: affectedShardName)

                // Byte-for-byte identity with mutablePlain!
                let plainDigest = try sha256Hex(of: mutablePlain)
                let roundtripDigest = try sha256Hex(of: verifyPlain)
                guard plainDigest == roundtripDigest, try filesByteEqual(mutablePlain, verifyPlain) else {
                    throw Issue("独立解密回读结果与明文副本未能逐字节一致。")
                }
                // Independent SQLite integrity & row-level check on round-trip decrypted file.
                try verifyModifiedDatabase(
                    dbURL: verifyPlain,
                    targetTable: targetChat.table,
                    targetColumns: targetColNames,
                    baseline: baseline,
                    expectedInsertedServerIds: pendingInserts.map(\.serverId)
                )
            } catch {
                try? files.removeItem(at: artifactURL)
                throw error
            }
            independentDecryptionVerified = true
            finalSha256 = try sha256Hex(of: artifactURL)
            finalSize = UInt64(try lstatItem(artifactURL).st_size)
        } else {
            let copied = try copyFileWithFsyncAndHash(from: mutablePlain, to: artifactURL, permissions: 0o600)
            let readBack = try sha256Hex(of: artifactURL)
            guard readBack == copied.sha256 else {
                try? files.removeItem(at: artifactURL)
                throw Issue("恢复副本落盘校验失败。")
            }
            finalSha256 = copied.sha256
            finalSize = copied.size
        }

        try fsyncDirectory(planDir)
        counts.inserted = pendingInserts.count
        artifacts.append(
            CopyArtifact(
                relativeName: affectedShardName,
                targetPath: targetShardOriginalURL.standardizedFileURL.path,
                copyPath: artifactURL.standardizedFileURL.path,
                sha256: finalSha256,
                size: finalSize,
                encrypted: preparedAffected.encrypted,
                pageCount: finalPages
            )
        )
    }

    // Re-check target message directory fingerprints after building copy to detect any concurrent drift.
    let fingerprintsAfter = try snapshotTargetMessageDir(target.location.messageDir)
    guard fingerprintsAfter == fingerprintsBefore else {
        for art in artifacts { try? files.removeItem(atPath: art.copyPath) }
        throw Issue("生成恢复副本期间目标微信资料发生了变动，已中止并清理。请退出微信后重试。", code: "target_drifted")
    }

    let plan = RestorePlan(
        version: 1,
        stage: "build_copy",
        planId: planId,
        createdAt: isoTimestampNow(),
        sample: sample,
        sourceRoot: source.location.root.standardizedFileURL.path,
        targetRoot: target.location.root.standardizedFileURL.path,
        targetMessageDir: target.location.messageDir.standardizedFileURL.path,
        affectedShard: affectedShardName,
        targetEncrypted: preparedAffected.encrypted,
        upToDate: pendingInserts.isEmpty,
        verified: true,
        independentDecryptionVerified: independentDecryptionVerified,
        planPath: planPath.standardizedFileURL.path,
        copyDir: planDir.standardizedFileURL.path,
        counts: counts,
        reviewSummary: reviewSummary,
        copiedColumns: commonSafeColumns,
        targetFingerprints: fingerprintsBefore,
        artifacts: artifacts
    )

    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    let planData = try encoder.encode(plan) + Data([10])
    try atomicWriteData(planData, to: planPath, permissions: 0o600)
    return plan
}
