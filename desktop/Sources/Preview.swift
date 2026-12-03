import Foundation
import SQLite3
import CryptoKit

func tableFor(_ name: String) -> String {
    let digest = Insecure.MD5.hash(data: Data(name.utf8))
    return "Msg_" + digest.map { String(format: "%02x", $0) }.joined()
}

let supportedRestoreMessageKinds: Set<Int64> = [1, 3, 34, 42, 43, 47, 48]

private func directPerson(_ id: String) -> Bool {
    !id.isEmpty && !id.contains("@") && !id.hasPrefix("gh_") &&
    !["filehelper", "weixin", "fmessage", "newsapp", "medianote", "floatbottle", "notification_messages"].contains(id)
}

struct Chat: Identifiable {
    let id: String
    let table: String
    var shards: [Int]
}

final class Account {
    let location: Location
    let copy: WorkCopy
    let preparedShards: [PreparedShard]
    let dbs: [URL]
    let chats: [String: Chat]
    let names: [String: String]
    let owner: String?
    let contactNote: String?
    var title: String { owner.flatMap { names[$0] } ?? owner ?? location.title }
    func label(_ id: String) -> String { names[id] ?? id }

    init(_ location: Location, keys: Keys) throws {
        self.location = location
        let copy = try WorkCopy()
        self.copy = copy
        let prepared = try copy.prepareDetailed(location.shards, keys: keys)
        self.preparedShards = prepared
        let shards = prepared.map(\.readableURL)
        dbs = shards
        guard try Location.shards(in: location.messageDir) == location.shards else {
            throw Issue("微信的消息文件名单发生变化。请重新加载账号。")
        }
        var identities = Set<String>()
        var tables: [String: [Int]] = [:]
        var actualTableName: [String: String] = [:]
        let opened = try shards.map(DB.init)
        for (index, db) in opened.enumerated() {
            try db.verify()
            let schema = Set(try db.strings("SELECT name FROM sqlite_schema WHERE type='table'"))
            guard schema.contains("Name2Id") else { throw Issue("这份消息库缺少账号对应表。") }
            identities.formUnion(try db.strings("SELECT user_name FROM Name2Id"))
            for t in schema where t.range(of: #"^Msg_[0-9a-fA-F]{32}$"#, options: .regularExpression) != nil {
                let lower = t.lowercased()
                tables[lower, default: []].append(index)
                if actualTableName[lower] == nil { actualTableName[lower] = t }
            }
        }
        var chats: [String: Chat] = [:]
        for person in identities where directPerson(person) {
            let table = tableFor(person)
            let lower = table.lowercased()
            if let indices = tables[lower] {
                chats[person] = Chat(id: person, table: actualTableName[lower] ?? table, shards: indices)
            }
        }
        self.chats = chats
        let raw = location.root.lastPathComponent
        let base = raw.replacingOccurrences(of: #"_[0-9a-fA-F]{4}$"#, with: "", options: .regularExpression)
        let hints = Set([raw, base]).intersection(identities)
        var evidence = Set<String>()
        // A direct conversation's table identifies its peer. Its other ordinary-message sender identifies the owner.
        for chat in chats.values.sorted(by: { $0.id < $1.id }) where !hints.contains(chat.id) {
            for i in chat.shards {
                let query = "SELECT DISTINCT n.user_name FROM \(chat.table) m JOIN Name2Id n ON n.rowid=m.real_sender_id WHERE m.local_type IN (1,3,34,43,47) AND n.user_name<>? LIMIT 2"
                let senders = try opened[i].strings(query, parameter: chat.id)
                evidence.formUnion(senders)
            }
            if evidence.count > 1 { break }
        }
        owner = evidence.count == 1 && (hints.isEmpty || hints.contains(evidence.first!)) ? evidence.first : nil
        var labels: [String: String] = [:], note: String?
        if let contact = location.contact {
            do {
                let path = try copy.prepare([contact], keys: keys)[0]
                let db = try DB(path)
                try db.verify()
                let schema = try db.strings("SELECT name FROM sqlite_schema WHERE type='table'")
                if schema.contains("contact") {
                    let columns = Set(try db.strings("SELECT name FROM pragma_table_info('contact')"))
                    if let id = ["username", "user_name"].first(where: columns.contains) {
                        let display = ["remark", "nick_name", "nickname", "alias"].filter(columns.contains)
                        if !display.isEmpty {
                            try db.rows("SELECT " + ([id] + display).joined(separator: ",") + " FROM contact") { s in
                                let name = dbText(s, 0)
                                if let nick = (1...display.count).map({ dbText(s, Int32($0)) }).first(where: { !$0.isEmpty }) {
                                    labels[name] = nick
                                }
                            }
                        }
                    }
                }
            } catch { note = "通讯录未能读取，部分联系人将显示微信里的账号标识。" }
        }
        names = labels
        contactNote = note
    }
}

struct Pair: Identifiable {
    let source: String
    let target: String
    let targetPresent: Bool
    var manual = false
    var id: String { source }
}

func pairs(_ source: Account, _ target: Account) throws -> [Pair] {
    guard source.location.id != target.location.id else { throw Issue("来源和目标选中了同一份资料。") }
    guard let a = source.owner, let b = target.owner else {
        throw Issue("现有资料不足以核实账号归属。请选择包含双方收发记录的完整一对一会话备份。")
    }
    if a != b {
        guard source.chats[b] != nil else { throw Issue("来源备份中没有找到跟目标账号的一对一聊天。") }
        return [Pair(source: b, target: a, targetPresent: target.chats[a] != nil)]
    }
    return source.chats.keys.sorted().map { Pair(source: $0, target: $0, targetPresent: target.chats[$0] != nil) }
}

struct Record {
    let sid: Int64, stamp: Int64, kind: Int64
    let sender: String
    let textHash: Data?
}

func messages(_ account: Account, peer: String) throws -> [Record] {
    guard let chat = account.chats[peer] else { return [] }
    var items: [Record] = []
    for i in chat.shards {
        let db = try DB(account.dbs[i])
        try db.rows("SELECT m.server_id,m.create_time,m.local_type,n.user_name,CASE WHEN m.local_type=1 THEN m.message_content END FROM \(chat.table) m LEFT JOIN Name2Id n ON n.rowid=m.real_sender_id") { s in
            let hash: Data?
            if sqlite3_column_type(s, 4) != SQLITE_NULL, let bytes = sqlite3_column_blob(s, 4) {
                let buffer = Data(bytesNoCopy: UnsafeMutableRawPointer(mutating: bytes),
                                  count: Int(sqlite3_column_bytes(s, 4)), deallocator: .none)
                hash = Data(SHA256.hash(data: buffer))
            } else { hash = nil }
            let id = sqlite3_column_type(s, 0) == SQLITE_INTEGER ? sqlite3_column_int64(s, 0) : 0
            items.append(Record(sid: id, stamp: sqlite3_column_int64(s, 1), kind: sqlite3_column_int64(s, 2),
                                sender: dbText(s, 3), textHash: hash))
        }
    }
    return items
}

func verifyManualPair(_ source: Account, _ target: Account, pair: Pair,
                      sourceRecords a: [Record], targetRecords b: [Record]) throws {
    guard pair.manual else { return }
    if pair.source != pair.target,
       (source.owner.map { $0 != pair.target } == true || target.owner.map { $0 != pair.source } == true) {
        throw Issue("所选联系人与已核实的账号归属不符。请重新选择。")
    }
    let hasSourceText = a.contains { $0.kind == 1 }
    let hasTargetText = b.contains { $0.kind == 1 }
    guard hasSourceText && hasTargetText else {
        throw Issue(
            "当前无法自动判别账号归属，且手选会话中缺少普通文字消息（全为非文字记录）。为防止误将不同聊天配对，手动配对必须借助双方共有的至少一条普通文字消息来确认，请补充包含文字记录的完整备份后再试。",
            code: "manual_pair_non_text_only"
        )
    }
    let aCounts = a.reduce(into: [Int64: Int]()) { $0[$1.sid, default: 0] += 1 }
    let bGroups = Dictionary(grouping: b, by: \.sid)
    let matched = a.contains { row in
        guard row.kind == 1, row.stamp > 0, !row.sender.isEmpty, row.sid > 0, aCounts[row.sid] == 1,
              let candidates = bGroups[row.sid], candidates.count == 1, let other = candidates.first,
              let text = row.textHash else { return false }
        return other.kind == row.kind && other.stamp == row.stamp && other.sender == row.sender && other.textHash == text
    }
    guard matched else {
        throw Issue("两边没有找到编号、时间、发送人和内容都吻合的文字消息，无法确认手选的两段聊天相同。", code: "manual_pair_no_shared_text")
    }
}

enum Finding: String, Codable, CaseIterable {
    case missing = "待补回", present = "已有", review = "需核对"
}
struct Entry: Identifiable {
    let id: Int
    let stamp: Int64
    let type: String, sender: String, detail: String
    let finding: Finding
}
struct Counts: Codable {
    var sourceTotal = 0, targetTotal = 0, missing = 0, present = 0, review = 0
}
struct Summary: Encodable {
    let version = 1
    let stage = "read_only_comparison"
    let sample: Bool
    let counts: Counts
    let attachmentOriginalsChecked = false
    let writtenToWeChat = false
}
struct Report {
    var counts = Counts()
    var entries: [Entry] = []
}

private let kinds: [Int64: String] = [1: "文字", 3: "图片", 34: "语音", 42: "名片", 43: "视频", 47: "表情", 48: "位置", 49: "分享或文件", 50: "通话", 10000: "系统提示"]

func compare(_ source: Account, _ target: Account, pair: Pair) throws -> Report {
    guard source.location.id != target.location.id else { throw Issue("来源和目标选中了同一份资料。") }
    let a = try messages(source, peer: pair.source), b = try messages(target, peer: pair.target)
    try verifyManualPair(source, target, pair: pair, sourceRecords: a, targetRecords: b)
    let aCounts = a.reduce(into: [Int64: Int]()) { $0[$1.sid, default: 0] += 1 }
    let bGroups = Dictionary(grouping: b, by: \.sid)
    let people = Set([source.owner ?? (pair.source == pair.target ? target.owner ?? "" : pair.target), pair.source])
    var out = Report(), displayed: [Finding: Int] = [:]
    out.counts.sourceTotal = a.count
    out.counts.targetTotal = b.count
    for item in a.sorted(by: { $0.stamp == $1.stamp ? $0.sid > $1.sid : $0.stamp > $1.stamp }) {
        let matches = bGroups[item.sid] ?? []
        let f: Finding, reason: String
        if item.sid <= 0 || aCounts[item.sid] != 1 || matches.count > 1 {
            (f, reason) = (.review, "消息编号缺失或重复")
        } else if item.stamp <= 0 || item.sender.isEmpty || !people.contains(item.sender) {
            (f, reason) = (.review, "时间或发送人需要核实")
        } else if let match = matches.first {
            if item.stamp != match.stamp || item.kind != match.kind || item.sender != match.sender {
                (f, reason) = (.review, "相同编号的时间、类型或发送人不同")
            } else if item.kind == 1 && (item.textHash == nil || item.textHash != match.textHash) {
                (f, reason) = (.review, "文字内容未能对应")
            } else {
                (f, reason) = (.present, item.kind == 1 ? "编号、时间、发送人和文字一致" : "编号、时间、发送人和类型一致")
            }
        } else if supportedRestoreMessageKinds.contains(item.kind), item.kind != 1 || item.textHash != nil {
            (f, reason) = (.missing, item.kind == 1 ? "目标中没有相同编号" : "目标中没有相同编号，附件原件待核实")
        } else {
            (f, reason) = (.review, "该类记录需单独核对，编号可能因账号而异")
        }
        switch f {
        case .missing: out.counts.missing += 1
        case .present: out.counts.present += 1
        case .review: out.counts.review += 1
        }
        if displayed[f, default: 0] < 100 {
            out.entries.append(Entry(id: out.entries.count, stamp: item.stamp, type: kinds[item.kind] ?? "其他消息",
                                     sender: source.label(item.sender), detail: reason, finding: f))
            displayed[f, default: 0] += 1
        }
    }
    return out
}
