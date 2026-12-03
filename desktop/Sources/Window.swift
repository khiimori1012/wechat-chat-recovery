import SwiftUI

private let spruce = Color(red: 0.10, green: 0.23, blue: 0.21)
private let pine = Color(red: 0.13, green: 0.39, blue: 0.32)
private let ink = Color(red: 0.13, green: 0.19, blue: 0.17)
private let muted = Color(red: 0.32, green: 0.38, blue: 0.35)
private let paper = Color(red: 0.97, green: 0.97, blue: 0.95)
private let line = Color(red: 0.85, green: 0.88, blue: 0.85)
private let amber = Color(red: 0.56, green: 0.34, blue: 0.11)
private let crimson = Color(red: 0.72, green: 0.17, blue: 0.16)
private let slate = Color(red: 0.25, green: 0.35, blue: 0.54)

private struct Surface: ViewModifier {
    func body(content: Content) -> some View {
        content.background(.white, in: RoundedRectangle(cornerRadius: 13))
            .overlay(RoundedRectangle(cornerRadius: 13).stroke(line, lineWidth: 1))
    }
}

struct DeskWindow: View {
    @ObservedObject var desk: Desk
    @State private var filter: Finding? = nil

    private static let dates: DateFormatter = {
        let f = DateFormatter(); f.locale = Locale(identifier: "zh_CN")
        f.dateFormat = "yyyy-MM-dd HH:mm"; return f
    }()

    var body: some View {
        HStack(spacing: 0) {
            sidebar
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if desk.activeTab == .restore {
                        restoreWorkspace
                    } else {
                        backupsWorkspace
                    }
                }
                .frame(maxWidth: 1080, alignment: .leading)
                .padding(.horizontal, 28)
                .padding(.top, 34)
                .padding(.bottom, 28)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(paper)
        }
        .foregroundColor(ink)
        .tint(pine)
        .preferredColorScheme(.light)
        .frame(minWidth: 920, minHeight: 640)
        .onChange(of: desk.pairID) { _ in filter = nil }
        .sheet(isPresented: $desk.pendingApplyConfirm) {
            applyConfirmSheet
        }
        .sheet(item: Binding(
            get: { desk.pendingRollbackItem.map { RollbackSheetItem(item: $0) } },
            set: { if $0 == nil { desk.pendingRollbackItem = nil } }
        )) { wrapper in
            rollbackConfirmSheet(wrapper.item)
        }
    }

    // MARK: - Sidebar

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10).fill(Color(red: 0.74, green: 0.88, blue: 0.75))
                    Image(systemName: "bubble.left.and.bubble.right.fill").font(.system(size: 20)).foregroundColor(spruce)
                }.frame(width: 38, height: 38)
                Text("微信聊天恢复助手").font(.system(size: 16, weight: .semibold)).lineLimit(2)
            }.padding(.bottom, 30)

            Text("资料来源").font(.caption).foregroundColor(.white.opacity(0.68)).padding(.leading, 8).padding(.bottom, 8)
            sideButton("示例体验", "square.grid.2x2", selected: desk.activeTab == .restore && desk.sample) { desk.demo() }
            sideButton("加载本机账号", "desktopcomputer", selected: false) { desk.pickFolder(local: true) }
            sideButton("打开备份文件夹", "folder", selected: false) { desk.pickFolder(local: false) }

            if !desk.sample && !desk.locations.isEmpty {
                Text("已找到 \(desk.locations.count) 份账号资料").font(.caption).foregroundColor(.white.opacity(0.72)).padding(.leading, 10).padding(.top, 10)
                Button("忘记资料位置") { desk.forget() }
                    .buttonStyle(.plain).font(.caption).foregroundColor(.white.opacity(0.82)).padding(.leading, 10).padding(.top, 6)
            }

            Text("安全回退").font(.caption).foregroundColor(.white.opacity(0.68)).padding(.leading, 8).padding(.top, 24).padding(.bottom, 8)
            sideButton(
                desk.rollbackableCount > 0 ? "历史备份回退 (\(desk.rollbackableCount))" : "历史备份回退",
                "arrow.uturn.backward.circle",
                selected: desk.activeTab == .backups
            ) {
                desk.openBackupsPanel()
            }

            Spacer()
            Rectangle().fill(.white.opacity(0.15)).frame(height: 1).padding(.bottom, 14)
            Label("正式版  \(desk.appVersion)", systemImage: "checkmark.shield").font(.system(size: 12, weight: .medium))
            Text("纯离线本机运行，不上传任何聊天与密钥。").font(.caption).foregroundColor(.white.opacity(0.70)).padding(.top, 6)
        }
        .padding(.horizontal, 17).padding(.top, 44).padding(.bottom, 22)
        .frame(width: 204)
        .frame(maxHeight: .infinity, alignment: .topLeading)
        .foregroundColor(.white)
        .background(spruce)
    }

    private func sideButton(_ text: String, _ symbol: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: symbol).frame(width: 19)
                Text(text).font(.system(size: 13, weight: selected ? .semibold : .regular)).lineLimit(1)
                Spacer()
            }
            .padding(.horizontal, 10).padding(.vertical, 9).contentShape(Rectangle())
            .background(.white.opacity(selected ? 0.14 : 0), in: RoundedRectangle(cornerRadius: 7))
        }.buttonStyle(.plain)
    }

    // MARK: - Main 4-Step Restore Workspace

    @ViewBuilder private var restoreWorkspace: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 6) {
                Text("安全恢复向导").font(.system(size: 28, weight: .bold))
                Text("先只读核对差异，再离线生成并验签恢复副本，经确认后自动备份再写回。").font(.body).foregroundColor(muted)
            }
            Spacer()
            Button { desk.save() } label: { Label("保存摘要", systemImage: "square.and.arrow.down") }
                .disabled(desk.report == nil)
        }

        stepRibbon

        // Step 1: Select accounts & chat
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                roleCard(sourceSide: true)
                Button { desk.swap() } label: {
                    Image(systemName: "arrow.left.arrow.right").font(.system(size: 15, weight: .semibold))
                        .foregroundColor(pine).frame(width: 32, height: 32).background(paper, in: Circle())
                }
                .buttonStyle(.plain).help("交换来源和目标").accessibilityLabel("交换来源和目标")
                .disabled(desk.activeLocations.count < 2 || desk.busy)
                roleCard(sourceSide: false)
            }.padding(16)
            Divider()
            HStack(spacing: 12) {
                Image(systemName: "person.2").foregroundColor(pine)
                VStack(alignment: .leading, spacing: 3) {
                    Text("第 1 步 · 核对的聊天").font(.caption).foregroundColor(muted)
                    chatPicker
                }
                Spacer()
                Button { desk.run() } label: {
                    HStack(spacing: 7) { Image(systemName: "text.magnifyingglass"); Text("核对差异") }
                        .font(.system(size: 13, weight: .semibold)).padding(.horizontal, 13).padding(.vertical, 8)
                        .foregroundColor(.white).background(pine, in: RoundedRectangle(cornerRadius: 7))
                }
                .buttonStyle(.plain).disabled(desk.pair == nil || desk.busy)
                .opacity(desk.pair == nil || desk.busy ? 0.5 : 1)
            }.padding(.horizontal, 19).padding(.vertical, 12)
        }.modifier(Surface())

        if desk.busy {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(desk.busyMessage)
            }.foregroundColor(muted)
        }

        if !desk.notice.isEmpty {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: desk.noticeIsError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                    .foregroundColor(desk.noticeIsError ? crimson : pine)
                Text(desk.notice).font(.callout).foregroundColor(desk.noticeIsError ? crimson : ink)
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background((desk.noticeIsError ? crimson : pine).opacity(0.07), in: RoundedRectangle(cornerRadius: 9))
        }

        if let report = desk.report {
            resultsHeaderAndCounts(report)
            recoveryPipelineCard(report)
            messageDetailsCard(report)
        } else if !desk.busy {
            VStack(spacing: 12) {
                Image(systemName: "text.magnifyingglass").font(.system(size: 28)).foregroundColor(pine)
                Text(desk.pair == nil ? "选好两份资料和聊天后，这里会显示核对差异与安全恢复步骤。" : "会话已选好，点「核对差异」开始第 1 步只读核对。")
                    .font(.callout).foregroundColor(muted)
            }.frame(maxWidth: .infinity).padding(28).modifier(Surface())
        }
    }

    private var stepRibbon: some View {
        let steps = [
            (1, "只读核对"),
            (2, "离线副本验签"),
            (3, "备份并写回"),
            (4, "核验与回退")
        ]
        return HStack(spacing: 8) {
            ForEach(steps, id: \.0) { num, title in
                let done = desk.currentStep > num
                let active = desk.currentStep == num
                HStack(spacing: 6) {
                    ZStack {
                        Circle()
                            .fill(done || active ? pine : line)
                            .frame(width: 22, height: 22)
                        if done {
                            Image(systemName: "checkmark").font(.system(size: 11, weight: .bold)).foregroundColor(.white)
                        } else {
                            Text("\(num)").font(.system(size: 11, weight: .bold)).foregroundColor(active ? .white : muted)
                        }
                    }
                    Text(title).font(.system(size: 12, weight: active ? .semibold : .medium))
                        .foregroundColor(active ? ink : muted)
                }
                if num < 4 {
                    Rectangle().fill(done ? pine.opacity(0.5) : line).frame(height: 1).frame(maxWidth: .infinity)
                }
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 11)
        .modifier(Surface())
    }

    private func roleCard(sourceSide: Bool) -> some View {
        let id = sourceSide ? desk.from : desk.to
        let name = desk.locationLabel(id)
        let isSet = !(sourceSide ? desk.from : desk.to).isEmpty
        let accent = sourceSide ? pine : slate
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(sourceSide ? "来源账号（提供缺失记录）" : "目标账号（接收补回记录）").font(.caption).foregroundColor(muted)
                Spacer()
                if !desk.sample && !id.isEmpty {
                    Button { desk.setKey(sourceSide: sourceSide) } label: { Label("密钥", systemImage: "key").font(.caption) }
                        .buttonStyle(.plain).foregroundColor(pine).help("选择这个账号已有的 JSON 密钥文件")
                }
            }
            HStack(spacing: 8) {
                Text(isSet ? String(name.prefix(1)) : "？").font(.system(size: 16, weight: .semibold))
                    .frame(width: 33, height: 33).foregroundColor(accent).background(accent.opacity(0.13), in: Circle())
                VStack(alignment: .leading, spacing: 2) {
                    Menu(name) {
                        ForEach(desk.locations) { loc in
                            Button(desk.locationLabel(loc.id) + " · " + loc.root.lastPathComponent) { desk.select(loc.id, sourceSide: sourceSide) }
                        }
                    }
                    .menuStyle(.borderlessButton).fixedSize().font(.system(size: 16, weight: .semibold))
                    .disabled(desk.locations.isEmpty).accessibilityLabel((sourceSide ? "来源账号 " : "目标账号 ") + name)
                    if let person = (sourceSide ? desk.source : desk.target)?.owner, person != name {
                        Text(person).font(.caption).foregroundColor(muted).lineLimit(1).truncationMode(.middle)
                    }
                }
                Spacer(minLength: 1)
            }
        }
        .padding(11).frame(maxWidth: .infinity, alignment: .leading)
        .background(accent.opacity(0.055), in: RoundedRectangle(cornerRadius: 9))
    }

    @ViewBuilder private var chatPicker: some View {
        if desk.needsManual, let a = desk.source, let b = desk.target {
            HStack {
                manualMenu(a, sourceSide: true)
                Image(systemName: "arrow.right").font(.caption)
                manualMenu(b, sourceSide: false)
            }
        } else if let a = desk.source, let b = desk.target, desk.options.count == 1, let p = desk.pair {
            Text("\(a.title)  ↔  \(a.label(p.source))" + (p.targetPresent ? "" : "  ·  目标中暂无此聊天"))
                .font(.system(size: 14, weight: .semibold)).help("来源聊天对象 \(p.source)；目标聊天对象 \(b.label(p.target))")
        } else if let a = desk.source, !desk.options.isEmpty {
            Menu(desk.pair.map { a.label($0.source) + " · " + $0.source } ?? "请选择联系人") {
                ForEach(desk.options) { p in Button(a.label(p.source) + " · " + p.source) { desk.selectPair(p.id) } }
            }.fixedSize()
        } else {
            Text("等待匹配").foregroundColor(muted)
        }
    }

    private func manualMenu(_ a: Account, sourceSide: Bool) -> some View {
        let selected = sourceSide ? desk.manualSource : desk.manualTarget
        return Menu(selected.isEmpty ? (sourceSide ? "来源联系人" : "目标联系人") : a.label(selected)) {
            ForEach(a.chats.keys.sorted(), id: \.self) { id in
                Button(a.label(id) + " · " + id) { desk.selectManual(id, sourceSide: sourceSide) }
            }
        }.fixedSize()
    }

    @ViewBuilder private func resultsHeaderAndCounts(_ r: Report) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text("第 1 步 · 核对结果").font(.system(size: 19, weight: .semibold))
            Text(desk.sample ? "虚构示例" : "真实资料")
                .font(.caption.weight(.medium))
                .foregroundColor(desk.sample ? slate : pine)
                .padding(.horizontal, 8).padding(.vertical, 3)
                .background((desk.sample ? slate : pine).opacity(0.11), in: Capsule())
            Spacer()
            Text("来源 \(r.counts.sourceTotal) 条  ·  目标 \(r.counts.targetTotal) 条").font(.caption).foregroundColor(muted)
        }
        HStack(spacing: 10) {
            countCard("待补回", r.counts.missing, "arrow.down.to.line.compact", pine)
            countCard("已有", r.counts.present, "checkmark.circle", muted)
            countCard("需核对", r.counts.review, "exclamationmark.circle", amber)
        }
    }

    // Steps 2 & 3 interactive card
    @ViewBuilder private func recoveryPipelineCard(_ r: Report) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            // Step 2 Header + Action
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("第 2 步 · 离线生成恢复副本").font(.system(size: 15, weight: .semibold))
                    Text("只在私有临时目录合并日志、补回缺失消息并逐页回读验签，绝不改动原微信文件。")
                        .font(.caption).foregroundColor(muted)
                }
                Spacer()
                Button { desk.buildCopy() } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "doc.badge.gearshape")
                        Text(desk.builtPlan == nil ? "生成恢复副本" : "重新生成副本")
                    }
                    .font(.system(size: 13, weight: .semibold))
                    .padding(.horizontal, 13).padding(.vertical, 8)
                    .foregroundColor(.white)
                    .background(pine, in: RoundedRectangle(cornerRadius: 7))
                }
                .buttonStyle(.plain)
                .disabled(desk.busy || desk.pair == nil)
                .opacity(desk.busy || desk.pair == nil ? 0.5 : 1)
            }

            if let plan = desk.builtPlan {
                Divider()
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Image(systemName: "checkmark.seal.fill").foregroundColor(pine)
                        Text(plan.upToDate
                             ? "目标中已包含全部可安全补回的记录，无需改写原文件。"
                             : "恢复副本已通过独立核验（当前仍未改动原微信文件）")
                            .font(.callout.weight(.semibold))
                    }
                    HStack(spacing: 16) {
                        metricBadge("目标分片", plan.affectedShard)
                        metricBadge("实际写入", "\(plan.counts.inserted) 条")
                        metricBadge("已存在跳过", "\(plan.counts.skipped) 条")
                        metricBadge("拦截需核对", "\(plan.counts.review) 条")
                        metricBadge("加密回读验签", plan.targetEncrypted ? (plan.independentDecryptionVerified ? "逐字节一致" : "未通过") : "明文已校验")
                    }
                }
                .padding(11)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(pine.opacity(0.06), in: RoundedRectangle(cornerRadius: 9))

                // Step 3: Four Safety Gates & Apply
                if !plan.upToDate && plan.counts.inserted > 0 {
                    Divider()
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("第 3 步 · 安全写回微信（四道防呆闸门）").font(.system(size: 15, weight: .semibold))
                                Text("写回前会自动完整备份目标库及日志，随时可在「历史备份回退」中一键复原。")
                                    .font(.caption).foregroundColor(muted)
                            }
                            Spacer()
                            Button { desk.refreshWeChatStatus() } label: {
                                Label("重新检测", systemImage: "arrow.clockwise").font(.caption)
                            }.disabled(desk.busy)
                        }

                        VStack(alignment: .leading, spacing: 6) {
                            gateRow(ok: !desk.sample && !plan.sample,
                                    okText: "闸门 1：目标为真实资料（非内置虚构示例）",
                                    failText: "闸门 1：当前为内置虚构示例，仅用于安全演练，禁止写回")
                            gateRow(ok: !desk.wechatRunning,
                                    okText: "闸门 2：已确认微信彻底退出",
                                    failText: "闸门 2：检测到微信正在运行，请先彻底退出微信（⌘Q）后再点「重新检测」")
                            gateRow(ok: desk.planTargetUnchanged,
                                    okText: "闸门 3：目标消息库及日志自生成副本后未发生任何变化",
                                    failText: "闸门 3：目标文件在生成副本后已变动，请先重新生成恢复副本")
                            gateRow(ok: true,
                                    okText: "闸门 4：将自动完整备份原微信至私有目录（权限 0700）并校验 SHA-256",
                                    failText: "")
                        }

                        HStack {
                            Spacer()
                            Button { desk.requestApply() } label: {
                                HStack(spacing: 6) {
                                    Image(systemName: "externaldrive.badge.checkmark")
                                    Text("自动备份并安全写回")
                                }
                                .font(.system(size: 13, weight: .semibold))
                                .padding(.horizontal, 14).padding(.vertical, 8)
                                .foregroundColor(.white)
                                .background(desk.canRequestApply ? pine : muted, in: RoundedRectangle(cornerRadius: 7))
                            }
                            .buttonStyle(.plain)
                            .disabled(!desk.canRequestApply)
                            .opacity(desk.canRequestApply ? 1 : 0.45)
                        }
                    }
                }
            }

            // Step 4 guidance right after apply succeeds
            if let applied = desk.applyResult, applied.applied {
                Divider()
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Image(systemName: "checkmark.circle.fill").foregroundColor(pine).font(.title3)
                        Text("写回完成！请重新打开微信，在对应聊天窗口肉眼核对时间、内容与收发方向。")
                            .font(.callout.weight(.semibold))
                    }
                    if let bId = applied.backupId {
                        Text("本次原始微信备份编号：\(bId)（关闭软件重启后仍可一键回退）")
                            .font(.caption).foregroundColor(muted).textSelection(.enabled)
                    }
                    HStack(spacing: 10) {
                        Button { desk.recheckAfterApply() } label: {
                            Label("重新核对当前微信", systemImage: "arrow.triangle.2.circlepath")
                        }.disabled(desk.busy)
                        Button { desk.openBackupsPanel() } label: {
                            Label("前往一键回退面板", systemImage: "arrow.uturn.backward.circle")
                        }.disabled(desk.busy)
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(pine.opacity(0.08), in: RoundedRectangle(cornerRadius: 9))
            }
        }
        .padding(16)
        .modifier(Surface())
    }

    private func metricBadge(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption2).foregroundColor(muted)
            Text(value).font(.caption.weight(.semibold)).foregroundColor(ink)
        }
    }

    private func gateRow(ok: Bool, okText: String, failText: String) -> some View {
        HStack(spacing: 7) {
            Image(systemName: ok ? "checkmark.circle.fill" : "xmark.octagon.fill")
                .foregroundColor(ok ? pine : crimson)
                .font(.caption)
            Text(ok ? okText : failText)
                .font(.caption)
                .foregroundColor(ok ? ink : crimson)
        }
    }

    private func messageDetailsCard(_ r: Report) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("消息明细（仅显示时间、发送人与核对状态，不显示聊天正文）").font(.system(size: 14, weight: .semibold))
                Spacer()
                Picker("筛选", selection: $filter) {
                    Text("全部").tag(nil as Finding?)
                    ForEach(Finding.allCases, id: \.self) { Text($0.rawValue).tag(Optional($0)) }
                }.labelsHidden().pickerStyle(.segmented).frame(width: 241)
            }.padding(13)
            Divider()
            let visible = r.entries.filter { filter == nil || $0.finding == filter }
            if visible.isEmpty { Text("此分类没有记录。").foregroundColor(muted).padding(16) }
            ForEach(visible) { entry in
                HStack(spacing: 12) {
                    Text(Self.dates.string(from: Date(timeIntervalSince1970: Double(entry.stamp))))
                        .font(.system(size: 12).monospacedDigit()).foregroundColor(muted).frame(width: 117, alignment: .leading)
                    Text(entry.sender.isEmpty ? "身份待核对" : entry.sender).font(.callout).lineLimit(1).frame(maxWidth: 105, alignment: .leading)
                    Text(entry.type).font(.callout).foregroundColor(muted).frame(width: 58, alignment: .leading)
                    Text(entry.detail).font(.caption).foregroundColor(muted).lineLimit(1)
                    Spacer(minLength: 4)
                    Text(entry.finding.rawValue).font(.system(size: 12, weight: .medium))
                        .foregroundColor(entry.finding == .review ? amber : entry.finding == .missing ? pine : muted)
                }.padding(.horizontal, 15).padding(.vertical, 8).help(entry.detail)
                Divider()
            }
        }.modifier(Surface())
    }

    private func countCard(_ name: String, _ value: Int, _ symbol: String, _ color: Color) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                Text(name).font(.callout).foregroundColor(muted)
                Text("\(value)").font(.system(size: 28, weight: .semibold, design: .rounded).monospacedDigit()).foregroundColor(color)
            }
            Spacer(); Image(systemName: symbol).foregroundColor(color).font(.system(size: 15))
        }.padding(.horizontal, 16).padding(.vertical, 12).frame(maxWidth: .infinity).modifier(Surface())
    }

    // MARK: - Step 4: Backups & Cross-Restart One-Click Rollback Workspace

    @ViewBuilder private var backupsWorkspace: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 6) {
                Text("历史备份与一键回退").font(.system(size: 28, weight: .bold))
                Text("每次写回微信前都会自动完整保存原库与日志。即使退出重启本软件，也可随时在这里一键还原。")
                    .font(.body).foregroundColor(muted)
            }
            Spacer()
            Button {
                desk.refreshWeChatStatus()
                desk.refreshBackups()
            } label: {
                Label("刷新状态", systemImage: "arrow.clockwise")
            }.disabled(desk.busy)
        }

        HStack(spacing: 10) {
            Image(systemName: desk.wechatRunning ? "exclamationmark.triangle.fill" : "checkmark.shield.fill")
                .foregroundColor(desk.wechatRunning ? crimson : pine)
            Text(desk.wechatRunning
                 ? "检测到微信正在运行：回退前必须先彻底退出微信（⌘Q）。"
                 : "已确认微信处于关闭状态，可随时执行安全回退。")
                .font(.callout)
                .foregroundColor(desk.wechatRunning ? crimson : ink)
            Spacer()
        }
        .padding(12)
        .modifier(Surface())

        if desk.busy {
            HStack(spacing: 8) { ProgressView().controlSize(.small); Text(desk.busyMessage) }.foregroundColor(muted)
        }

        if !desk.notice.isEmpty {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: desk.noticeIsError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                    .foregroundColor(desk.noticeIsError ? crimson : pine)
                Text(desk.notice).font(.callout).foregroundColor(desk.noticeIsError ? crimson : ink)
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background((desk.noticeIsError ? crimson : pine).opacity(0.07), in: RoundedRectangle(cornerRadius: 9))
        }

        if let rb = desk.lastRollbackResult, rb.rolledBack {
            VStack(alignment: .leading, spacing: 6) {
                Label("已完成一键回退（备份编号：\(rb.backupId)）", systemImage: "checkmark.circle.fill")
                    .font(.callout.weight(.semibold)).foregroundColor(pine)
                Text("已还原文件：\(rb.restoredFiles.joined(separator: "、"))").font(.caption).foregroundColor(muted)
                if let snap = rb.emergencySnapshotDir {
                    Text("回退前已先另存应急快照：\(snap)").font(.caption).foregroundColor(muted).textSelection(.enabled)
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(pine.opacity(0.08), in: RoundedRectangle(cornerRadius: 9))
        }

        if desk.backups.isEmpty {
            VStack(spacing: 12) {
                Image(systemName: "externaldrive").font(.system(size: 30)).foregroundColor(pine)
                Text("暂无写回备份记录").font(.headline)
                Text("当你对真实资料执行「自动备份并安全写回」后，完整原件备份与状态账本会持久保存在私有目录中。")
                    .font(.callout).foregroundColor(muted).multilineTextAlignment(.center)
            }.frame(maxWidth: .infinity).padding(36).modifier(Surface())
        } else {
            VStack(spacing: 10) {
                ForEach(desk.backups, id: \.backupId) { item in
                    backupRow(item)
                }
            }
        }
    }

    private func backupRow(_ item: BackupListItem) -> some View {
        let statusLabel: String
        let statusColor: Color
        switch item.status {
        case "applied":
            statusLabel = "可回退"
            statusColor = pine
        case "applying", "rolling_back":
            statusLabel = "上次操作中断"
            statusColor = amber
        case "rolled_back":
            statusLabel = "已回退"
            statusColor = muted
        default:
            statusLabel = item.status
            statusColor = amber
        }
        return HStack(alignment: .center, spacing: 14) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(item.backupId).font(.system(size: 13, weight: .semibold).monospacedDigit())
                    Text(statusLabel)
                        .font(.caption.weight(.medium))
                        .foregroundColor(statusColor)
                        .padding(.horizontal, 7).padding(.vertical, 2)
                        .background(statusColor.opacity(0.11), in: Capsule())
                    if item.canRollback && item.changedSinceApply {
                        Text(item.status == "applied" ? "写回后目标文件已变动" : "回退前须保存应急快照")
                            .font(.caption.weight(.semibold))
                            .foregroundColor(crimson)
                            .padding(.horizontal, 7).padding(.vertical, 2)
                            .background(crimson.opacity(0.12), in: Capsule())
                    }
                }
                Text("受影响分片：\(item.affectedShards.joined(separator: "、"))  ·  创建时间：\(item.createdAt)")
                    .font(.caption).foregroundColor(muted)
            }
            Spacer()
            Button {
                desk.requestRollback(item)
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "arrow.uturn.backward")
                    Text("一键回退")
                }
                .font(.system(size: 13, weight: .semibold))
                .padding(.horizontal, 12).padding(.vertical, 7)
                .foregroundColor(.white)
                .background((item.canRollback && !desk.wechatRunning) ? (item.changedSinceApply ? crimson : pine) : muted,
                            in: RoundedRectangle(cornerRadius: 7))
            }
            .buttonStyle(.plain)
            .disabled(!item.canRollback || desk.busy || desk.wechatRunning)
            .opacity(item.canRollback && !desk.wechatRunning && !desk.busy ? 1 : 0.45)
        }
        .padding(15)
        .modifier(Surface())
    }

    // MARK: - Confirmation Sheets

    private var applyConfirmSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.shield.fill").font(.title2).foregroundColor(pine)
                Text("确认自动备份并写回微信？").font(.title3.weight(.bold))
            }
            if let plan = desk.builtPlan {
                VStack(alignment: .leading, spacing: 8) {
                    Text("本次将对目标分片「\(plan.affectedShard)」补回 \(plan.counts.inserted) 条消息（跳过已有 \(plan.counts.skipped) 条，拦截需核对 \(plan.counts.review) 条）。")
                    Text("• 写回前会自动把原主库及配套日志完整备份到私有目录，并逐一核对 SHA-256；")
                    Text("• 若写回过程中遇到任何异常，软件会立刻自动回滚到原样；")
                    Text("• 写回完成后，即使重启软件也可以在「历史备份回退」里一键复原。")
                }.font(.callout).foregroundColor(ink)
            }
            HStack {
                Spacer()
                Button("取消") { desk.pendingApplyConfirm = false }.keyboardShortcut(.cancelAction)
                Button("确认写回") { desk.confirmApply() }.keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(24)
        .frame(width: 470)
    }

    private func rollbackConfirmSheet(_ item: BackupListItem) -> some View {
        let warning = item.status == "applied" ? "写回后目标文件已变化" : "上次操作中断，当前状态待确认"
        return VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Image(systemName: item.changedSinceApply ? "exclamationmark.triangle.fill" : "arrow.uturn.backward.circle.fill")
                    .font(.title2)
                    .foregroundColor(item.changedSinceApply ? crimson : pine)
                Text(item.changedSinceApply ? warning : "确认一键回退原微信消息库？")
                    .font(.title3.weight(.bold))
                    .foregroundColor(item.changedSinceApply ? crimson : ink)
            }
            if item.changedSinceApply {
                VStack(alignment: .leading, spacing: 8) {
                    Text("当前消息文件可能含有备份之后的新内容。")
                        .font(.callout.weight(.semibold)).foregroundColor(crimson)
                    Text("• 直接回退会把目标文件还原到写回前的状态，导致写回之后收到的新消息在当前库中被覆盖；")
                    Text("• 为防止不可逆丢失，确认后软件会先为您把当前状态完整另存一份「应急快照」到备份目录，再还原原主库与原日志。")
                }.font(.callout).foregroundColor(ink)
            } else {
                Text("将把分片「\(item.affectedShards.joined(separator: "、"))」及原始日志逐字节恢复到本次写回前的状态，并校验 SHA-256。")
                    .font(.callout).foregroundColor(ink)
            }
            HStack {
                Spacer()
                Button("取消") { desk.pendingRollbackItem = nil }.keyboardShortcut(.cancelAction)
                Button(item.changedSinceApply ? "保存应急快照并强制回退" : "确认一键回退") {
                    desk.confirmRollback(forceAfterChange: item.changedSinceApply)
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .tint(item.changedSinceApply ? crimson : pine)
            }
        }
        .padding(24)
        .frame(width: 490)
    }
}

private struct RollbackSheetItem: Identifiable {
    let item: BackupListItem
    var id: String { item.backupId }
}
