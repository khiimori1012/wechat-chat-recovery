# 微信聊天恢复助手 · 桌面端与命令行手册（1.0.0）

本目录包含正式版 macOS 应用「微信聊天恢复助手」的全部源码（纯 Swift + C，零第三方动态库依赖）、虚构测试样本生成器、通用双芯片打包脚本与自动化验收测试集。

- **应用标识**：`io.github.khiimori1012.wechat-chat-recovery`
- **支持系统**：macOS 13.0+（`arm64` + `x86_64` 双芯片通用）
- **应用名称**：`微信聊天恢复助手`

---

## 一、图形界面 4 步流程说明

1. **打开体验或选择资料**：双击打开应用默认载入内置虚构示例（林青禾 ↔ 陈时予），可安全演练前两步。点击侧边栏「加载本机账号」或「打开备份文件夹」选择你的微信 4.x 资料。如消息库已加密，在对应账号卡片上点「密钥」选择你已有的 JSON 密钥文件。可清零的内存范围见 [安全与隐私说明](../SECURITY.md)。
2. **第 1 步（只读核对）**：选择或确认一对一聊天，点「核对差异」，查看“待补回 / 已有 / 需核对”统计及原因。明细只显示时间、发送人、类型与核对结论，不显示正文；点「保存摘要」导出的 JSON 也省略正文、联系人和密钥。
3. **第 2 步（离线生成恢复副本）**：点「生成恢复副本」，程序把通过配对和完整性核验的已提交写入日志合并进私有副本，再补回缺失消息。加密库重加密后会逐页独立解密验签、检查数据库完整性，并与明文逐字节比对。旧备份的非空日志缺少配对凭据时，请在微信完全退出且日志已合入主库后重新备份。凭据格式见 [离线工具说明](../tools/offline/README.md)。
4. **第 3 步（自动备份并安全写回）**：确认四道防呆闸门（非示例、微信已彻底退出、目标文件自生成副本后零变化、自动备份到私有目录 `~/Library/Application Support/WeChatChatRecovery/Backups/`）全部变绿后，经二次确认执行原子写回。完成后可重开微信核对，并点「重新核对当前微信」复查。
5. **第 4 步（跨重启一键回退）**：点击左侧「历史备份回退」随时查看历次备份账本。退出微信后可一键逐字节还原原主库及原 `-wal/-shm`；若写回后微信已有新变动，系统会弹出红字警示并在确认后先另存一份应急快照再还原。

---

## 二、命令行（CLI）调用接口

窗口底层引擎同样支持全部命令行调用，成功返回固定结构 JSON（退出码 `0`），出错时向标准错误输出 JSON 错误信息（退出码 `2`）。以下命令假设当前路径下有 `微信聊天恢复助手.app`：

```sh
BIN="./微信聊天恢复助手.app/Contents/MacOS/ChatRecovery"
```

### 1. 演示模式启动窗口
```sh
"$BIN" --demo
```
忽略已保存的本地文件夹书签，直接载入内置虚构示例启动桌面窗口。

### 2. 列出账号中的一对一聊天（`--list-chats`）
```sh
"$BIN" --list-chats "/路径/账号文件夹" [--keys "/路径/密钥.json"]
```

### 3. 只读核对差异（`--compare`）
```sh
"$BIN" --compare "/路径/来源账号" "/路径/目标账号" \
  [--peer "<来源聊天对象ID>"] \
  [--target-peer "<目标聊天对象ID>"] \
  [--source-keys "/路径/来源密钥.json"] \
  [--target-keys "/路径/目标密钥.json"]
```
- **同账号两份备份**：当来源与目标为同一微信账号时，需用 `--peer` 指定具体联系人。
- **`--target-peer` 使用条件**：仅当程序**无法自动判别**来源或目标账号主人（`owner` 为空）时才允许传入 `--target-peer` 进行手动配对；且手动配对强制要求双方所选会话中**至少存在一条编号、时间、发送人与正文全部吻合的普通文字消息**（全为非文字记录时将被拒绝以防误配）。

### 4. 离线生成恢复副本（`--build-copy`）
```sh
"$BIN" --build-copy "/路径/来源账号" "/路径/目标账号" \
  [--peer "<来源聊天对象ID>"] \
  [--target-peer "<目标聊天对象ID>"] \
  [--source-keys "/路径/来源密钥.json"] \
  [--target-keys "/路径/目标密钥.json"] \
  [--output "/路径/自定义私有输出目录"]
```
输出结构化 JSON，包含 `planId`、`planPath`、`copyDir`、`affectedShard`、`counts`（`sourceTotal`/`targetTotal`/`missing`/`inserted`/`skipped`/`review`）、`reviewSummary`、`independentDecryptionVerified` 以及写回前目标目录的纳秒级指纹清单 `targetFingerprints`。

### 5. 执行安全写回（`--apply`）
```sh
"$BIN" --apply "/路径/plan.json或副本目录" [--backup-root "/路径/自定义备份根目录"]
```
自动通过四道防呆闸门后，先完整备份原主库与日志并保存账本（`manifest.json`），再替换目标分片、清理旧日志并核对文件校验值。写回或最终保存账本失败时，确认当前文件可安全覆盖后会尝试自动回退。

### 6. 查询历史备份账本（`--list-backups`）
```sh
"$BIN" --list-backups [--backup-root "/路径/自定义备份根目录"]
```
列出全部备份记录、状态机（`applied` / `rolled_back` 等）、是否可回退，以及实时检测目标文件在写回后是否发生过新变化（`changedSinceApply`）。

### 7. 跨重启一键回退（`--rollback`）
```sh
"$BIN" --rollback "<备份编号 或 备份目录 或 manifest.json路径>" \
  [--backup-root "/路径/自定义备份根目录"] \
  [--force-after-change]
```
回退前会检查微信是否已完全退出。备份已回退过时，程序会拒绝再次回退。若写回后目标有变动，或上次写回、回退中断，程序会要求确认（`target_changed_after_apply`）。传入 `--force-after-change` 确认后，程序先保存应急快照，再逐字节还原原主库与日志。

### 密钥 JSON 文件格式
```json
{
  "keys": {
    "message/message_0.db": {
      "enc_key": "这里填你已有的64位十六进制原始密钥"
    }
  }
}
```
> 若多条相对路径同时后缀匹配同一个数据库文件，软件会明确提示“密钥规则存在冲突”，请只保留唯一一条对应规则。

---

## 三、源码编译、打包与自动化测试

### 前置条件
- macOS 13+ 与苹果命令行开发工具（`xcode-select --install`）
- Python 3（仅用标准库）
- 自动化测试额外调用 macOS 系统自带的 `/usr/lib/libsqlite3.dylib`（用于为合成测试库设置 80 字节预留区）和 `/usr/bin/openssl`（用于合成 SQLCipher 4 测试密文与独立验签）

### 默认编译打包（本地自签，产物输出到顶层 `dist/`）
```sh
python3 -B desktop/Tools/build.py
```
如需覆盖 `dist/` 中的旧构建，加 `--force`：
```sh
python3 -B desktop/Tools/build.py --force
```
打包脚本会自动完成：
1. 编译 `arm64` + `x86_64` 双架构并用 `lipo` 合并为通用二进制；
2. 校验 `lipo -archs` 为 `arm64 + x86_64`、`otool -L` 零非系统动态库依赖、`codesign --verify --strict --all-architectures` 通过；
3. 使用 macOS 标准 `ditto -c -k --sequesterRsrc --keepParent` 生成 `dist/WeChatChatRecovery-1.0.0-macOS.zip` 及对应的 `.sha256` 校验文件；
4. 自动在临时目录用 `ditto -x -k` 解压并复检签名、架构、依赖与内置 Demo 自测。

### 启用苹果开发者证书签名与公证（未来正式分发时）
当你拥有 Apple Developer ID Application 证书并已在钥匙串配置 `notarytool` 凭据档案（例如 `AC_NOTARY_PROFILE`）时，只需传入参数即可一键完成签名、公证、装订票据、`spctl` 评估、重打包与刷新 `.sha256`：

```sh
python3 -B desktop/Tools/build.py \
  --version 1.0.0 \
  --build 1 \
  --bundle-id io.github.khiimori1012.wechat-chat-recovery \
  --sign-identity "Developer ID Application: Your Name (TEAMID1234)" \
  --notarize-profile "AC_NOTARY_PROFILE" \
  --force
```

### 运行全套自动化测试
```sh
python3 -B desktop/Tests/check.py "./dist/微信聊天恢复助手.app" -v
```
测试全程使用临时目录现造的虚构数据库，不触碰本机任何真实微信数据，跑完自动清理。
