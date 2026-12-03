# 微信聊天记录离线恢复参考实现

在 macOS 上核对两份微信 4.x 一对一聊天备份，把可确认的缺失消息补进目标库副本，再按需写回和回退。Swift 与 C 命令行负责跨账号恢复，Python 工具负责单库核验。两者均在本地执行。

## 它怎样补回消息

- 每个分片的 `Name2Id` 都有自己的账号编号。程序先从来源分片查出发送人的账号，再用目标分片的账号编号填写 `real_sender_id`。对于已验证的 `packed_info_data`（打包存放的收发人等信息），同样换成目标分片的编号。
- 用 `server_id`（服务器消息编号）在目标会话的全部分片查重。编号缺失、重复或相同编号对应的记录互相矛盾时，归入“需核对”。`server_seq`（客户端记录的序号）在双方共有的受支持列中沿用来源值，其界面语义仍需核对。
- 先验证写入日志（`-wal`）与可用的索引（`-shm`），在私有副本中合并有效提交。加密库使用已有密钥逐页验签。目标库重加密后，程序另做一次解密回读、完整性检查与逐字节比较。
- 写回前检查微信已退出、目标文件与生成方案时一致、方案仍有待写记录、路径和磁盘空间满足要求。写回前自动保存原主库及日志，保留跨进程回退所需的账本。

适用范围为双方已有同一段一对一会话，并且目标库能识别双方账号。部分图片、语音、视频等类型可补回数据库记录，原附件需另行保全。微信 3.x、群聊和 iPhone 官方备份包超出支持范围。客户端内的显示效果取决于微信版本。

## 用虚构样本试跑

需要 macOS 13 或更新版本、Apple 命令行开发工具及 Python 3.9 或更新版本。从仓库根目录运行：

```sh
python3 -B cli/Tools/build.py --force
demo_dir="$(mktemp -d)"
python3 -B cli/Tools/demo.py "$demo_dir/accounts"
bin=./build/wechat-chat-recovery
source_demo="$demo_dir/accounts/demo_qinghe_0001"
target_demo="$demo_dir/accounts/demo_shiyu_0001"
"$bin" --list-chats "$source_demo"
"$bin" --compare "$source_demo" "$target_demo" --peer demo_shiyu
"$bin" --build-copy "$source_demo" "$target_demo" --peer demo_shiyu --output "$demo_dir/plan"
```

核对输出应显示 5 条待补回。演示数据带有保护标记，`--apply` 会拒绝写回。用下面的命令可以在自动生成的另一组虚构样本上完整验证写回和回退：

```sh
python3 -B cli/Tests/check.py ./build/wechat-chat-recovery -v
```

## 从备份到回退

1. 退出微信（⌘Q），另存一份完整的来源和目标账号目录，保留同次备份里的主库、`-wal`、`-shm` 等文件。先用独立的可写目标副本演练，把原备份留作兜底。
2. 加密库需要对应的密钥 JSON：已有密钥时可用 `tools/offline/verify_one_key.py` 做单库第一页验签，或合并日志后逐页解密核对；如尚未导出本人单库密钥，仓库另附受限单库 LLDB 捕获脚本 `tools/offline/capture_one_key.py`（不自动复制/重签微信、不关 SIP，详见 [离线工具手册](tools/offline/README.md) 与 [单库取参边界](docs/architecture-and-capture.md)）。
3. 用 `--list-chats` 找到会话标识。用 `--compare` 看计数，再用 `--build-copy` 生成恢复副本和 `plan.json`。核对方案的目标路径、待补回数和“需核对”数。准备实际写回时，需要以实际目标目录重新生成方案。
4. 用 `--apply` 执行写回，记录返回的 `backupId`（备份编号）。重开微信核对内容、时间与收发方向。发现异常时再次退出微信，运行 `--list-backups` 查编号，再用 `--rollback` 回退。目标有新变动时，先看命令提示和账本，确认后才使用带应急快照的回退方式。

[命令行参数与完整示例](cli/README.md) · [字段转换、加密和写回原理](docs/architecture-and-capture.md) · [安全与隐私说明](SECURITY.md)

源码按 [Apache-2.0](LICENSE) 授权使用。
