# 命令行核心恢复引擎

在仓库根目录执行。编译需要 macOS 13 或更新版本、Apple 命令行开发工具和 Python 3.9 或更新版本。命令本身依赖 macOS 自带库。

```sh
python3 -B cli/Tools/build.py --force
./build/wechat-chat-recovery --help
python3 -B cli/Tests/check.py ./build/wechat-chat-recovery -v
```

传入 `--universal` 可同时构建 Apple 芯片和 Intel 两种架构。构建会逐个检查架构、系统依赖和测试开关。测试所用的故障模拟仅编进测试临时目录的独立二进制。

## 六个命令

| 命令 | 输入与作用 |
| --- | --- |
| `--list-chats 账号目录 [--keys 文件]` | 列出识别出的会话及标识。输出可能含联系人名称，请保存在本机。 |
| `--compare 来源目录 目标目录` | 返回已有、待补回和需核对的消息计数。 |
| `--build-copy 来源目录 目标目录 [--output 目录]` | 生成恢复副本与方案 `plan.json`。输出用新的私有目录，每份方案对应生成时的目标文件。 |
| `--apply 方案路径 [--backup-root 目录]` | 先备份目标文件，再写回。接受 `plan.json` 或其所在目录。 |
| `--list-backups [--backup-root 目录]` | 列出备份编号、历史状态与目标变动标记。 |
| `--rollback 备份编号或账本路径 [--backup-root 目录]` | 回退到写回前。目标有新变动或账本处于中断状态时，按提示确认后可加 `--force-after-change`，程序会先留应急快照。 |

`--compare` 与 `--build-copy` 可加 `--peer` 选择来源会话标识。只有账号归属无法自动识别时，才可用 `--target-peer` 添上目标会话标识。手动配对仍需要可核对的共有文字消息。加密输入分别加 `--source-keys` 和 `--target-keys`。命令成功时把 JSON 写到标准输出。出错时退出码为 2，业务错误的 JSON 写到标准错误。

## 在可写的独立目标副本上演练

以下路径是占位文字。先退出微信，完成完整备份。把变量替换为你已有的来源、独立可写的目标副本、私有工作区以及从会话清单取出的来源会话标识。对于明文库，删去对应的密钥参数。命令行密钥 JSON 可以给多个数据库分别指定条目，库路径末尾必须唯一匹配。[密钥格式与单库验签示例](../tools/offline/README.md)

```sh
bin=./build/wechat-chat-recovery
source_dir="/私有目录/来源账号备份"
target_dir="/私有目录/目标账号副本"
source_keys="/私有目录/来源密钥.json"
target_keys="/私有目录/目标密钥.json"
work_dir="$(mktemp -d)"
"$bin" --list-chats "$source_dir" --keys "$source_keys"
"$bin" --list-chats "$target_dir" --keys "$target_keys"
peer="替换为来源会话标识"
"$bin" --compare "$source_dir" "$target_dir" --peer "$peer" \
  --source-keys "$source_keys" --target-keys "$target_keys"
"$bin" --build-copy "$source_dir" "$target_dir" --peer "$peer" \
  --source-keys "$source_keys" --target-keys "$target_keys" --output "$work_dir/plan"
```

先核对 `plan.json` 的目标路径、验证状态、插入与冲突计数。确认无误后执行：

```sh
"$bin" --apply "$work_dir/plan/plan.json" --backup-root "$work_dir/backups"
"$bin" --list-backups --backup-root "$work_dir/backups"
backup_id="替换为写回返回的 backupId"
"$bin" --rollback "$backup_id" --backup-root "$work_dir/backups"
```

这个流程会改动 `target_dir`。请保留原始备份，关闭微信后再执行写回或回退。目标目录发生变化后，应重新生成写回方案。回退前如收到变化或中断提示，先查看备份账本并确认意外变动，再决定是否带 `--force-after-change` 重试。指定过 `--backup-root` 时，列举和回退使用同一路径。省略它时使用当前用户的 `~/Library/Application Support/WeChatChatRecovery/Backups`。
