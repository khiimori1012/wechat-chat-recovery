# Python 离线核验脚本（`tools/offline/`）

本目录的 Python 脚本在**完全离线**的私有副本上运行，支持 Mac 微信 4.x（SQLCipher 4，4096 字节页 / 80 字节预留区）的单库解密、重加密与写入日志合并。

> **和桌面版应用有什么区别？**
> - **普通用户请直接使用桌面版「微信聊天恢复助手」**（见仓库根目录 [README.md](../../README.md)）：桌面版完全使用 macOS 系统自带组件，**零第三方依赖**，内置四道防呆闸门、自动备份与跨重启一键回退。
> - **本目录脚本面向开发者与技术核验**：只处理单个离线副本文件，**不会**自动查重补回聊天记录，**不会**连接或操作微信，也不负责自动备份和写回。

## 文件清单

| 脚本 | 作用 |
| --- | --- |
| `decrypt_one_db.py` | 拒绝仍附带非空写入日志的主库。逐页验证并解密独立加密副本，再检查数据库完整性，输出不含正文和密钥的结构摘要。 |
| `encrypt_one_db.py` | 将已关闭且完整性通过的普通 SQLite 离线副本按参考加密库的盐值重新加密（每页生成新随机 IV 与 HMAC-SHA512），不覆盖原文件。 |
| `verified_wal_view.py` | 验证主库、写入日志与现有索引，再把已提交的内容写入新的私有分析副本。 |
| `checked_paths.py` | 为三个工具统一核对文件和目录路径。 |
| `test_decrypt_one_db.py` | 用虚构样本验证加解密、日志核验、密钥清理、中断清理和链接拦截。 |

非空写入日志（`-wal`）须附带同次备份的配对记录。备份流程应从同一份稳定快照记录主库与日志各自的 SHA-256，保存在与这组文件相邻的 `<数据库文件名>-wal-pair.json` 中。字段为 `databaseSha256` 和 `walSha256`，值均为 64 个小写十六进制字符。该记录依赖备份流程先确认来源，事后给来源不明的两个文件重新计算校验值无法证明配对。若旧备份没有该记录，请重新取得日志已并入主库的完整备份。离线日志工具对加密页面只核对这组文件的配对及日志结构，加密页面本身仍须用单库解密工具验签。

## 环境与依赖

需要 Python 3.9+ 及 `pycryptodome`：

```sh
pip3 install -r tools/offline/requirements.txt
```

> 请安装活跃维护的 `pycryptodome`，**切勿**安装早已停止维护的旧包 `pycrypto`。

## 密钥 JSON 格式与安全要求

`decrypt_one_db.py` 与 `encrypt_one_db.py` 要求传入单条目密钥文件，并且文件权限必须收紧为仅当前用户可读写（`chmod 600`），且不能是符号链接：

```json
{
  "keys": {
    "message/message_0.db": {
      "enc_key": "这里填你已有的64位十六进制原始密钥"
    }
  }
}
```

- `keys` 中**只能有 1 条记录**，相对路径必须与输入库路径末尾匹配（不能包含 `..` 或以 `/` 开头）。
- 本项目**不提供**破解、抓包或内存注入获取密钥的功能，仅使用你本人合法持有的既有密钥。
- 输出目录权限必须为 `0700`（仅当前用户可读可写），且输出路径不能已存在（脚本使用硬链接原子发布，拒绝覆盖已有文件）。
- 路径含 `..` 或用户创建的文件、目录链接时会被拒绝。macOS 的根目录别名 `/var` 和 `/tmp` 可在指向系统标准位置时使用。

## 使用示例

主库旁如果有非空写入日志（`-wal`），直接解密会报错并且留下原件。从项目根目录调用 `verified_wal_view.py` 中的 `view(database, output)`（核对日志并生成独立副本），参数用 Python 的 `Path` 对象。把生成的独立副本传给下面的 `--db`，并让副本的路径末尾符合密钥条目。如果配对无法确认，或工具返回原路径而未生成独立副本，请重新取得日志已并入主库的完整备份。

```sh
# 1. 解密并核验没有非空写入日志的独立加密副本
python3 -B tools/offline/decrypt_one_db.py \
  --db "/私有副本目录/message/message_0.db" \
  --keys "/私有目录/single_key.json" \
  --out "/私有输出目录/decrypted_message_0.db" \
  --report "/私有输出目录/decrypt_report.json"

# 2. 将修改并关闭后的离线明文副本重新加密为新文件
python3 -B tools/offline/encrypt_one_db.py \
  --db "/私有输出目录/rebuilt_message_0.db" \
  --reference-db "/私有副本目录/message/message_0.db" \
  --keys "/私有目录/single_key.json" \
  --out "/私有输出目录/reencrypted_message_0.db" \
  --report "/私有输出目录/encrypt_report.json"
```

重加密完成后，请务必再用 `decrypt_one_db.py` 对新生成的密文文件执行一次独立解密回读，核对解密结果与明文副本逐字节一致。

## 运行人工样本自测

```sh
python3 -B tools/offline/test_decrypt_one_db.py
```

该测试仅在系统临时目录中现造人工两页数据库，不读取任何真实微信数据，结束后自动清理临时目录。
