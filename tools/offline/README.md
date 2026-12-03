# Python 离线核验脚本（`tools/offline/`）

本目录的 Python 脚本在**完全离线**的私有副本上运行，支持 Mac 微信 4.x（SQLCipher 4，4096 字节页 / 80 字节预留区）的单库解密、重加密与写入日志合并。

跨账号比对、补回消息、写回和回退请使用 [Swift/C 命令行](../../cli/README.md)。Python 脚本各自处理一份离线数据库。

## 文件清单

| 脚本 | 作用 |
| --- | --- |
| `decrypt_one_db.py` | 拒绝仍附带非空写入日志的主库。逐页验证并解密独立加密副本，再检查数据库完整性，输出不含正文和密钥的结构摘要。 |
| `encrypt_one_db.py` | 将已关闭且完整性通过的普通 SQLite 离线副本按参考加密库的盐值重新加密（每页生成新随机 IV 与 HMAC-SHA512），不覆盖原文件。 |
| `verified_wal_view.py` | 校验日志和现有索引，生成独立私有分析副本。加密副本随后仍需逐页验签。 |
| `verify_one_key.py` | 用已有密钥核验加密库的第一页，仅输出核验报告。 |
| `capture_one_key.py` | （可选，仅 Apple Silicon + LLDB）启动用户显式指定的单个本地可执行副本，在 `CCKeyDerivationPBKDF` 处仅捕获匹配单个加密库盐值并通过首页 HMAC 验签的原始密钥，写入 `0600` 私有文件；绝不复制或重签应用、不关 SIP、不附加任意进程、不打印明文密钥。 |
| `checked_paths.py` | 统一核对文件和目录路径。 |
| `test_verify_one_key.py` | 用虚构样本测试单库验签、权限、防覆盖和拒绝链接。 |
| `test_capture_one_key.py` | 用虚构样本测试单库取参脚本的首页验签、单加密样本限制、私有权限与拒绝覆盖/链接（不依赖 LLDB 或真实微信）。 |
| `test_decrypt_one_db.py` | 用虚构样本验证加解密、日志核验、密钥清理、中断清理和链接拦截。 |

请使用同次备份的主库和写入日志（`-wal`）。若备份附带 `<数据库文件名>-wal-pair.json`，工具会核对两份文件的 SHA-256。该文件可选，`databaseSha256` 和 `walSha256` 均为 64 个小写十六进制字符，应在取得同一份稳定备份时记录。明文数据库没有配对记录时，日志校验和及数据库结构检查无法单独证明两个文件来自同一次备份。加密分析副本必须再用单库解密工具逐页验签并检查数据库完整性。

SQLite 把已提交日志写入主库后，可以复用旧日志文件。工具发现日志页的轮次标记不一致时，会核对本轮校验值与索引（`-shm`）记录的最后提交位置。索引能确认提交边界时，才会跳过旧尾；本轮确认为零条提交时，分析副本沿用主库。无法确认的尾部会明确报错。没有索引但内容完整有效的日志仍可处理。 [SQLite 写入日志格式](https://www.sqlite.org/fileformat2.html#walformat) · [索引文件格式](https://www.sqlite.org/walformat.html)

## 环境与依赖

需要 Python 3.9+ 及 `pycryptodome`：

```sh
pip3 install -r tools/offline/requirements.txt
```

> 请安装活跃维护的 `pycryptodome`，**切勿**安装早已停止维护的旧包 `pycrypto`。

## 密钥 JSON 格式与安全要求

单库验签、解密和重加密均要求传入单条目密钥文件，并且文件权限必须收紧为仅当前用户可读写（`chmod 600`），且不能是符号链接：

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
- 使用你本人合法持有的既有密钥。
- 输出目录权限必须为 `0700`（仅当前用户可读可写），且输出路径不能已存在（脚本使用硬链接原子发布，拒绝覆盖已有文件）。
- 路径含 `..` 或用户创建的文件、目录链接时会被拒绝。macOS 的根目录别名 `/var` 和 `/tmp` 可在指向系统标准位置时使用。

## 使用示例

先准备一个私有输出目录，并把变量换成你自己的备份与密钥路径。第一页验签是可选步骤。它只验证密钥与第一页是否匹配。即使通过，也要另做日志、其余页面及数据库完整性核对。

```sh
db="/私有副本目录/message/message_0.db"
keys="/私有目录/single_key.json"
work_dir="$(mktemp -d)"
mkdir -m 700 "$work_dir/message" "$work_dir/reencrypted"
python3 -B tools/offline/verify_one_key.py --db "$db" --keys "$keys" \
  --report "$work_dir/key-verification.json"
```

主库旁有非空写入日志（`-wal`）时，直接解密会报错。先调用 `verified_wal_view.py` 中的 `view`，用返回路径作为下一步的输入。有日志时生成新的独立副本，无日志时返回原路径。目标名及路径末尾需要与密钥条目匹配。

```sh
merged_db="$(python3 -B -c '
from pathlib import Path
import sys
from tools.offline.verified_wal_view import view
db, _ = view(Path(sys.argv[1]), Path(sys.argv[2]))
print(db)
' "$db" "$work_dir/message/message_0.db")"

python3 -B tools/offline/decrypt_one_db.py \
  --db "$merged_db" --keys "$keys" \
  --out "$work_dir/checked.db" --report "$work_dir/decrypt-report.json"
```

日志校验或页面验签失败时，请重新取得同次完整备份。若要验证重加密流程，将已关闭的明文副本作为输入，再用同一密钥和参考加密库生成新文件。自行改动副本时，必须保留 4096 字节页和 80 字节预留区。下面的命令直接使用上一步的明文副本做回读演练。

```sh
mkdir -m 700 "$work_dir/reencrypted/message"
python3 -B tools/offline/encrypt_one_db.py \
  --db "$work_dir/checked.db" --reference-db "$merged_db" --keys "$keys" \
  --out "$work_dir/reencrypted/message/message_0.db" --report "$work_dir/encrypt-report.json"

python3 -B tools/offline/decrypt_one_db.py \
  --db "$work_dir/reencrypted/message/message_0.db" --keys "$keys" \
  --out "$work_dir/readback.db" --report "$work_dir/readback-report.json"
cmp "$work_dir/checked.db" "$work_dir/readback.db"
```

## 可选：受限单库 LLDB 参数捕获（Apple Silicon）

如果你尚未导出本人合法账号的单库密钥，且已按 [原理与单库取参边界](../../docs/architecture-and-capture.md) 完成完整备份、退出原版并自行准备好经核验的临时调试副本，可用 `capture_one_key.py` 仅针对单个加密库样本捕获并通过首页 HMAC 验签后落地为 `0600` 私有 JSON。该脚本使用系统调试器 Python 模块，不需要 `pycryptodome`：

```sh
LLDB_PYTHON_DIR="$(/usr/bin/lldb -P)"
PYTHONPATH="$LLDB_PYTHON_DIR" /usr/bin/python3 -B tools/offline/capture_one_key.py \
  --exe "/私有临时目录/经核验的临时可执行副本" \
  --db-root "/私有单库样本目录（仅含1个加密.db）" \
  --out "/私有密钥目录/one-db-key.json" \
  --timeout 300
```

- 脚本**不会**复制或重签名任何应用、**不会**关闭系统完整性保护（SIP）、**不会**附加到任意运行中进程，也**不会**在标准输出打印明文密钥；
- 仅在捕获到的密钥通过该单个加密库第 1 页 HMAC-SHA512 验签时才落盘；
- 捕获结束后，请正常退出该临时副本、清理临时副本并切回原版应用，切勿把原版应用和临时副本混用。

## 运行人工样本自测

```sh
python3 -B tools/offline/test_decrypt_one_db.py
python3 -B tools/offline/test_verify_one_key.py
python3 -B tools/offline/test_capture_one_key.py
```

该测试仅在系统临时目录中现造人工两页数据库，不读取任何真实微信数据，结束后自动清理临时目录。
