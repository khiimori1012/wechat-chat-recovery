"""Create two fictional WeChat-shaped SQLite fixtures. Run it explicitly to create read-only demonstration inputs."""
from datetime import datetime, timezone
from hashlib import md5
from pathlib import Path
import sqlite3
import sys

FIRST = "demo_qinghe"
SECOND = "demo_shiyu"
FRIEND = "demo_friend"
NAMES = {FIRST: "林青禾", SECOND: "陈时予", FRIEND: "陈时予"}
START = int(datetime(2026, 2, 21, 7, 0, tzinfo=timezone.utc).timestamp())


def make_account(root, owner, peer, target):
    folder = root / (owner + "_0001") / "db_storage"
    for part in ("message", "contact"):
        (folder / part).mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(folder / "contact/contact.db") as db:
        db.execute("CREATE TABLE contact(username TEXT, nick_name TEXT, remark TEXT)")
        db.executemany("INSERT INTO contact VALUES (?, ?, '')", NAMES.items())
    with sqlite3.connect(folder / "message/message_0.db") as db:
        db.execute("CREATE TABLE Name2Id(user_name TEXT)")
        people = [owner, peer, FRIEND]
        db.executemany("INSERT INTO Name2Id VALUES (?)", [(p,) for p in people])

        def add_chat(other, rows):
            table = "Msg_" + md5(other.encode("utf-8")).hexdigest()
            db.execute(f"CREATE TABLE {table}(local_id INTEGER PRIMARY KEY, server_id INTEGER, "
                       "create_time INTEGER, local_type INTEGER, real_sender_id INTEGER, message_content BLOB)")
            db.executemany(f"INSERT INTO {table} VALUES(NULL,?,?,?,?,?)", [
                (sid, START + minute * 60, kind, people.index(sender) + 1, body)
                for sid, minute, kind, sender, body in rows
            ])

        rows = [
            (101, 1, 1, FIRST, "周末去看展吗？"), (102, 4, 1, SECOND, "好啊，周六见。"),
            (103, 8, 3, FIRST, "示例图片条目"), (104, 10, 1, SECOND, "我把地址发给你。"),
            (105, 15, 34, SECOND, "示例语音条目"), (106, 19, 1, FIRST, "收到。"),
            (107, 22, 47, FIRST, "示例表情条目"), (108, 29, 1, SECOND, "门口集合。"),
            (109, 31, 43, FIRST, "示例视频条目"), (110, 33, 1, SECOND, "下午出发。"),
            (111, 38, 50, FIRST, "示例通话"), (112, 42, 1, FIRST, "到啦。"),
        ]
        if target:
            rows = [r for r in rows if r[0] in {101,102,104,106,107,110}]
            rows = [(*r[:4], "另一个时间。") if r[0] == 110 else r for r in rows]
        add_chat(peer, rows)
        add_chat(FRIEND, [(203, 5, 1, owner, "另一段示例会话。"),
                          (204, 6, 1, FRIEND, "好的。")])


if __name__ == "__main__":
    root = Path(sys.argv[1])
    root.mkdir(parents=True, exist_ok=False)
    make_account(root, FIRST, SECOND, False)
    make_account(root, SECOND, FIRST, True)
    for account in root.iterdir():
        (account / "db_storage/message/.wechat-recovery-demo").touch(exist_ok=False)
