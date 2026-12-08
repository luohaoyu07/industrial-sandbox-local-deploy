"""脱敏替换：把目录里的内网地址、域名、设备标识、账号替换成占位符。

用途：发布前批量脱敏。替换是就地修改，先复制到工作目录再跑。

用法：
    python redact.py <目录> --map 现场地址=<HOST_IP> --map 厂商域名=<VENDOR_CLOUD>
    python redact.py <目录> --dry-run

默认规则覆盖内网地址与设备标识；域名与账号因项目而异，用 --map 显式指定。
口令与密钥不靠替换处理，应在扫描阶段直接删除。
"""
import argparse
import os
import re
import sys

TEXT_EXT = {".md", ".txt", ".py", ".js", ".ts", ".json", ".yml", ".yaml", ".csv", ".html", ".xml"}
SKIP_DIRS = {".git", "node_modules", "__pycache__"}

DEFAULT_RULES = [
    (re.compile(r"(?:192|10|172)\.\d{1,3}\.\d{1,3}\.\d{1,3}"), "<HOST_IP>"),
    (re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}"), "<DEVICE_ID>"),
]


def build_rules(pairs):
    rules = list(DEFAULT_RULES)
    for item in pairs or []:
        if "=" not in item:
            raise SystemExit(f"--map 需要 键=值 形式，收到：{item}")
        key, value = item.split("=", 1)
        rules.append((re.compile(re.escape(key)), value))
    return rules


def main():
    ap = argparse.ArgumentParser(description="批量脱敏替换")
    ap.add_argument("root")
    ap.add_argument("--map", action="append", dest="pairs")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    rules = build_rules(args.pairs)
    changed = 0
    for dirpath, dirnames, filenames in os.walk(args.root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if os.path.splitext(name)[1].lower() not in TEXT_EXT:
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            new = text
            for pat, rep in rules:
                new = pat.sub(rep, new)
            if new != text:
                changed += 1
                if args.dry_run:
                    print("将修改：", os.path.relpath(path, args.root))
                else:
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(new)
                    print("已修改：", os.path.relpath(path, args.root))
    print(f"共 {changed} 个文件{'待修改' if args.dry_run else '已修改'}")
    sys.exit(0)


if __name__ == "__main__":
    main()
