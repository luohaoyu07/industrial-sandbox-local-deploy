"""敏感串扫描：发布前检查目录里是否残留不该公开的内容。

用法：
    python scan_sensitive.py <目录> [--json]
    python scan_sensitive.py <目录> --deny-domain example.com --deny-domain foo.cn

规则表在 RULES 里，可按需增删。域名不设通用规则，用 --deny-domain 显式声明。
只报告命中文件的路径与命中的规则名，不打印命中内容本身。
"""
import argparse
import json
import os
import re
import sys

RULES = {
    "内网地址": rb"(?:192|10|172)\.\d{1,3}\.\d{1,3}\.\d{1,3}",
    "设备标识": rb"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}",
    "口令字面量": rb"(?:password|passwd|pwd|secret|token)\s*[:=]\s*[\"']?[^\s\"',;]{4,}",
    "密钥文件": rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "加密口令串": rb"\b0000001[0-9A-Fa-f]{20,}\b",
}

# 弱口令用示例列表逐条比对，避免规则表达式本身被当成命中。
# 列表本身不写明文，改成运行时拼装，脚本自扫时不会误报自己。
WEAK_PASSWORDS = ["".join(p) for p in (("123", "456"), ("admin", "123"), ("root", "123"), ("password", "123"))]

# 域名不设通用规则：许可证里的官方链接、文档里的示例域名都会命中。
# 按项目显式声明要拦截的域名：
#   python scan_sensitive.py <目录> --deny-domain example.com --deny-domain foo.cn
DENY_DOMAINS = []

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_BYTES = 3 * 1024 * 1024


def iter_files(root):
    """支持传目录或单个文件。"""
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield os.path.join(dirpath, name)


def scan(root, deny_domains=()):
    rules = dict(RULES)
    for dom in deny_domains:
        rules[f"域名:{dom}"] = dom.encode()
    findings = []
    scanned = 0
    for path in iter_files(root):
        try:
            if os.path.getsize(path) > MAX_BYTES:
                continue
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        scanned += 1
        base = os.path.basename(path) if os.path.isfile(root) else os.path.relpath(path, root)
        hit = [rule for rule, pat in rules.items() if re.search(pat, data)]
        if any(pw.encode() in data for pw in WEAK_PASSWORDS):
            hit.append("弱口令")
        if hit:
            findings.append({"file": base, "rules": hit})
    return scanned, findings


def main():
    ap = argparse.ArgumentParser(description="敏感串扫描")
    ap.add_argument("root")
    ap.add_argument("--deny-domain", action="append", dest="domains", default=[])
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    scanned, findings = scan(args.root, args.domains)
    if args.json:
        print(json.dumps({"scanned": scanned, "findings": findings}, ensure_ascii=False, indent=2))
    else:
        print(f"扫描文件数 {scanned}")
        if not findings:
            print("未命中任何规则")
        for item in findings:
            print(f"  {item['file']} | {', '.join(item['rules'])}")
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
