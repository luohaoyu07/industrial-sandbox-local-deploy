"""应用包签名校验：读取包内签名块与证书指纹。

用途：判断两个包是否同签名、证书指纹是否与设备上的一致。
本脚本只做解析与比对，不提供任何签名或重签能力，也不读取任何私钥。

用法：
    python verify_signature.py --hap app.hap
    python verify_signature.py --hap app.hap --expect-fingerprint <64位十六进制>

依赖：包需为带签名块的格式（v2/v3 签名块）。
"""
import argparse
import hashlib
import re
import sys
import zipfile

CERT_BEGIN = b"-----BEGIN CERTIFICATE-----"
CERT_END = b"-----END CERTIFICATE-----"


def extract_certs(data):
    """从二进制里抓出所有 PEM 证书段，返回 DER 字节列表。"""
    import base64
    certs = []
    for match in re.finditer(CERT_BEGIN + rb"(.*?)" + CERT_END, data, re.S):
        body = b"".join(match.group(1).split())
        try:
            certs.append(base64.b64decode(body + b"==="))
        except Exception:
            continue
    return certs


def fingerprints(certs):
    return [hashlib.sha256(c).hexdigest().upper() for c in certs]


def main():
    ap = argparse.ArgumentParser(description="读取包内证书指纹")
    ap.add_argument("--hap", required=True)
    ap.add_argument("--expect-fingerprint")
    args = ap.parse_args()

    try:
        with open(args.hap, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        print("读取失败：", exc)
        sys.exit(1)

    certs = extract_certs(raw)
    if not certs:
        print("未找到 PEM 证书段，可能是不带签名块的包")
        sys.exit(2)

    fps = fingerprints(certs)
    print(f"证书数量 {len(certs)}")
    for i, (der, fp) in enumerate(zip(certs, fps)):
        role = "叶子证书" if i == 0 else f"链上第 {i} 张"
        print(f"  #{i} {role} | DER {len(der)} 字节 | SHA256 {fp}")

    print("提示：指纹应取叶子证书（第 0 张）。用整个证书文件的哈希去比对会得到不同结果。")

    if args.expect_fingerprint:
        want = args.expect_fingerprint.replace(":", "").upper()
        ok = bool(fps) and want == fps[0]
        print("与期望指纹一致" if ok else "与期望指纹不一致")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
