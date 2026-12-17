# -*- coding: utf-8 -*-
"""
独立解密验证：只依赖 密钥.txt + 密文文件，不依赖加密时的任何内存状态。
"""
import hashlib
import importlib.util
import re
import sys

KEY_FILE = r"D:\mimaxue\密钥.txt"
ENC_FILE = r"D:\mimaxue\公路求生，但我是隔壁无限流大佬.txt.enc"


def load_module(path):
    spec = importlib.util.spec_from_file_location("cbe", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def parse_key_file(path):
    text = open(path, encoding="utf-8").read()
    lines = text.splitlines()

    seed_hex = priv_hex = None
    pub_rows = []
    plain_sha = enc_sha = None
    section = None

    hex128 = re.compile(r"^[0-9a-fA-F]{128}$")
    hex16 = re.compile(r"^[0-9a-fA-F]{16}$")

    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        if "明文 SHA256" in s:
            plain_sha = s.split(":", 1)[1].strip()
            continue
        if "密文 SHA256" in s:
            enc_sha = s.split(":", 1)[1].strip()
            continue
        if s.startswith("【种子】"):
            section = "seed"
            continue
        if s.startswith("【私钥】"):
            section = "priv"
            continue
        if s.startswith("【公钥】"):
            section = "pub"
            continue
        if s.startswith("-") or s.startswith("=") or s.startswith("【"):
            if s.startswith("【") and not s.startswith("【种子】") and not s.startswith("【私钥】") and not s.startswith("【公钥】"):
                section = None
            continue

        if section == "seed" and hex128.match(s) and seed_hex is None:
            seed_hex = s
        elif section == "priv" and hex16.match(s) and priv_hex is None:
            priv_hex = s
        elif section == "pub" and hex128.match(s):
            pub_rows.append(bytes.fromhex(s))

    return seed_hex, priv_hex, pub_rows, plain_sha, enc_sha


def main():
    seed_hex, priv_hex, pub_rows, plain_sha, enc_sha = parse_key_file(KEY_FILE)
    print("解析到种子:", seed_hex)
    print("解析到私钥:", priv_hex)
    print("解析到公钥行数:", len(pub_rows))
    assert seed_hex and len(seed_hex) == 128, "种子不是 128 个十六进制字符"
    assert priv_hex and len(priv_hex) == 16, "私钥不是 64 bit"
    assert len(pub_rows) == 64 and all(len(r) == 64 for r in pub_rows), "公钥表应为 64x64"

    m = load_module(r"D:\mimaxue\cipherbook_encrypt.py")

    seed = bytes.fromhex(seed_hex)
    pub_raw, sk, rotors, ref = m.derive(seed)

    # 一致性校验：文件里的公钥表、私钥必须与种子重算结果完全相同
    pub_from_file = b"".join(pub_rows)
    print("公钥表与种子重算一致:", pub_from_file == pub_raw)
    print("私钥与种子重算一致:", sk.hex() == priv_hex)

    ct = open(ENC_FILE, "rb").read()
    print("密文 SHA256 与记录一致:", hashlib.sha256(ct).hexdigest() == enc_sha)

    pub_flat = m.expand_pub(pub_raw)
    pt = m.decrypt_bytes(ct, pub_flat, sk, rotors, ref)
    got = hashlib.sha256(pt).hexdigest()
    print("解密后大小:", len(pt))
    print("解密后 SHA256:", got)
    print("与记录明文 SHA256 一致:", got == plain_sha)

    head = pt[:400].decode("utf-8", "replace").replace("\n", " ")
    print("明文开头预览:", head)

    return 0 if got == plain_sha else 1


if __name__ == "__main__":
    sys.exit(main())
