# -*- coding: utf-8 -*-
"""
密码本加密 v7-plain —— v7 骨架，但不带压缩层

与 cipherbook_v7.py 的唯一区别：
  去掉 bz2/lzma 压缩，密文体直接就是原文，长度 = 原文件长度。
  其余结构、密钥派生、恩尼格、扩散、HMAC 全部逐行一致。

为什么值得单独跑一版：
  压缩版把中文文本里的重复片段都碾掉了，ECB 检测样本只剩个位数，
  等于最该验的地方验不到。不压缩时 450 万字节的中文原文里，重复的
  8 字节序列有数万对 —— 这才是检验「相同明文是否产生相同密文」的
  硬场景。

文件结构：
  magic "CBE7"(4) | 版本(1) | 保留(1) | 标志(2) | 掩码原长(8) | IV(32)
  = 头部 48 字节（EMBED_PUB 时再追加 4096 字节公钥表）
  密文体（纯密文，长度 = 原文件长度，末字不足 8 字节补齐后只写回实际长度）
  HMAC-SHA256(32)

加密流程（每 65536 字节一块 = 8192 个 64 bit 字）：
  每个字从公钥表取 64 bit → 混字序号得字密钥 → 该字恩尼格
  → 整块 S 盒正向扩散 → 整块 S 盒反向扩散

体积代价：密文体 = 4,529,229 字节，总 4,529,309 字节。
  比 v5（4,587,600）小 58,291 字节，因为末块不再填充到 65536 整数倍。
  比压缩版 v7（1,281,349）大 3.53 倍 —— 压缩省的那部分没有了。
"""

import hashlib
import hmac
import os
import struct
import sys

BLOCK = 65536
WORD = 8                                       # 64 bit
WORDS_PER_BLOCK = BLOCK // WORD                # 8192
MAGIC = b"CBE7"
VER = 7
IV_LEN = 32
PUB_LEN = 4096                                 # 64x64
PUBW = PUB_LEN // WORD                         # 512 个 64 bit 字
NREF = 4                                       # 密钥化反射器 4 档
HDR_BASE = 4 + 1 + 1 + 2 + 8 + IV_LEN          # 48
TAG_LEN = 32
SALT = b"cipherbook-v7"                        # 与压缩版同盐，密钥可互换
EMBED_PUB = False


# ---------------- 基础件 ----------------
def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int, hashname="sha384") -> bytes:
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashname).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashname).digest()
        okm += t
        i += 1
    return okm[:length]


def kdf_stream(ikm: bytes, salt: bytes, info: bytes, length: int, hashname="sha384") -> bytes:
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashname).digest()
    okm = b""
    for i in range((length + 47) // 48):
        okm += hmac.new(prk, info + struct.pack(">I", i), hashname).digest()
    return okm[:length]


class ByteStream:
    def __init__(self, key: bytes, tag: bytes):
        self.key, self.tag, self.ctr = key, tag, 0

    def read(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            out += hmac.new(self.key, self.tag + struct.pack(">Q", self.ctr), "sha384").digest()
            self.ctr += 1
        return out[:n]

    def randbelow(self, n: int) -> int:
        if n <= 1:
            return 0
        limit = (1 << 32) - ((1 << 32) % n)
        while True:
            v = struct.unpack(">I", self.read(4))[0]
            if v < limit:
                return v % n


def make_perm(n: int, bs: ByteStream) -> list:
    p = list(range(n))
    for i in range(n - 1, 0, -1):
        j = bs.randbelow(i + 1)
        p[i], p[j] = p[j], p[i]
    return p


def _inv_perm(p: list) -> list:
    q = [0] * len(p)
    for i, v in enumerate(p):
        q[v] = i
    return q


def make_keyed_reflector(bs: ByteStream) -> list:
    order = make_perm(256, bs)
    ref = [0] * 256
    for k in range(0, 256, 2):
        a, b = order[k], order[k + 1]
        ref[a], ref[b] = b, a
    return ref


# ---------------- 密钥派生 ----------------
def derive_secret(seed: bytes):
    master = hkdf(seed, SALT, b"master", 32)
    sbox1 = make_perm(256, ByteStream(master, b"sbox1"))
    sbox2 = make_perm(256, ByteStream(master, b"sbox2"))
    rotors = [make_perm(256, ByteStream(master, b"rotor%d" % r)) for r in range(3)]
    pos = ByteStream(master, b"pos").read(8)
    return {
        "rotors": rotors,
        "rotors_inv": [_inv_perm(p) for p in rotors],
        "refs": [make_keyed_reflector(ByteStream(master, b"reflect%d" % r))
                 for r in range(NREF)],
        "sbox1": sbox1, "sbox2": sbox2,
        "sbox1_inv": _inv_perm(sbox1), "sbox2_inv": _inv_perm(sbox2),
        "off": pos[0:3], "base": pos[3:6],
        "mac_key": hkdf(seed, SALT, b"mac-key", 32),
        "sk64": hkdf(seed, SALT, b"priv-64bit", 8),
    }


def derive_file(secret, iv: bytes):
    master = hkdf(secret["mac_key"] + secret["sk64"], iv, b"file-seed", 32)
    return {
        "mix": ByteStream(master, b"mix").read(16),
        "len_mask": hkdf(secret["mac_key"] + iv, SALT, b"len-mask", 8),
    }


def export_public_key(seed: bytes, path: str = None) -> bytes:
    """公钥表 64x64 = 4096 字节 = 512 个 64 bit 字"""
    pub = kdf_stream(seed, SALT, b"public-book", PUB_LEN)
    if path:
        lines = ["公钥表 64x64 = 4096 字节（每行 64 字节，共 512 个 64 bit 字）",
                 "SHA256: " + hashlib.sha256(pub).hexdigest(),
                 "用途: 决定每个 64 bit 字的转子起点与反射器档位", ""]
        for i in range(64):
            lines.append(pub[i * 64:(i + 1) * 64].hex())
        open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    return pub


# ---------------- 字密钥 ----------------
def word_key(pub8: bytes, k: int, S: list) -> bytes:
    v = bytearray(WORD)
    for i in range(WORD):
        v[i] = pub8[i] ^ ((k >> (8 * (i % WORD))) & 255)
    acc = 0
    for _ in range(2):
        for i in range(WORD):
            acc = S[acc ^ v[i]]
            v[i] = acc
    return bytes(v)


# ---------------- 恩尼格（8 字节一字） ----------------
def enigma_word(data: bytes, wk: bytes, secret) -> bytes:
    p0, p1, p2 = secret["rotors"]
    q0, q1, q2 = secret["rotors_inv"]
    ref = secret["refs"][wk[3] & (NREF - 1)]
    off0, off1, off2 = secret["off"]
    b0, b1, b2 = secret["base"]

    pos0 = (b0 + wk[0] + wk[4]) & 255
    pos1 = (b1 + wk[1] + wk[5]) & 255
    pos2 = (b2 + wk[2] + wk[6]) & 255

    out = bytearray(len(data))
    for i in range(len(data)):
        a0 = (pos0 + off0) & 255
        a1 = (pos1 + off1) & 255
        a2 = (pos2 + off2) & 255
        v = data[i]
        v = (p0[(v + a0) & 255] - a0) & 255
        v = (p1[(v + a1) & 255] - a1) & 255
        v = (p2[(v + a2) & 255] - a2) & 255
        v = ref[v]
        v = (q2[(v + a2) & 255] - a2) & 255
        v = (q1[(v + a1) & 255] - a1) & 255
        v = (q0[(v + a0) & 255] - a0) & 255
        out[i] = v
        pos0 += 1
        if pos0 == 256:
            pos0 = 0
            pos1 += 1
            if pos1 == 256:
                pos1 = 0
                pos2 += 1
                if pos2 == 256:
                    pos2 = 0
    return bytes(out)


# ---------------- 扩散层 ----------------
def mix_fwd(v: bytes, init: int, S: list) -> bytes:
    out = bytearray(len(v))
    acc = init
    for i in range(len(v)):
        acc = S[acc ^ v[i]]
        out[i] = acc
    return bytes(out)


def mix_fwd_inv(y: bytes, init: int, Sinv: list) -> bytes:
    out = bytearray(len(y))
    prev = init
    for i in range(len(y)):
        out[i] = Sinv[y[i]] ^ prev
        prev = y[i]
    return bytes(out)


def mix_bwd(v: bytes, S: list) -> bytes:
    n = len(v)
    out = bytearray(n)
    acc = 0
    for i in range(n - 1, -1, -1):
        acc = S[acc ^ v[i]]
        out[i] = acc
    return bytes(out)


def mix_bwd_inv(y: bytes, Sinv: list) -> bytes:
    n = len(y)
    out = bytearray(n)
    prev = 0
    for i in range(n - 1, -1, -1):
        out[i] = Sinv[y[i]] ^ prev
        prev = y[i]
    return bytes(out)


# ---------------- 单块处理 ----------------
def _blocks_transform(buf: bytes, secret, pub: bytes, block_index: int) -> bytes:
    n = len(buf)
    S1 = secret["sbox1"]
    out = bytearray(n)
    base_k = block_index * WORDS_PER_BLOCK
    for off in range(0, n, WORD):
        seg = buf[off:off + WORD]
        m = len(seg)
        if m < WORD:
            seg = seg + b"\x00" * (WORD - m)
        k = base_k + off // WORD
        pi = (k % PUBW) * WORD
        wk = word_key(pub[pi:pi + WORD], k, S1)
        enc = enigma_word(seg, wk, secret)
        out[off:off + m] = enc[:m]
    return bytes(out)


# ---------------- 文件加解密 ----------------
def encrypt_file(plain: bytes, seed: bytes, iv: bytes = None,
                 embed_pub: bool = EMBED_PUB) -> bytes:
    if iv is None:
        iv = os.urandom(IV_LEN)
    secret = derive_secret(seed)
    pub = export_public_key(seed)
    fk = derive_file(secret, iv)

    n = len(plain)
    nblocks = max(1, (n + BLOCK - 1) // BLOCK)

    C = bytearray()
    for b in range(nblocks):
        chunk = plain[b * BLOCK:(b + 1) * BLOCK]
        t = _blocks_transform(chunk, secret, pub, b)
        x = mix_fwd(t, (fk["mix"][3] + b) & 255, secret["sbox1"])
        C += mix_bwd(x, secret["sbox2"])

    flags = 1 if embed_pub else 0
    masked_len = bytes(a ^ z for a, z in
                       zip(struct.pack(">Q", n), fk["len_mask"]))
    header = MAGIC + bytes([VER, 0]) + struct.pack(">H", flags) + masked_len + iv
    if embed_pub:
        header += pub
    data = header + bytes(C)
    return data + hmac.new(secret["mac_key"], data, "sha256").digest()


def _hdr_len(blob: bytes) -> int:
    flags = struct.unpack(">H", blob[6:8])[0]
    return HDR_BASE + (PUB_LEN if flags & 1 else 0)


def decrypt_file(blob: bytes, seed: bytes) -> bytes:
    if len(blob) < HDR_BASE + TAG_LEN or blob[:4] != MAGIC:
        raise ValueError("不是 CBE7 密文文件")
    if blob[4] != VER:
        raise ValueError("版本不支持: %d" % blob[4])

    secret = derive_secret(seed)
    data, tag = blob[:-TAG_LEN], blob[-TAG_LEN:]
    if not hmac.compare_digest(
            hmac.new(secret["mac_key"], data, "sha256").digest(), tag):
        raise ValueError("HMAC 校验失败：密文被篡改或密钥错误")

    hdr = _hdr_len(blob)
    iv = blob[16:16 + IV_LEN]
    fk = derive_file(secret, iv)
    orig_len = struct.unpack(
        ">Q", bytes(a ^ z for a, z in zip(blob[8:16], fk["len_mask"])))[0]

    if struct.unpack(">H", blob[6:8])[0] & 1:
        pub = blob[HDR_BASE:HDR_BASE + PUB_LEN]
        if pub != export_public_key(seed):
            raise ValueError("公钥表与种子不一致")
    else:
        pub = export_public_key(seed)

    C = data[hdr:]
    if len(C) != orig_len:
        raise ValueError("密文体长度与头部记录不符")
    nblocks = max(1, (orig_len + BLOCK - 1) // BLOCK)

    out = bytearray()
    for b in range(nblocks):
        c = C[b * BLOCK:(b + 1) * BLOCK]
        x = mix_bwd_inv(c, secret["sbox2_inv"])
        t = mix_fwd_inv(x, (fk["mix"][3] + b) & 255, secret["sbox1_inv"])
        out += _blocks_transform(t, secret, pub, b)

    return bytes(out[:orig_len])


# ---------------- 命令行 ----------------
def main():
    src = r"D:\mimaxue\公路求生，但我是隔壁无限流大佬.txt"
    enc = r"D:\mimaxue\公路求生，但我是隔壁无限流大佬.txt.cbe7p"
    keyf = r"D:\mimaxue\私钥_v7_plain.txt"

    plain = open(src, "rb").read()
    seed = os.urandom(64)
    seed_hex = seed.hex()
    assert len(seed_hex) == 128

    blob = encrypt_file(plain, seed)
    open(enc, "wb").write(blob)

    body = len(blob) - HDR_BASE - TAG_LEN
    secret = derive_secret(seed)
    pub = export_public_key(seed)
    nword = (len(plain) + WORD - 1) // WORD

    print("=== 结构 ===")
    print("  原文     : %d 字节" % len(plain))
    print("  密文总长 : %d 字节 (相对原文 %.2f%%)" % (len(blob), len(blob) / len(plain) * 100))
    print("  头部     : %d 字节（无公钥表，EMBED_PUB=%s）" % (HDR_BASE, EMBED_PUB))
    print("  密文体   : %d 字节（= 原文长度，无压缩、无填充）" % body)
    print("  HMAC     : %d 字节" % TAG_LEN)
    print("  块数     : %d（末块 %d 字节）" % ((len(plain) + BLOCK - 1) // BLOCK,
                                              len(plain) - BLOCK * (len(plain) // BLOCK)))
    print("  总字数   : %d 个 64 bit 字（末字 %d 字节）" % (nword, len(plain) % WORD or 8))
    print("  压缩层   : 无")

    print()
    print("=== 公钥参与 ===")
    print("  公钥表 64 bit 字数 : %d" % PUBW)
    print("  取用次数           : %d（循环 %d 圈 + %d 字）"
          % (nword, nword // PUBW, nword % PUBW))

    rec = decrypt_file(blob, seed)
    print()
    print("=== 回验 ===")
    print("  解密一致 :", rec == plain)
    print("  明文 SHA256:", hashlib.sha256(plain).hexdigest())
    print("  密文 SHA256:", hashlib.sha256(blob).hexdigest())
    print("  公钥表在文件中:", pub in blob)

    lines = [
        "=" * 68,
        "密码本加密 v7-plain —— 无压缩版（纯 v7 骨架）",
        "=" * 68,
        "",
        "原文件        : " + os.path.basename(src),
        "原文件大小    : %d 字节" % len(plain),
        "压缩          : 无",
        "密文文件      : " + os.path.basename(enc),
        "密文大小      : %d 字节" % len(blob),
        "明文 SHA256   : " + hashlib.sha256(plain).hexdigest(),
        "密文 SHA256   : " + hashlib.sha256(blob).hexdigest(),
        "公钥表 SHA256 : " + hashlib.sha256(pub).hexdigest(),
        "",
        "-" * 68,
        "【主密钥种子】512 bit / 128 个十六进制字符 —— 唯一秘密，解密必需",
        "-" * 68,
        seed_hex,
        "",
        "-" * 68,
        "【64 bit 私钥】仅作标识，单独泄露不足以解密",
        "-" * 68,
        secret["sk64"].hex(),
        "",
        "-" * 68,
        "【结构说明】",
        "-" * 68,
        "48 字节头（CBE7 / 版本 / 保留 / 标志 / 掩码原长 / IV）",
        "+ 密文体（= 原文长度，无压缩、无填充）",
        "+ 32 字节 HMAC",
        "",
        "加密骨架与 cipherbook_v7.py 完全一致，只去掉了 bz2/lzma 压缩层：",
        "  · 无凯撒层（对位偏移表已整层移除）",
        "  · 数据按 64 bit 一字切分，每字从公钥表取 64 bit 驱动该字恩尼格",
        "  · 公钥只定调度（转子起点 + 4 档反射器之一），不定置换内容",
        "  · 同一盐 cipherbook-v7，与压缩版密钥通用",
        "",
        "-" * 68,
        "【解密方法】",
        "-" * 68,
        "1. 种子派生主密钥，取尾部 32 字节 HMAC 先验完整性",
        "2. 种子 + IV 解出掩码原长，并从种子重算公钥表",
        "3. 每块：反扩散 → 逐字取公钥 64 bit 混合字序号得字密钥 → 逆恩尼格",
        "4. 末块按剩余长度截取，直接得到明文（无解压步骤）",
        "-" * 68,
    ]
    open(keyf, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("  私钥文件写出:", keyf)
    return 0 if rec == plain else 1


if __name__ == "__main__":
    sys.exit(main())
