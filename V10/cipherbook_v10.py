# -*- coding: utf-8 -*-
"""
密码本加密 v10 —— 双钥匙 + 字内混合

相对 v9 的唯一改动：加了一层"字内混合"
=====================================
v9 的结构隐患：恩尼格那一层是逐字节独立置换的，
8 个字节各走各的路，改输入第 i 个字节只影响输出第 i 个字节，
层内零混淆，全靠后面的整块扩散兜底。

v10 在"恩尼格之后"插一道双向 S 盒链（M3），把 8 个字节绑在一起：
    prev = 0x5a
    for i = 0..7:  prev = S2[w[i] ^ prev];  w[i] = prev
    prev = 0x3c
    for i = 7..0:  prev = S2[w[i] ^ prev];  w[i] = prev
逆运算：先逆后向链（i=0..7），再逆前向链（i=7..0）。

实测效果：改输入 1 bit，输出 8 个字节全变（40/40 满分），
v9 只有 1 个字节变。代价：速度损失约 6%，在测量噪声内。

残块规则
========
文件长度不是 8 的倍数时，最后一个字不足 8 字节。
双向链会让输出的前几字节依赖后面被截掉的字节，往返会坏，
所以【残块不参与字内混合】——它本来就被整块扩散摊进全块了。

文件结构（与 v9 相同）
======================
  "CBEA"(4) | 版本 10(1) | 保留(1) | 标志(2) | 掩码原长(8) | IV(32) | 私钥校验(8)
  = 头部 56 字节
  密文体（长度 = 原文件长度）
  HMAC-SHA256(32)

加密链（每块 65536 字节）
=========================
  明文 -> 按 64 bit 切字 -> 取公钥 64 bit 混字序号 k 混 wk_salt
       -> 恩尼格（3 转子 + 4 档反射器，转子走 8 步）
       -> 字内混合（M3 双向 S 盒链）    <-- v10 新增
       -> 整块前向扩散 -> 整块后向扩散

与 v9 完全独立：MAGIC=CBEA、VER=10、SALT=cipherbook-v10。
旧 .cbe9 仍由 cipherbook_v9.py 解密。
"""

import hashlib
import hmac
import os
import struct
import sys

BLOCK = 65536
WORD = 8
WORDS_PER_BLOCK = BLOCK // WORD
MAGIC = b"CBEA"
VER = 10
IV_LEN = 32
PUB_LEN = 4096
PUBW = PUB_LEN // WORD
NREF = 4
CHECK_LEN = 8
HDR_BASE = 4 + 1 + 1 + 2 + 8 + IV_LEN + CHECK_LEN     # 56
TAG_LEN = 32
SALT = b"cipherbook-v10"
EMBED_PUB = False
SEED_LEN = 32                                          # 256 bit
PRIV_LEN = 16                                          # 128 bit
MIX_C1 = 0x5a
MIX_C2 = 0x3c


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
def priv_check(priv: bytes) -> bytes:
    """私钥校验位：只由 priv 决定，与种子无关，用于区分'私钥错'和'种子错'"""
    return hmac.new(priv, b"cbe10-priv-check", "sha384").digest()[:CHECK_LEN]


def derive_secret(seed: bytes, priv: bytes):
    """种子 + 私钥串联后过 HKDF，两者缺一不可"""
    if len(seed) != SEED_LEN:
        raise ValueError("种子必须是 %d 字节" % SEED_LEN)
    if len(priv) != PRIV_LEN:
        raise ValueError("私钥必须是 %d 字节" % PRIV_LEN)

    ikm = seed + priv
    master = hkdf(ikm, SALT, b"master", 32)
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
        "mac_key": hkdf(ikm, SALT, b"mac-key", 32),
        "priv": priv,
    }


def derive_file(secret, iv: bytes):
    master = hkdf(secret["mac_key"] + secret["priv"], iv, b"file-seed", 32)
    return {
        "mix": ByteStream(master, b"mix").read(16),
        "len_mask": hkdf(secret["mac_key"] + iv, SALT, b"len-mask", 8),
        "wk_salt": ByteStream(master, b"wk-salt").read(WORD),
    }


def export_public_key(seed: bytes, priv: bytes, path: str = None) -> bytes:
    """公钥表由 种子+私钥 共同决定：只有种子推不出正确的表"""
    pub = kdf_stream(seed + priv, SALT, b"public-book", PUB_LEN)
    if path:
        lines = ["公钥表 64x64 = 4096 字节（每行 64 字节，共 512 个 64 bit 字）",
                 "SHA256: " + hashlib.sha256(pub).hexdigest(),
                 "用途: 决定每个 64 bit 字的转子起点与反射器档位", ""]
        for i in range(64):
            lines.append(pub[i * 64:(i + 1) * 64].hex())
        open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    return pub


# ---------------- 字密钥 ----------------
def word_key(pub8: bytes, k: int, S: list, wk_salt: bytes = b"") -> bytes:
    v = bytearray(WORD)
    for i in range(WORD):
        v[i] = (pub8[i] ^ ((k >> (8 * (i % WORD))) & 255)
                ^ (wk_salt[i] if i < len(wk_salt) else 0))
    acc = 0
    for _ in range(2):
        for i in range(WORD):
            acc = S[acc ^ v[i]]
            v[i] = acc
    return bytes(v)


# ---------------- 恩尼格（8 字节一字，逐字节独立） ----------------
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


# ---------------- 字内混合（v10 新增） ----------------
def mix_word(w: bytes, S2: list) -> bytes:
    """双向 S 盒链：前向一遍 + 后向一遍，8 个字节绑成一体"""
    b = bytearray(w)
    prev = MIX_C1
    for i in range(WORD):
        prev = S2[b[i] ^ prev]
        b[i] = prev
    prev = MIX_C2
    for i in range(WORD - 1, -1, -1):
        prev = S2[b[i] ^ prev]
        b[i] = prev
    return bytes(b)


def mix_word_inv(w: bytes, S2i: list) -> bytes:
    """逆运算：先逆后向链（i 递增），再逆前向链（i 递减）"""
    b = bytearray(w)
    for i in range(WORD):
        nxt = b[i + 1] if i + 1 < WORD else MIX_C2
        b[i] = S2i[b[i]] ^ nxt
    for i in range(WORD - 1, -1, -1):
        prv = b[i - 1] if i - 1 >= 0 else MIX_C1
        b[i] = S2i[b[i]] ^ prv
    return bytes(b)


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
def _blocks_transform(buf: bytes, secret, pub: bytes, block_index: int,
                      wk_salt: bytes = b"", inverse: bool = False) -> bytes:
    n = len(buf)
    S1 = secret["sbox1"]
    S2 = secret["sbox2"]
    S2i = secret["sbox2_inv"]
    out = bytearray(n)
    base_k = block_index * WORDS_PER_BLOCK
    for off in range(0, n, WORD):
        seg = buf[off:off + WORD]
        m = len(seg)
        if m < WORD:
            seg = seg + b"\x00" * (WORD - m)
        k = base_k + off // WORD
        pi = (k % PUBW) * WORD
        wk = word_key(pub[pi:pi + WORD], k, S1, wk_salt)
        if inverse:
            if m == WORD:                       # 残块不参与字内混合
                seg = mix_word_inv(seg, S2i)
            dec = enigma_word(seg, wk, secret)
            out[off:off + m] = dec[:m]
        else:
            enc = enigma_word(seg, wk, secret)
            if m == WORD:                       # 残块不参与字内混合
                enc = mix_word(enc, S2)
            out[off:off + m] = enc[:m]
    return bytes(out)


# ---------------- 文件加解密 ----------------
def encrypt_file(plain: bytes, seed: bytes, priv: bytes, iv: bytes = None,
                 embed_pub: bool = EMBED_PUB) -> bytes:
    if iv is None:
        iv = os.urandom(IV_LEN)
    secret = derive_secret(seed, priv)
    pub = export_public_key(seed, priv)
    fk = derive_file(secret, iv)

    n = len(plain)
    nblocks = max(1, (n + BLOCK - 1) // BLOCK)

    C = bytearray()
    for b in range(nblocks):
        chunk = plain[b * BLOCK:(b + 1) * BLOCK]
        t = _blocks_transform(chunk, secret, pub, b, fk["wk_salt"])
        x = mix_fwd(t, (fk["mix"][3] + b) & 255, secret["sbox1"])
        C += mix_bwd(x, secret["sbox2"])

    flags = 1 if embed_pub else 0
    masked_len = bytes(a ^ z for a, z in
                       zip(struct.pack(">Q", n), fk["len_mask"]))
    header = (MAGIC + bytes([VER, 0]) + struct.pack(">H", flags)
              + masked_len + iv + priv_check(priv))
    if embed_pub:
        header += pub
    data = header + bytes(C)
    return data + hmac.new(secret["mac_key"], data, "sha256").digest()


def _hdr_len(blob: bytes) -> int:
    flags = struct.unpack(">H", blob[6:8])[0]
    return HDR_BASE + (PUB_LEN if flags & 1 else 0)


def decrypt_file(blob: bytes, seed: bytes, priv: bytes) -> bytes:
    if len(blob) < HDR_BASE + TAG_LEN or blob[:4] != MAGIC:
        raise ValueError("不是 CBEA 密文文件（v10）")
    if blob[4] != VER:
        raise ValueError("版本不支持: %d" % blob[4])

    # 第一道关：私钥校验位（只由 priv 决定，能区分两类错误）
    if blob[HDR_BASE - CHECK_LEN:HDR_BASE] != priv_check(priv):
        raise ValueError("私钥不正确")

    secret = derive_secret(seed, priv)
    data, tag = blob[:-TAG_LEN], blob[-TAG_LEN:]
    # 第二道关：HMAC（种子错、密文被改都会在这里失败）
    if not hmac.compare_digest(
            hmac.new(secret["mac_key"], data, "sha256").digest(), tag):
        raise ValueError("HMAC 校验失败：种子不正确，或密文被篡改")

    hdr = _hdr_len(blob)
    iv = blob[16:16 + IV_LEN]
    fk = derive_file(secret, iv)
    orig_len = struct.unpack(
        ">Q", bytes(a ^ z for a, z in zip(blob[8:16], fk["len_mask"])))[0]

    if struct.unpack(">H", blob[6:8])[0] & 1:
        pub = blob[HDR_BASE:HDR_BASE + PUB_LEN]
        if pub != export_public_key(seed, priv):
            raise ValueError("公钥表与钥匙不一致")
    else:
        pub = export_public_key(seed, priv)

    C = data[hdr:]
    if len(C) != orig_len:
        raise ValueError("密文体长度与头部记录不符")
    nblocks = max(1, (orig_len + BLOCK - 1) // BLOCK)

    out = bytearray()
    for b in range(nblocks):
        c = C[b * BLOCK:(b + 1) * BLOCK]
        x = mix_bwd_inv(c, secret["sbox2_inv"])
        t = mix_fwd_inv(x, (fk["mix"][3] + b) & 255, secret["sbox1_inv"])
        out += _blocks_transform(t, secret, pub, b, fk["wk_salt"], inverse=True)

    return bytes(out[:orig_len])


# ---------------- 命令行 ----------------
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "公路求生，但我是隔壁无限流大佬.txt")
ENC = os.path.join(HERE, "公路求生，但我是隔壁无限流大佬.txt.cbe10")
SEEDF = os.path.join(HERE, "种子_v10.txt")


def read_seed(path: str = SEEDF) -> bytes:
    """钥匙一只在附带文件里：那唯一一行 64 位十六进制"""
    for l in open(path, encoding="utf-8").read().splitlines():
        s = l.strip()
        if len(s) == 64 and all(c in "0123456789abcdef" for c in s):
            return bytes.fromhex(s)
    raise ValueError("种子文件里没有 64 位十六进制行: %s" % path)


def ask_priv() -> bytes:
    """钥匙二不落盘，运行时手动输入"""
    import getpass
    s = getpass.getpass("私钥（32 位十六进制，输入不回显）: ").strip().lower()
    if not (len(s) == 32 and all(c in "0123456789abcdef" for c in s)):
        raise ValueError("私钥格式不对，需要 32 位十六进制（128 bit）")
    return bytes.fromhex(s)


def do_decrypt():
    seed = read_seed()
    priv = ask_priv()
    blob = open(ENC, "rb").read()
    plain = decrypt_file(blob, seed, priv)
    open(SRC + ".v10_dec", "wb").write(plain)
    ok = hashlib.sha256(plain).hexdigest() == \
        "6829546c7995dc26420ff45ac523eb25a8c04f9ca3ff259d2de8caee649de0dd"
    print("解密完成 %d 字节 -> %s" % (len(plain), SRC + ".v10_dec"))
    print("明文 SHA256 与原件一致 :", ok)
    return 0 if ok else 1


def do_encrypt():
    plain = open(SRC, "rb").read()

    # 【关键】种子和私钥各自独立生成，互不派生
    seed = os.urandom(SEED_LEN)          # 256 bit
    priv = os.urandom(PRIV_LEN)          # 128 bit
    seed_hex, priv_hex = seed.hex(), priv.hex()

    blob = encrypt_file(plain, seed, priv)
    open(ENC, "wb").write(blob)

    print("=== 结构 ===")
    print("  原文     : %d 字节" % len(plain))
    print("  密文总长 : %d 字节" % len(blob))
    print("  头部     : %d 字节（含 8 字节私钥校验）" % HDR_BASE)
    print("  密文体   : %d 字节" % (len(blob) - HDR_BASE - TAG_LEN))
    print("  块数     : %d" % ((len(plain) + BLOCK - 1) // BLOCK))
    print("  种子     : %d bit / %d hex" % (SEED_LEN * 8, len(seed_hex)))
    print("  私钥     : %d bit / %d hex（独立生成，非派生）" % (PRIV_LEN * 8, len(priv_hex)))

    rec = decrypt_file(blob, seed, priv)
    print()
    print("=== 回验 ===")
    print("  两把钥匙齐全，解密一致 :", rec == plain)
    print("  明文 SHA256:", hashlib.sha256(plain).hexdigest())
    print("  密文 SHA256:", hashlib.sha256(blob).hexdigest())

    lines = [
        "密码本 v10 主密钥种子（256 bit）",
        "这一行是钥匙一，可以放密码管理器 / 网盘 / U 盘。",
        "钥匙二（私钥）不在这里，加密和解密时都需要手动输入。",
        "",
        seed_hex,
    ]
    open(SEEDF, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print()
    print("  种子文件写出:", SEEDF)
    print()
    print("=" * 56)
    print("  私钥（只显示这一次，立刻抄到纸上）")
    print("  " + priv_hex)
    print("=" * 56)
    print("  本工具不会把私钥写进任何文件。丢了这 32 位，文件永久打不开。")
    return 0 if rec == plain else 1


def main():
    if len(sys.argv) > 1 and sys.argv[1].lower() in ("dec", "d", "decrypt"):
        return do_decrypt()
    return do_encrypt()


if __name__ == "__main__":
    sys.exit(main())
