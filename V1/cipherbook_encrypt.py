# -*- coding: utf-8 -*-
"""
密码本 + 对位凯撒 + 恩尼格轮置换 文件加密原型（教学用途）

流程：
1. 128 个十六进制字符（512 bit）随机种子
2. HKDF-SHA384 派生 64x64 公钥密码本（4096 字节）、64 bit 私钥、转子流
3. 公钥平铺扩展到 256x256
4. 明文按 8192 字节（256x256 bit）分块，块内对位凯撒：(m + pub) mod 256
5. 私钥驱动 3 转子 + 反射器的恩尼格置换（每字节步进）
6. 密文文件 = 头(4B魔数 + 8B原长) + 密文体
"""

import os
import sys
import hmac
import hashlib
import struct
import secrets

BLOCK = 65536         # 256*256 个单元格，每格 1 字节 = 65536 字节
MAGIC = b"CBE1"
INFO_SALT = b"cipher-book-enigma-v1"


# ---------------- HKDF (纯标准库) ----------------
def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int, hashname: str = "sha384") -> bytes:
    prk = hmac.new(salt, ikm, hashname).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashname).digest()
        okm += t
        counter += 1
    return okm[:length]


# ---------------- 确定性字节流（用于生成转子置换） ----------------
class ByteStream:
    def __init__(self, key: bytes, tag: bytes):
        self.key = key
        self.tag = tag
        self.ctr = 0

    def read(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            out += hmac.new(self.key, self.tag + struct.pack(">Q", self.ctr), "sha384").digest()
            self.ctr += 1
        return out[:n]

    def randbelow(self, n: int) -> int:
        if n <= 1:
            return 0
        # 拒绝采样消除偏置
        limit = (1 << 32) - ((1 << 32) % n)
        while True:
            v = struct.unpack(">I", self.read(4))[0]
            if v < limit:
                return v % n


def make_permutation(stream: ByteStream) -> list:
    p = list(range(256))
    for i in range(255, 0, -1):
        j = stream.randbelow(i + 1)
        p[i], p[j] = p[j], p[i]
    return p


# ---------------- 密钥派生 ----------------
def derive(seed: bytes):
    # 64x64 公钥密码本
    pub_raw = hkdf(seed, INFO_SALT, b"pub64-table", 64 * 64)
    # 64 bit 私钥
    sk = hkdf(seed, INFO_SALT, b"priv-64bit-enigma", 8)
    # 3 个转子 + 反射器
    rs = ByteStream(hkdf(seed, INFO_SALT, b"rotor-key", 32), b"rotor")
    rotors = [make_permutation(rs) for _ in range(3)]
    # 反射器：成对映射（对合），256 为偶数，两两配对必成功
    ref = list(range(256))
    used = [False] * 256
    for x in range(256):
        if used[x]:
            continue
        y = next(z for z in range(x + 1, 256) if not used[z])
        ref[x], ref[y] = y, x
        used[x] = used[y] = True
    return pub_raw, sk, rotors, ref


def expand_pub(pub_raw: bytes) -> bytes:
    """64x64 平铺复制成 256x256，拍平成 BLOCK 字节"""
    flat = bytearray(BLOCK)
    for i in range(256):
        ri = (i % 64) * 64
        base = i * 256
        for j in range(256):
            flat[base + j] = pub_raw[ri + (j % 64)]
    return bytes(flat)


# ---------------- 恩尼格置换（对合，加密解密同一函数） ----------------
def enigma_block(data: bytes, sk: bytes, rotors: list, ref: list, block_index: int) -> bytes:
    p0, p1, p2 = rotors
    q0 = [0] * 256
    q1 = [0] * 256
    q2 = [0] * 256
    for t, q in ((p0, q0), (p1, q1), (p2, q2)):
        for idx, v in enumerate(t):
            q[v] = idx

    # 转子初始位置：私钥 + 块号，保证逐块不同
    pos0 = (sk[0] + block_index * 37) & 255
    pos1 = (sk[1] + block_index * 61) & 255
    pos2 = (sk[2] + block_index * 89) & 255
    off0 = sk[3]
    off1 = sk[4]
    off2 = sk[5]

    out = bytearray(len(data))
    for n in range(len(data)):
        s0 = (pos0 + off0) & 255
        s1 = (pos1 + off1) & 255
        s2 = (pos2 + off2) & 255
        v = data[n]
        # 正向：入口加位移，出口减位移（真实恩尼格转子形式）
        v = (p0[(v + s0) & 255] - s0) & 255
        v = (p1[(v + s1) & 255] - s1) & 255
        v = (p2[(v + s2) & 255] - s2) & 255
        v = ref[v]
        # 反向：同样形式，但用逆置换，故整体为 A^-1 · ref · A，天然对合
        v = (q2[(v + s2) & 255] - s2) & 255
        v = (q1[(v + s1) & 255] - s1) & 255
        v = (q0[(v + s0) & 255] - s0) & 255
        out[n] = v
        # 步进（低位先转，满 256 进位）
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


# ---------------- 块加解密 ----------------
def ceasar_add(block: bytes, pub_flat: bytes) -> bytes:
    return bytes((block[i] + pub_flat[i]) & 255 for i in range(len(block)))


def ceasar_sub(block: bytes, pub_flat: bytes) -> bytes:
    return bytes((block[i] - pub_flat[i]) & 255 for i in range(len(block)))


def encrypt_bytes(plain: bytes, pub_flat: bytes, sk: bytes, rotors: list, ref: list) -> bytes:
    header = MAGIC + struct.pack(">Q", len(plain))
    body = bytearray()
    nblocks = max(1, (len(plain) + BLOCK - 1) // BLOCK)
    for b in range(nblocks):
        chunk = plain[b * BLOCK:(b + 1) * BLOCK]
        if len(chunk) < BLOCK:
            chunk = chunk + bytes(BLOCK - len(chunk))
        c = ceasar_add(chunk, pub_flat)
        c = enigma_block(c, sk, rotors, ref, b)
        body += c
    return header + bytes(body)


def decrypt_bytes(data: bytes, pub_flat: bytes, sk: bytes, rotors: list, ref: list) -> bytes:
    if data[:4] != MAGIC:
        raise ValueError("不是本算法生成的密文文件")
    orig_len = struct.unpack(">Q", data[4:12])[0]
    body = data[12:]
    if len(body) % BLOCK != 0:
        raise ValueError("密文长度异常")
    out = bytearray()
    for b in range(len(body) // BLOCK):
        c = body[b * BLOCK:(b + 1) * BLOCK]
        p = enigma_block(c, sk, rotors, ref, b)      # 对合：同一运算还原
        p = ceasar_sub(p, pub_flat)
        out += p
    return bytes(out[:orig_len])


# ---------------- 主流程 ----------------
def main():
    src = r"D:\mimaxue\公路求生，但我是隔壁无限流大佬.txt"
    enc_path = src + ".enc"
    key_path = r"D:\mimaxue\密钥.txt"

    plain = open(src, "rb").read()
    print("原文件大小:", len(plain), "字节")

    # 临时生成 512 bit 种子（128 个十六进制字符）
    seed_hex = secrets.token_hex(64)
    seed = bytes.fromhex(seed_hex)
    assert len(seed_hex) == 128

    pub_raw, sk, rotors, ref = derive(seed)
    pub_flat = expand_pub(pub_raw)
    print("私钥(64bit):", sk.hex())
    print("种子长度:", len(seed_hex), "个十六进制字符")

    ct = encrypt_bytes(plain, pub_flat, sk, rotors, ref)
    with open(enc_path, "wb") as f:
        f.write(ct)
    print("密文写出:", enc_path, len(ct), "字节")

    # 立即回验
    m = decrypt_bytes(ct, pub_flat, sk, rotors, ref)
    ok = (m == plain)
    print("回验解密一致:", ok)

    # 保存密钥
    lines = []
    lines.append("=" * 68)
    lines.append("密码本 + 对位凯撒 + 恩尼格 加密方案 —— 密钥文件")
    lines.append("=" * 68)
    lines.append("")
    lines.append("原文件      : " + os.path.basename(src))
    lines.append("原文件大小  : %d 字节" % len(plain))
    lines.append("密文文件    : " + os.path.basename(enc_path))
    lines.append("密文大小    : %d 字节" % len(ct))
    lines.append("密文 SHA256 : " + hashlib.sha256(ct).hexdigest())
    lines.append("明文 SHA256 : " + hashlib.sha256(plain).hexdigest())
    lines.append("")
    lines.append("-" * 68)
    lines.append("【种子】512 bit / 128 个十六进制字符")
    lines.append("-" * 68)
    lines.append(seed_hex)
    lines.append("")
    lines.append("-" * 68)
    lines.append("【私钥】64 bit / 8 字节")
    lines.append("-" * 68)
    lines.append(sk.hex())
    lines.append("")
    lines.append("-" * 68)
    lines.append("【公钥】64x64 密码本，共 4096 字节（每行 64 字节 = 128 个十六进制字符）")
    lines.append("说明：公钥可由种子完整重算，公开分发不会泄露私钥。")
    lines.append("-" * 68)
    for i in range(64):
        row = pub_raw[i * 64:(i + 1) * 64]
        lines.append(row.hex())
    lines.append("")
    lines.append("-" * 68)
    lines.append("【解密方法】")
    lines.append("1. 用种子重算公钥表、私钥、转子（cipherbook_encrypt.py 中的 derive()）")
    lines.append("2. 读取密文：前 4 字节魔数 CBE1，接着 8 字节大端原文件长度，之后是密文体")
    lines.append("3. 每 65536 字节一块（256x256 单元格）：先跑恩尼格置换（加密解密同一运算），再减公钥表取模 256")
    lines.append("4. 按原文件长度截断，即得明文")
    lines.append("-" * 68)
    with open(key_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("密钥写出:", key_path)

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
