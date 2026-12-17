# -*- coding: utf-8 -*-
"""
A8 破解器正确性验证：
把种子空间人为压到 2^12（4096 个候选），跑真实的暴力搜索循环，
看能否在不知道密钥的情况下把明文完整还原。
若成功，说明障碍纯粹是 2^512 的密钥空间，而不是算法结构。
"""
import hashlib
import importlib.util
import struct
import time

PT = r"D:\mimaxue\公路求生，但我是隔壁无限流大佬.txt"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m = load(r"D:\mimaxue\cipherbook_encrypt.py", "cbe")

WEAK_BITS = 12
SPACE = 1 << WEAK_BITS
TAKE = 32                      # 用 32 字节已知明文做校验
KNOWN_PREFIX = open(PT, "rb").read(TAKE)

# ---------- 加密方：弱种子（仅 12 bit 熵） ----------
weak_true = 0x9A7
seed_true = hashlib.sha512(struct.pack(">I", weak_true)).digest()
pub_raw, sk, rotors, ref = m.derive(seed_true)
pub_flat = m.expand_pub(pub_raw)

plain = open(PT, "rb").read(m.BLOCK)
chunk = plain + b"\x00" * (m.BLOCK - len(plain))
ct_block = m.enigma_block(m.ceasar_add(chunk, pub_flat), sk, rotors, ref, 0)
print("演示用密文块已生成，长度 %d 字节（仅前 %d 字节用于校验）" % (len(ct_block), TAKE))
print("真实弱种子值（攻击者不知道）: 0x%X" % weak_true)
print()

# ---------- 攻击方：只知道算法 + 密文 + 一段已知明文 ----------
print("=== 开始暴力搜索 %d 个候选 ===" % SPACE)
t0 = time.perf_counter()
found = None
tried = 0
for v in range(SPACE):
    sd = hashlib.sha512(struct.pack(">I", v)).digest()
    p_raw, s_k, rot, rf = m.derive(sd)
    # 只算前 TAKE 字节，避免整块解密
    y = m.enigma_block(ct_block[:TAKE], s_k, rot, rf, 0)
    pflat = b"".join(bytes([p_raw[i * 64 + (j % 64)] for j in range(256)]) for i in [])
    # 直接取对应偏移（简化：按行优先展开前 TAKE 个）
    cand = bytearray(TAKE)
    for i in range(TAKE):
        row, col = i // 256, i % 256
        off = p_raw[(row % 64) * 64 + (col % 64)]
        cand[i] = (y[i] - off) & 255
    tried += 1
    if bytes(cand) == KNOWN_PREFIX:
        found = v
        break

dt = time.perf_counter() - t0
print("尝试次数: %d, 耗时: %.2f 秒, 速率: %.1f 次/秒" % (tried, dt, tried / dt))
if found is None:
    print("未找到（破解器有问题或空间设置错误）")
else:
    print("命中弱种子值: 0x%X  （真实值 0x%X）" % (found, weak_true))
    # 用命中的种子完整还原整块
    sd = hashlib.sha512(struct.pack(">I", found)).digest()
    p_raw, s_k, rot, rf = m.derive(sd)
    pflat = m.expand_pub(p_raw)
    rec = m.ceasar_sub(m.enigma_block(ct_block, s_k, rot, rf, 0), pflat)
    ok = rec[:len(plain)] == plain
    print("整块还原与原文逐字节一致:", ok)
    print("还原出的明文开头:", rec[:60].decode("utf-8", "replace").replace("\n", " "))

print()
print("=== 外推 ===")
rate = tried / dt
print("实测单核速率: %.1f 次/秒" % rate)
for bits in (32, 40, 48, 64, 128, 512):
    s = 2 ** bits
    yrs = s / rate / (365.25 * 24 * 3600)
    print("  %3d bit 空间 → 单核 %.3e 年；按 GPU 1000x 加速 %.3e 年" % (bits, yrs, yrs / 1000))
