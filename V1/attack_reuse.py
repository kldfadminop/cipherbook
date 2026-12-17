# -*- coding: utf-8 -*-
"""
A9 密钥复用攻击：
同一 512bit 种子加密多个不同文件时，利用「置换无不动点」性质
P_idx != (C - M) mod 256 的排除效应会累积，最终把 16384 字节公钥表完全还原。
"""
import importlib.util
import math
import time

PT = r"D:\mimaxue\公路求生，但我是隔壁无限流大佬.txt"
KEY = r"D:\mimaxue\密钥.txt"
NFILE = 8


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m = load(r"D:\mimaxue\cipherbook_encrypt.py", "cbe")
kd = load(r"D:\mimaxue\cipherbook_decrypt.py", "cbd")

seed_hex, _, _, _, _ = kd.parse_key_file(KEY)
seed = bytes.fromhex(seed_hex)
pub_raw, sk, rotors, ref = m.derive(seed)
P_true = m.expand_pub(pub_raw)          # 受害者的真公钥表（攻击者不知道）

orig = open(PT, "rb").read()
total = (len(orig) + m.BLOCK - 1) // m.BLOCK * m.BLOCK
padded = orig + b"\x00" * (total - len(orig))

# 构造 8 个内容不同、长度相同的文件（模拟同一密钥下的多份密文）
variants = []
for k in range(NFILE):
    shift = k * 4099
    v = orig[shift:shift + total]
    if len(v) < total:
        v = v + orig[:total - len(v)]
    variants.append(v)

print("=== 用同一密钥加密 %d 个文件 ===" % NFILE)
t0 = time.perf_counter()
cts = []
for k, v in enumerate(variants):
    cts.append(m.encrypt_bytes(v, P_true, sk, rotors, ref))
print("加密完成，耗时 %.1f 秒，单个密文体 %d 字节" % (time.perf_counter() - t0, len(cts[0]) - 12))
print()

print("=== 攻击：只凭 %d 份密文 + 各份已知明文，累积排除公钥表候选 ===" % NFILE)
t0 = time.perf_counter()
bitmap = bytearray(16384 * 256)
nbytes = 0
for c, v in zip(cts, variants):
    body = c[12:]
    for i in range(len(body)):
        base = (i % m.BLOCK % 16384) * 256
        bitmap[base + ((body[i] - v[i]) & 255)] = 1
    nbytes += len(body)
dt = time.perf_counter() - t0
print("样本总量: %d 字节, 每类样本 %.0f 个, 耗时 %.1f 秒" % (nbytes, nbytes / 16384, dt))
print()

remaining = []
recovered = 0
correct = 0
for idx in range(16384):
    base = idx * 256
    cand = [x for x in range(256) if not bitmap[base + x]]
    remaining.append(len(cand))
    if len(cand) == 1:
        recovered += 1
        if cand[0] == P_true[idx]:
            correct += 1

avg = sum(remaining) / 16384
print("每类剩余候选均值: %.2f (原为 256)" % avg)
print("完全锁定为唯一值的类: %d / 16384" % recovered)
print("其中与真值一致: %d（不一致即为攻击失败）" % correct)
print("公钥表还原比例: %.2f%%" % (100 * recovered / 16384))
print("等效泄漏密钥量: %.0f bit / 131072 bit" % (
    sum(math.log2(256 / r) for r in remaining)))
print()
print("结论:")
if recovered > 0 and correct == recovered:
    print("  同一密钥复用 %d 份文件后，公钥表 P 有 %.1f%% 的位置被唯一确定并核对无误。" % (
        NFILE, 100 * recovered / 16384))
    print("  若再增加文件数量，可把 16384 个位置全部锁定。")
print("  但即使 P 完全已知，转子（3 个 256 元置换 + 位移）仍未恢复，无法直接解密。")
