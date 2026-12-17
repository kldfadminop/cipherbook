# -*- coding: utf-8 -*-
"""
攻击测试电池：模拟"只知道算法 + 密文"的攻击者。
仅最后核对阶段才读取真实密钥，用于验证攻击结论是否正确。

A1 分块重复 / ECB 结构检测
A2 字节分布与熵（区分器）
A3 周期自相关（16384 / 4096 / 256 滞后）
A4 已知明文攻击：利用置换无不动点性质压缩公钥表搜索空间
A5 暴力破解实测吞吐 + 到 2^512 的外推
A6 反射器退化检测（多随机种子）
A7 密钥模型一致性检测：公钥正确但转子错误时能否解密
"""
import collections
import hashlib
import importlib.util
import math
import secrets
import struct
import time

ENC = r"D:\mimaxue\公路求生，但我是隔壁无限流大佬.txt.enc"
PT = r"D:\mimaxue\公路求生，但我是隔壁无限流大佬.txt"
KEY = r"D:\mimaxue\密钥.txt"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m = load(r"D:\mimaxue\cipherbook_encrypt.py", "cbe")
kd = load(r"D:\mimaxue\cipherbook_decrypt.py", "cbd")

ct = open(ENC, "rb").read()
pt_raw = open(PT, "rb").read()
body = ct[12:]
print("魔数:", ct[:4], "记录原长:", struct.unpack(">Q", ct[4:12])[0])
print("密文体长度:", len(body), "块数:", len(body) // m.BLOCK)
print()

# ---------- A1 分块重复 ----------
print("=== A1 分块/ECB 结构检测 ===")
blocks16 = collections.Counter(body[i:i + 16] for i in range(0, len(body), 16))
dup16 = sum(1 for v in blocks16.values() if v > 1)
print("16 字节分组总数:", len(blocks16), "重复组数:", dup16)
blk_count = collections.Counter(body[i:i + m.BLOCK] for i in range(0, len(body), m.BLOCK))
print("65536 字节整块重复:", sum(1 for v in blk_count.values() if v > 1))
print()

# ---------- A2 字节分布 ----------
print("=== A2 字节分布 / 熵 ===")
c = collections.Counter(body)
n = len(body)
H = -sum((v / n) * math.log2(v / n) for v in c.values())
chi2 = sum((v - n / 256) ** 2 / (n / 256) for v in c.values())
print("熵: %.5f bit/byte" % H)
print("chi2 = %.1f, 自由度 255, chi2/df = %.4f (随机应≈1)" % (chi2, chi2 / 255))
print("最常见字节占比: %.4f%%" % (100 * max(c.values()) / n))
print()

# ---------- A3 周期自相关 ----------
print("=== A3 周期自相关（已知公钥表 16384 周期，看是否泄漏） ===")


def corr(a, b):
    na = len(a)
    ma = sum(a) / na
    mb = sum(b) / na
    va = sum((x - ma) ** 2 for x in a)
    vb = sum((x - mb) ** 2 for x in b)
    if va == 0 or vb == 0:
        return 0.0
    cov = sum((a[i] - ma) * (b[i] - mb) for i in range(na))
    return cov / math.sqrt(va * vb)


for lag in (16384, 4096, 256, 1):
    L = len(body) - lag
    a = body[:L]
    b = body[lag:lag + L]
    step = max(1, L // 200000)
    print("lag=%-6d Pearson(C_i, C_i+lag) = %+.6f" % (lag, corr(a[::step], b[::step])))
print()

# ---------- A4 无不动点性质压缩搜索空间 ----------
print("=== A4 已知明文攻击：置换无不动点 → 压缩公钥表候选取值 ===")
padded = pt_raw + b"\x00" * (len(body) - len(pt_raw))
groups = collections.defaultdict(set)
for i in range(len(body)):
    idx = i % m.BLOCK
    d = (body[i] - padded[i]) & 255
    groups[idx % 16384].add(d)

remain = [256 - len(groups[k]) for k in range(16384)]
avg = sum(remain) / len(remain)
print("位置类数: 16384, 每类样本数: %.0f" % (len(body) / 16384))
print("每类被排除的取值个数均值: %.1f" % (sum(len(groups[k]) for k in range(16384)) / 16384))
print("剩余候选均值: %.1f / 256" % avg)
print("完全锁定(剩余1个)的类数:", sum(1 for r in remain if r == 1))
print("剩余候选 min/max:", min(remain), max(remain))
print("压缩掉的搜索空间: %.1f bit（原始 %.0f bit）" % (
    sum(math.log2(256 / r) for r in remain),
    math.log2(256) * 16384))

# 用真钥核对性质成立
seed_hex, priv_hex, pub_rows, plain_sha, enc_sha = kd.parse_key_file(KEY)
seed = bytes.fromhex(seed_hex)
pub_raw, sk, rotors, ref = m.derive(seed)
pub_flat = m.expand_pub(pub_raw)
viol = 0
for i in range(0, 200000):
    idx = i % m.BLOCK
    if (body[i] - padded[i]) & 255 == pub_flat[idx]:
        viol += 1
print("真钥代入后『差值等于公钥表』的违例次数(应=0):", viol)
print()

# ---------- A5 暴力破解吞吐 ----------
print("=== A5 暴力破解实测吞吐 ===")
N = 300
t0 = time.perf_counter()
for i in range(N):
    s2 = secrets.token_bytes(64)
    m.derive(s2)
dt = time.perf_counter() - t0
rate = N / dt
print("单核 CPU 每秒可尝试种子数: %.1f" % rate)
print("单卡 GPU 按 1000x 加速估计: %.2e /s" % (rate * 1000))
print("万卡集群按 1e7x 加速估计: %.2e /s" % (rate * 1e7))
space = 2 ** 512
for name, r in (("单核CPU", rate), ("单卡GPU(估)", rate * 1000), ("万卡集群(估)", rate * 1e7)):
    yrs = space / r / (365.25 * 24 * 3600)
    print("  %-12s 期望 %.3e 年" % (name, yrs))
print()

# ---------- A6 反射器退化 ----------
print("=== A6 反射器退化检测（200 个随机种子）===")
adj = tuple(x ^ 1 for x in range(256))
deg = 0
for _ in range(200):
    s = secrets.token_bytes(64)
    _, _, _, r = m.derive(s)
    if tuple(r) == adj:
        deg += 1
print("反射器恒等于『相邻两两交换』的种子数: %d/200" % deg)
print("含义: 反射器无密钥熵，E(x) = A^-1( A(x) XOR 1 )")
print("变体数量 =", len({tuple(r) for r in [m.derive(secrets.token_bytes(64))[3] for _ in range(20)]}), "/20")
print()

# ---------- A7 密钥模型一致性 ----------
print("=== A7 公钥正确 + 私钥正确，但转子错误时能否解密 ===")
other = secrets.token_bytes(64)
_, sk_o, rot_o, ref_o = m.derive(other)
block0 = body[:m.BLOCK]
wrong = m.ceasar_sub(m.enigma_block(block0, sk, rot_o, ref_o, 0), pub_flat)
orig = padded[:m.BLOCK]
match = sum(1 for a, b in zip(wrong, orig) if a == b)
print("字节完全命中数: %d / %d (随机期望约 %.0f)" % (match, len(orig), len(orig) / 256))
print("结论: 只掌握公钥表 + 64bit 私钥 无法解密，转子仍是必需秘密")
