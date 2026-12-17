// 密码本 v10 —— 双钥匙 + 字内混合，独立可执行版
// 引擎与 cipherbook_v10.ps1 / cipherbook_v10.py 完全一致
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Threading.Tasks;

public static class V10Core
{
    const int BLOCK = 65536, WORD = 8, WPB = BLOCK / WORD;
    const int HDR = 56, TAG = 32, PUBLEN = 4096, PUBW = PUBLEN / WORD;
    static readonly byte[] SALT = Encoding.ASCII.GetBytes("cipherbook-v10");
    static readonly byte[] MAGIC = { (byte)'C', (byte)'B', (byte)'E', (byte)'A' };

    // ---------- 工具 ----------
    static byte[] Cat(params byte[][] p)
    {
        int n = 0; foreach (var a in p) n += a.Length;
        byte[] r = new byte[n]; int o = 0;
        foreach (var a in p) { Buffer.BlockCopy(a, 0, r, o, a.Length); o += a.Length; }
        return r;
    }
    static byte[] H384(byte[] key, byte[] data)
    { using (var h = new HMACSHA384(key)) return h.ComputeHash(data); }
    static byte[] H256(byte[] key, byte[] data)
    { using (var h = new HMACSHA256(key)) return h.ComputeHash(data); }

    static byte[] HKDF(byte[] ikm, byte[] salt, byte[] info, int len)
    {
        byte[] prk = H384(salt.Length == 0 ? new byte[32] : salt, ikm);
        var ms = new MemoryStream(); byte[] t = new byte[0]; int i = 1;
        while (ms.Length < len)
        {
            t = H384(prk, Cat(t, info, new byte[] { (byte)i }));
            ms.Write(t, 0, t.Length); i++;
        }
        byte[] r = ms.ToArray(); Array.Resize(ref r, len); return r;
    }

    static byte[] KdfStream(byte[] ikm, byte[] salt, byte[] info, int len)
    {
        byte[] prk = H384(salt.Length == 0 ? new byte[32] : salt, ikm);
        var ms = new MemoryStream();
        for (int i = 0; ms.Length < len; i++)
        {
            byte[] c = { (byte)(i >> 24), (byte)(i >> 16), (byte)(i >> 8), (byte)i };
            byte[] b = H384(prk, Cat(info, c));
            ms.Write(b, 0, b.Length);
        }
        byte[] r = ms.ToArray(); Array.Resize(ref r, len); return r;
    }

    class BStream
    {
        readonly byte[] key; readonly byte[] tag; ulong ctr;
        public BStream(byte[] k, string t) { key = k; tag = Encoding.ASCII.GetBytes(t); }
        public byte[] Read(int n)
        {
            var ms = new MemoryStream();
            while (ms.Length < n)
            {
                byte[] c = BitConverter.GetBytes(ctr);
                if (BitConverter.IsLittleEndian) Array.Reverse(c);
                byte[] b = H384(key, Cat(tag, c));
                ms.Write(b, 0, b.Length); ctr++;
            }
            byte[] r = ms.ToArray(); Array.Resize(ref r, n); return r;
        }
        public int RandBelow(int n)
        {
            if (n <= 1) return 0;
            ulong limit = 4294967296UL - (4294967296UL % (ulong)n);
            while (true)
            {
                byte[] b = Read(4);
                uint v = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                if ((ulong)v < limit) return (int)(v % (ulong)n);
            }
        }
    }

    static byte[] MakePerm(int n, BStream bs)
    {
        int[] p = new int[n];
        for (int i = 0; i < n; i++) p[i] = i;
        for (int i = n - 1; i > 0; i--)
        {
            int j = bs.RandBelow(i + 1);
            int t = p[i]; p[i] = p[j]; p[j] = t;
        }
        byte[] r = new byte[n];
        for (int i = 0; i < n; i++) r[i] = (byte)p[i];
        return r;
    }

    static byte[] MakeReflector(BStream bs)
    {
        byte[] order = MakePerm(256, bs);
        byte[] r = new byte[256];
        for (int k = 0; k < 256; k += 2) { r[order[k]] = order[k + 1]; r[order[k + 1]] = order[k]; }
        return r;
    }

    static byte[] Inv(byte[] p)
    {
        byte[] q = new byte[p.Length];
        for (int i = 0; i < p.Length; i++) q[p[i]] = (byte)i;
        return q;
    }

    // ---------- 密钥派生 ----------
    public class Ctx
    {
        public byte[][] P = new byte[3][], Q = new byte[3][], Refs = new byte[4][];
        public byte[] S1, S2, S1i, S2i, Pub, MacKey, Priv;
        public int Off0, Off1, Off2, Base0, Base1, Base2;
    }

    public static byte[] PrivCheck(byte[] priv)
    {
        byte[] d = H384(priv, Encoding.ASCII.GetBytes("cbe10-priv-check"));
        byte[] r = new byte[8]; Buffer.BlockCopy(d, 0, r, 0, 8); return r;
    }

    public static Ctx DeriveSecret(byte[] seed, byte[] priv)
    {
        byte[] ikm = Cat(seed, priv);
        byte[] master = HKDF(ikm, SALT, Encoding.ASCII.GetBytes("master"), 32);
        var c = new Ctx();
        for (int r = 0; r < 3; r++)
        {
            c.P[r] = MakePerm(256, new BStream(master, "rotor" + r));
            c.Q[r] = Inv(c.P[r]);
        }
        c.S1 = MakePerm(256, new BStream(master, "sbox1"));
        c.S2 = MakePerm(256, new BStream(master, "sbox2"));
        c.S1i = Inv(c.S1); c.S2i = Inv(c.S2);
        for (int r = 0; r < 4; r++)
            c.Refs[r] = MakeReflector(new BStream(master, "reflect" + r));
        byte[] pos = new BStream(master, "pos").Read(8);
        c.Off0 = pos[0]; c.Off1 = pos[1]; c.Off2 = pos[2];
        c.Base0 = pos[3]; c.Base1 = pos[4]; c.Base2 = pos[5];
        c.MacKey = HKDF(ikm, SALT, Encoding.ASCII.GetBytes("mac-key"), 32);
        c.Priv = priv;
        c.Pub = KdfStream(ikm, SALT, Encoding.ASCII.GetBytes("public-book"), PUBLEN);
        return c;
    }

    class FileKey { public byte[] Mix, LenMask, WkSalt; }

    static FileKey DeriveFile(Ctx c, byte[] iv)
    {
        byte[] master = HKDF(Cat(c.MacKey, c.Priv), iv, Encoding.ASCII.GetBytes("file-seed"), 32);
        var fk = new FileKey();
        fk.Mix = new BStream(master, "mix").Read(16);
        fk.LenMask = HKDF(Cat(c.MacKey, iv), SALT, Encoding.ASCII.GetBytes("len-mask"), 8);
        fk.WkSalt = new BStream(master, "wk-salt").Read(WORD);
        return fk;
    }

    // ---------- 单字 ----------
    static void WordKey(byte[] pub, int pi, int k, byte[] S1, byte[] wks, byte[] v)
    {
        long kk = k;
        for (int i = 0; i < WORD; i++)
            v[i] = (byte)(pub[pi + i] ^ (int)((kk >> (8 * i)) & 255) ^ wks[i]);
        int acc = 0;
        for (int r = 0; r < 2; r++)
            for (int i = 0; i < WORD; i++) { acc = S1[acc ^ v[i]]; v[i] = (byte)acc; }
    }

    static void Enigma(byte[] seg, byte[] enc, byte[] wk, Ctx c)
    {
        byte[] p0 = c.P[0], p1 = c.P[1], p2 = c.P[2];
        byte[] q0 = c.Q[0], q1 = c.Q[1], q2 = c.Q[2];
        byte[] rf = c.Refs[wk[3] & 3];
        int pos0 = (c.Base0 + wk[0] + wk[4]) & 255;
        int pos1 = (c.Base1 + wk[1] + wk[5]) & 255;
        int pos2 = (c.Base2 + wk[2] + wk[6]) & 255;
        int o0 = c.Off0, o1 = c.Off1, o2 = c.Off2;
        for (int i = 0; i < WORD; i++)
        {
            int a0 = (pos0 + o0) & 255, a1 = (pos1 + o1) & 255, a2 = (pos2 + o2) & 255;
            int x = seg[i];
            x = (p0[(x + a0) & 255] - a0) & 255;
            x = (p1[(x + a1) & 255] - a1) & 255;
            x = (p2[(x + a2) & 255] - a2) & 255;
            x = rf[x];
            x = (q2[(x + a2) & 255] - a2) & 255;
            x = (q1[(x + a1) & 255] - a1) & 255;
            x = (q0[(x + a0) & 255] - a0) & 255;
            enc[i] = (byte)x;
            if (++pos0 == 256) { pos0 = 0; if (++pos1 == 256) { pos1 = 0; if (++pos2 == 256) pos2 = 0; } }
        }
    }

    // 字内混合：双向 S 盒链
    static void MixWord(byte[] w, byte[] S2)
    {
        int prev = 0x5a;
        for (int i = 0; i < WORD; i++) { prev = S2[w[i] ^ prev]; w[i] = (byte)prev; }
        prev = 0x3c;
        for (int i = WORD - 1; i >= 0; i--) { prev = S2[w[i] ^ prev]; w[i] = (byte)prev; }
    }
    static void MixWordInv(byte[] w, byte[] S2i)
    {
        for (int i = 0; i < WORD; i++)
        {
            int nxt = i + 1 < WORD ? w[i + 1] : 0x3c;
            w[i] = (byte)(S2i[w[i]] ^ nxt);
        }
        for (int i = WORD - 1; i >= 0; i--)
        {
            int prv = i - 1 >= 0 ? w[i - 1] : 0x5a;
            w[i] = (byte)(S2i[w[i]] ^ prv);
        }
    }

    // ---------- 整块 ----------
    static void Transform(byte[] src, byte[] dst, int n, int bi, Ctx c, FileKey fk, bool inverse)
    {
        int baseK = bi * WPB;
        byte[] seg = new byte[WORD], wk = new byte[WORD], enc = new byte[WORD];
        for (int off = 0; off < n; off += WORD)
        {
            int m = Math.Min(WORD, n - off);
            for (int i = 0; i < WORD; i++) seg[i] = i < m ? src[off + i] : (byte)0;
            int k = baseK + off / WORD;
            WordKey(c.Pub, (k % PUBW) * WORD, k, c.S1, fk.WkSalt, wk);
            if (inverse)
            {
                if (m == WORD) MixWordInv(seg, c.S2i);
                Enigma(seg, enc, wk, c);
                for (int i = 0; i < m; i++) dst[off + i] = enc[i];
            }
            else
            {
                Enigma(seg, enc, wk, c);
                if (m == WORD) MixWord(enc, c.S2);
                for (int i = 0; i < m; i++) dst[off + i] = enc[i];
            }
        }
    }

    static byte[] MixFwdBlock(byte[] v, int init, byte[] S)
    {
        byte[] o = new byte[v.Length]; int acc = init;
        for (int i = 0; i < v.Length; i++) { acc = S[acc ^ v[i]]; o[i] = (byte)acc; }
        return o;
    }
    static byte[] MixFwdBlockInv(byte[] y, int init, byte[] Si)
    {
        byte[] o = new byte[y.Length]; int prev = init;
        for (int i = 0; i < y.Length; i++) { o[i] = (byte)(Si[y[i]] ^ prev); prev = y[i]; }
        return o;
    }
    static byte[] MixBwdBlock(byte[] v, byte[] S)
    {
        int n = v.Length; byte[] o = new byte[n]; int acc = 0;
        for (int i = n - 1; i >= 0; i--) { acc = S[acc ^ v[i]]; o[i] = (byte)acc; }
        return o;
    }
    static byte[] MixBwdBlockInv(byte[] y, byte[] Si)
    {
        int n = y.Length; byte[] o = new byte[n]; int prev = 0;
        for (int i = n - 1; i >= 0; i--) { o[i] = (byte)(Si[y[i]] ^ prev); prev = y[i]; }
        return o;
    }

    // ---------- 对外 ----------
    public static byte[] Encrypt(byte[] plain, byte[] seed, byte[] priv, byte[] iv)
    {
        if (iv == null) { iv = new byte[32]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(iv); }
        Ctx c = DeriveSecret(seed, priv);
        FileKey fk = DeriveFile(c, iv);

        int n = plain.Length;
        int nb = Math.Max(1, (n + BLOCK - 1) / BLOCK);
        byte[] body = new byte[n];
        Parallel.For(0, nb, b =>
        {
            int st = b * BLOCK, len = Math.Min(BLOCK, n - st);
            byte[] chunk = new byte[len];
            Buffer.BlockCopy(plain, st, chunk, 0, len);
            byte[] t = new byte[len];
            Transform(chunk, t, len, b, c, fk, false);
            byte[] x = MixFwdBlock(t, (fk.Mix[3] + b) & 255, c.S1);
            byte[] y = MixBwdBlock(x, c.S2);
            Buffer.BlockCopy(y, 0, body, st, len);
        });

        byte[] hdr = new byte[HDR];
        Buffer.BlockCopy(MAGIC, 0, hdr, 0, 4);
        hdr[4] = 10; hdr[5] = 0;
        hdr[6] = 0; hdr[7] = 0;
        byte[] lenb = BitConverter.GetBytes((ulong)n);
        if (BitConverter.IsLittleEndian) Array.Reverse(lenb);
        for (int i = 0; i < 8; i++) hdr[8 + i] = (byte)(lenb[i] ^ fk.LenMask[i]);
        Buffer.BlockCopy(iv, 0, hdr, 16, 32);
        Buffer.BlockCopy(PrivCheck(priv), 0, hdr, 48, 8);

        byte[] data = Cat(hdr, body);
        return Cat(data, H256(c.MacKey, data));
    }

    public static byte[] Decrypt(byte[] blob, byte[] seed, byte[] priv)
    {
        if (blob.Length < HDR + TAG) throw new Exception("文件太短");
        for (int i = 0; i < 4; i++) if (blob[i] != MAGIC[i]) throw new Exception("不是 CBEA 密文（v10）");
        if (blob[4] != 10) throw new Exception("版本不支持: " + blob[4]);

        byte[] chk = PrivCheck(priv);
        for (int i = 0; i < 8; i++)
            if (blob[48 + i] != chk[i]) throw new Exception("私钥不正确");

        Ctx c = DeriveSecret(seed, priv);
        int dl = blob.Length - TAG;
        byte[] data = new byte[dl];
        Buffer.BlockCopy(blob, 0, data, 0, dl);
        byte[] tag = new byte[TAG];
        Buffer.BlockCopy(blob, dl, tag, 0, TAG);
        byte[] calc = H256(c.MacKey, data);
        int diff = 0;
        for (int i = 0; i < TAG; i++) diff |= calc[i] ^ tag[i];
        if (diff != 0) throw new Exception("HMAC 校验失败：种子不正确，或密文被篡改");

        byte[] iv = new byte[32];
        Buffer.BlockCopy(blob, 16, iv, 0, 32);
        FileKey fk = DeriveFile(c, iv);

        ulong n = 0;
        for (int i = 0; i < 8; i++) n = (n << 8) | (byte)(blob[8 + i] ^ fk.LenMask[i]);
        int orig = (int)n;
        if (dl - HDR != orig) throw new Exception("密文体长度与头部记录不符");

        int nb = Math.Max(1, (orig + BLOCK - 1) / BLOCK);
        byte[] outp = new byte[orig];
        Parallel.For(0, nb, b =>
        {
            int st = b * BLOCK, len = Math.Min(BLOCK, orig - st);
            byte[] cb = new byte[len];
            Buffer.BlockCopy(data, HDR + st, cb, 0, len);
            byte[] x = MixBwdBlockInv(cb, c.S2i);
            byte[] t = MixFwdBlockInv(x, (fk.Mix[3] + b) & 255, c.S1i);
            byte[] o = new byte[len];
            Transform(t, o, len, b, c, fk, true);
            Buffer.BlockCopy(o, 0, outp, st, len);
        });
        return outp;
    }

    public static byte[] GenSeed() { byte[] s = new byte[32]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(s); return s; }
    public static byte[] GenPriv() { byte[] s = new byte[16]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(s); return s; }
}

// ================= 命令行外壳 =================
static class Program
{
    static string ExeDir { get { return AppDomain.CurrentDomain.BaseDirectory; } }
    static bool NoPause;

    static int Main(string[] argv)
    {
        try
        {
            return Run(new List<string>(argv));
        }
        catch (Exception ex)
        {
            Console.WriteLine();
            Console.WriteLine("出错: " + ex.Message);
            Pause();
            return 1;
        }
    }

    static int Run(List<string> a)
    {
        Console.Title = "密码本 v10";
        string seedPath = null, privHex = null, ivHex = null;
        var pos = new List<string>();
        for (int i = 0; i < a.Count; i++)
        {
            string s = a[i];
            if (s == "-seed" && i + 1 < a.Count) { seedPath = a[++i]; continue; }
            if (s == "-priv" && i + 1 < a.Count) { privHex = a[++i]; continue; }
            if (s == "-iv" && i + 1 < a.Count) { ivHex = a[++i]; continue; }
            if (s == "-y" || s == "-q") { NoPause = true; continue; }
            pos.Add(s);
        }

        if (pos.Count == 0) return Interactive(seedPath);

        string act = null, target = pos[0], outPath = pos.Count > 1 ? pos[1] : null;
        if (pos[0] == "enc" || pos[0] == "dec" || pos[0] == "gen")
        {
            act = pos[0]; target = pos.Count > 1 ? pos[1] : null;
            outPath = pos.Count > 2 ? pos[2] : null;
        }

        if (act == "gen") return Gen(seedPath);
        if (target == null) throw new Exception("没有指定文件");

        target = target.Trim().Trim('"');
        if (act == null) act = target.EndsWith(".cbe10", StringComparison.OrdinalIgnoreCase) ? "dec" : "enc";

        return act == "dec" ? DoDecrypt(target, outPath, seedPath, privHex) : DoEncrypt(target, outPath, seedPath, privHex, ivHex);
    }

    static int DoEncrypt(string src, string dst, string seedPath, string privHex, string ivHex)
    {
        if (!File.Exists(src)) throw new Exception("找不到文件: " + src);
        if (dst == null) dst = src + ".cbe10";
        byte[] seed = LoadSeed(ref seedPath);
        byte[] priv = GetPriv(ref privHex);
        byte[] iv = null;
        if (ivHex != null)
        {
            if (!Regex.IsMatch(ivHex, "^[0-9a-fA-F]{64}$")) throw new Exception("IV 必须是 64 位十六进制");
            iv = HexToBytes(ivHex);
        }

        byte[] plain = File.ReadAllBytes(src);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        byte[] blob = V10Core.Encrypt(plain, seed, priv, iv);
        sw.Stop();
        File.WriteAllBytes(dst, blob);

        Console.WriteLine();
        Console.WriteLine(string.Format("加密完成  {0:N0} -> {1:N0} 字节   {2:N2} 秒   {3:N1} MB/s",
            plain.Length, blob.Length, sw.Elapsed.TotalSeconds, plain.Length / 1048576.0 / Math.Max(0.0001, sw.Elapsed.TotalSeconds)));
        Console.WriteLine("密文 SHA256: " + ToHex(Sha256(blob)));
        Console.WriteLine("输出: " + dst);
        Pause();
        return 0;
    }

    static int DoDecrypt(string src, string dst, string seedPath, string privHex)
    {
        if (!File.Exists(src)) throw new Exception("找不到文件: " + src);
        if (dst == null) dst = DefaultPlainName(src);
        byte[] seed = LoadSeed(ref seedPath);
        byte[] priv = GetPriv(ref privHex);

        byte[] blob = File.ReadAllBytes(src);
        byte[] plain;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try { plain = V10Core.Decrypt(blob, seed, priv); }
        catch (Exception ex) { sw.Stop(); Console.WriteLine(); Console.WriteLine("解密失败: " + ex.Message); Pause(); return 1; }
        sw.Stop();
        File.WriteAllBytes(dst, plain);

        Console.WriteLine();
        Console.WriteLine(string.Format("解密完成  {0:N0} -> {1:N0} 字节   {2:N2} 秒   {3:N1} MB/s",
            blob.Length, plain.Length, sw.Elapsed.TotalSeconds, plain.Length / 1048576.0 / Math.Max(0.0001, sw.Elapsed.TotalSeconds)));
        Console.WriteLine("明文 SHA256: " + ToHex(Sha256(plain)));
        Console.WriteLine("输出: " + dst);
        Pause();
        return 0;
    }

    static int Gen(string seedPath)
    {
        if (seedPath == null) seedPath = Path.Combine(ExeDir, "种子_v10.txt");
        byte[] seed = V10Core.GenSeed();
        byte[] priv = V10Core.GenPriv();
        string seedHex = ToHex(seed), privHex = ToHex(priv);

        var sb = new StringBuilder();
        sb.AppendLine("密码本 v10 主密钥种子（256 bit）");
        sb.AppendLine("这一行是钥匙一，可以放密码管理器 / 网盘 / U 盘。");
        sb.AppendLine("钥匙二（私钥）不在这里，需要单独保管。");
        sb.AppendLine();
        sb.AppendLine(seedHex);
        File.WriteAllText(seedPath, sb.ToString(), new UTF8Encoding(false));

        Console.WriteLine();
        Console.WriteLine("种子已写入: " + seedPath);
        Console.WriteLine();
        Console.WriteLine("================ 私钥（只显示这一次）================");
        Console.WriteLine("  " + privHex);
        Console.WriteLine("======================================================");
        Console.WriteLine("  立刻抄到纸上或另一台设备。本工具不会再保存它，");
        Console.WriteLine("  丢了这 32 位，文件就永久打不开了。");
        Pause();
        return 0;
    }

    static int Interactive(string seedPath)
    {
        Console.WriteLine();
        Console.WriteLine("================= 密码本 v10 =================");
        Console.WriteLine("  1  加密文件");
        Console.WriteLine("  2  解密文件");
        Console.WriteLine("  3  生成新钥匙（种子 + 私钥）");
        Console.WriteLine("  0  退出");
        Console.WriteLine("=============================================");
        Console.Write("选择: ");
        string c = (Console.ReadLine() ?? "").Trim();
        if (c == "3") return Gen(seedPath);
        if (c != "1" && c != "2") return 0;

        Console.WriteLine();
        Console.WriteLine(c == "1" ? "把要加密的文件拖进来（或粘贴完整路径）:" : "把 .cbe10 文件拖进来（或粘贴完整路径）:");
        string p = (Console.ReadLine() ?? "").Trim().Trim('"');
        if (p.Length == 0) return 0;
        if (c == "1") return DoEncrypt(p, null, seedPath, null, null);
        return DoDecrypt(p, null, seedPath, null);
    }

    // ---------- 输入辅助 ----------
    static byte[] LoadSeed(ref string seedPath)
    {
        if (seedPath != null)
        {
            seedPath = seedPath.Trim().Trim('"');
            if (!File.Exists(seedPath)) throw new Exception("找不到种子文件: " + seedPath);
            return ParseSeed(seedPath);
        }

        string cand = Path.Combine(ExeDir, "种子_v10.txt");
        if (File.Exists(cand)) { seedPath = cand; return ParseSeed(cand); }

        var found = new List<string>();
        foreach (var f in Directory.GetFiles(ExeDir, "*.txt"))
        {
            try { ParseSeed(f); found.Add(f); } catch { }
        }
        if (found.Count == 1) { seedPath = found[0]; return ParseSeed(found[0]); }

        Console.WriteLine();
        Console.WriteLine("程序旁边没找到 种子_v10.txt。");
        Console.Write("种子文件路径: ");
        string q = (Console.ReadLine() ?? "").Trim().Trim('"');
        if (q.Length == 0) throw new Exception("没有种子文件，无法继续");
        if (!File.Exists(q)) throw new Exception("找不到种子文件: " + q);
        seedPath = q;
        return ParseSeed(q);
    }

    static byte[] ParseSeed(string path)
    {
        foreach (var raw in File.ReadAllLines(path, new UTF8Encoding(false)))
        {
            string s = raw.Trim().Trim('\uFEFF');
            if (Regex.IsMatch(s, "^[0-9a-fA-F]{64}$")) return HexToBytes(s);
        }
        throw new Exception("种子文件里没有 64 位十六进制行: " + path);
    }

    static byte[] GetPriv(ref string privHex)
    {
        if (privHex == null)
        {
            Console.WriteLine();
            Console.WriteLine("私钥不保存在文件里，请手动输入（输入时不显示）。");
            privHex = ReadSecret("私钥: ");
        }
        privHex = privHex.Trim().Trim('"');
        if (!Regex.IsMatch(privHex, "^[0-9a-fA-F]{32}$"))
            throw new Exception("私钥格式不对，需要 32 位十六进制（128 bit）");
        return HexToBytes(privHex);
    }

    static string ReadSecret(string prompt)
    {
        Console.Write(prompt);
        if (Console.IsInputRedirected) return Console.ReadLine() ?? "";
        var sb = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo k = Console.ReadKey(true);
            if (k.Key == ConsoleKey.Enter) { Console.WriteLine(); break; }
            if (k.Key == ConsoleKey.Backspace)
            {
                if (sb.Length > 0) { sb.Length--; Console.Write("\b \b"); }
                continue;
            }
            if (k.KeyChar == '\0' || k.KeyChar == '\r' || k.KeyChar == '\n') continue;
            if (sb.Length < 64) { sb.Append(k.KeyChar); Console.Write('*'); }
        }
        return sb.ToString();
    }

    static string DefaultPlainName(string src)
    {
        string p = src;
        if (p.EndsWith(".cbe10", StringComparison.OrdinalIgnoreCase)) p = p.Substring(0, p.Length - 6);
        else p = p + ".dec";
        if (!File.Exists(p)) return p;
        string alt = p + ".restored";
        int n = 2;
        while (File.Exists(alt)) alt = p + ".restored" + n++;
        return alt;
    }

    static void Pause()
    {
        if (NoPause || Console.IsInputRedirected) return;
        Console.WriteLine();
        Console.Write("按任意键关闭 ...");
        Console.ReadKey(true);
    }

    static byte[] Sha256(byte[] b) { using (var h = SHA256.Create()) return h.ComputeHash(b); }

    static string ToHex(byte[] b)
    {
        var sb = new StringBuilder(b.Length * 2);
        foreach (var x in b) sb.Append(x.ToString("x2"));
        return sb.ToString();
    }

    static byte[] HexToBytes(string h)
    {
        byte[] b = new byte[h.Length / 2];
        for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(h.Substring(i * 2, 2), 16);
        return b;
    }
}
