#include "Crypto.h"
#include "Bytes.h"
#include <QCryptographicHash>
#include <QMessageAuthenticationCode>
#include <QList>

namespace crypto {

// ------------------------------------------------------------------ AES-128
static quint8 g_sbox[256];
static bool g_sboxReady = false;
static quint8 xtime(quint8 x) { return quint8((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }
static quint8 gmul(quint8 a, quint8 b)
{
    quint8 p = 0;
    while (b) { if (b & 1) p ^= a; a = xtime(a); b >>= 1; }
    return p;
}
static void initSbox()
{
    if (g_sboxReady) return;
    for (int i = 0; i < 256; ++i) {
        quint8 inv = 0;
        if (i) for (int j = 1; j < 256; ++j) if (gmul(quint8(i), quint8(j)) == 1) { inv = quint8(j); break; }
        quint8 x = inv, r = inv;
        for (int k = 0; k < 4; ++k) { x = quint8((x << 1) | (x >> 7)); r ^= x; }
        g_sbox[i] = r ^ 0x63;
    }
    g_sboxReady = true;
}
QByteArray aes128(const QByteArray &key, const QByteArray &block)
{
    initSbox();
    quint8 rk[176];
    for (int i = 0; i < 16; ++i) rk[i] = quint8(key[i]);
    quint8 rcon = 1;
    for (int i = 16; i < 176; i += 4) {
        quint8 t[4] = { rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1] };
        if (i % 16 == 0) {
            quint8 t0 = t[0];
            t[0] = g_sbox[t[1]] ^ rcon; t[1] = g_sbox[t[2]]; t[2] = g_sbox[t[3]]; t[3] = g_sbox[t0];
            rcon = xtime(rcon);
        }
        for (int j = 0; j < 4; ++j) rk[i + j] = rk[i - 16 + j] ^ t[j];
    }
    quint8 s[16];
    for (int i = 0; i < 16; ++i) s[i] = quint8(block[i]) ^ rk[i];
    for (int round = 1; round <= 10; ++round) {
        quint8 t[16];
        for (int i = 0; i < 16; ++i) t[i] = g_sbox[s[i]];
        // ShiftRows (state is column-major)
        quint8 u[16];
        for (int c = 0; c < 4; ++c)
            for (int r = 0; r < 4; ++r)
                u[c * 4 + r] = t[((c + r) % 4) * 4 + r];
        if (round < 10) {
            for (int c = 0; c < 4; ++c) {
                quint8 *p = u + c * 4;
                quint8 a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
                p[0] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
                p[1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
                p[2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
                p[3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
            }
        }
        for (int i = 0; i < 16; ++i) s[i] = u[i] ^ rk[round * 16 + i];
    }
    return QByteArray(reinterpret_cast<const char *>(s), 16);
}

QByteArray hmacSha256(const QByteArray &key, const QByteArray &msg)
{
    return QMessageAuthenticationCode::hash(msg, key, QCryptographicHash::Sha256);
}
QByteArray sha256(const QByteArray &msg) { return QCryptographicHash::hash(msg, QCryptographicHash::Sha256); }

QByteArray kdf(const QByteArray &key, quint8 fc, const QList<QByteArray> &params)
{
    QByteArray s;
    s.append(char(fc));
    for (const QByteArray &p : params) { s.append(p); bytes::put16(s, quint16(p.size())); }
    return hmacSha256(key, s);
}

// ------------------------------------------------------------------ Milenage
QByteArray opcFromOp(const QByteArray &k, const QByteArray &op)
{
    return bytes::xored(aes128(k, op), op);
}
static QByteArray rot(const QByteArray &in, int bitsLeft)
{
    int by = bitsLeft / 8;
    QByteArray r(16, 0);
    for (int i = 0; i < 16; ++i) r[i] = in[(i + by) % 16];
    return r;
}
MilenageOut milenage(const QByteArray &k, const QByteArray &opc, const QByteArray &rand,
                     const QByteArray &sqn, const QByteArray &amf)
{
    using bytes::xored;
    MilenageOut o;
    QByteArray temp = aes128(k, xored(rand, opc));
    // f1 / f1*
    QByteArray in1 = sqn + amf + sqn + amf;
    QByteArray x = xored(temp, rot(xored(in1, opc), 64)); // c1 = 0, r1 = 64
    QByteArray out1 = xored(aes128(k, x), opc);
    o.macA = out1.left(8);
    o.macS = out1.mid(8, 8);
    auto fx = [&](int r, quint8 c) {
        QByteArray t = rot(xored(temp, opc), r);
        t[15] = char(quint8(t[15]) ^ c);
        return xored(aes128(k, t), opc);
    };
    QByteArray out2 = fx(0, 1);
    o.res = out2.mid(8, 8);
    o.ak = out2.left(6);
    o.ck = fx(32, 2);
    o.ik = fx(64, 4);
    o.akStar = fx(96, 8).left(6);
    return o;
}

// ------------------------------------------------------------------ 5GS keys
QString servingNetworkName(const QString &mcc, const QString &mnc)
{
    return QString("5G:mnc%1.mcc%2.3gppnetwork.org").arg(mnc.rightJustified(3, '0'), mcc);
}
QByteArray kausf(const QByteArray &ck, const QByteArray &ik, const QString &snn, const QByteArray &sqnXorAk)
{
    return kdf(ck + ik, 0x6A, { snn.toLatin1(), sqnXorAk });
}
QByteArray resStar(const QByteArray &ck, const QByteArray &ik, const QString &snn, const QByteArray &rand, const QByteArray &res)
{
    return kdf(ck + ik, 0x6B, { snn.toLatin1(), rand, res }).right(16);
}
QByteArray kseaf(const QByteArray &kausf_, const QString &snn) { return kdf(kausf_, 0x6C, { snn.toLatin1() }); }
QByteArray kamf(const QByteArray &kseaf_, const QString &supiDigits, const QByteArray &abba)
{
    return kdf(kseaf_, 0x6D, { supiDigits.toLatin1(), abba });
}
QByteArray nasKey5g(const QByteArray &kamf_, quint8 algType, quint8 algId)
{
    return kdf(kamf_, 0x69, { QByteArray(1, char(algType)), QByteArray(1, char(algId)) }).right(16);
}
QByteArray kgnb(const QByteArray &kamf_, quint32 ulCount)
{
    QByteArray c; bytes::put32(c, ulCount);
    return kdf(kamf_, 0x6E, { c, QByteArray(1, char(0x01)) });
}

// ------------------------------------------------------------------ EPS keys
QByteArray kasme(const QByteArray &ck, const QByteArray &ik, const QByteArray &plmn, const QByteArray &sqnXorAk)
{
    return kdf(ck + ik, 0x10, { plmn, sqnXorAk });
}
QByteArray nasKeyEps(const QByteArray &kasme_, quint8 algType, quint8 algId)
{
    return kdf(kasme_, 0x15, { QByteArray(1, char(algType)), QByteArray(1, char(algId)) }).right(16);
}
QByteArray kenb(const QByteArray &kasme_, quint32 ulCount)
{
    QByteArray c; bytes::put32(c, ulCount);
    return kdf(kasme_, 0x11, { c });
}

// ------------------------------------------------------------------ NAS algorithms
static QByteArray cmac(const QByteArray &key, const QByteArray &msg)
{
    auto dbl = [](const QByteArray &in) {
        QByteArray r(16, 0);
        for (int i = 0; i < 16; ++i)
            r[i] = char((quint8(in[i]) << 1) | (i < 15 ? (quint8(in[i + 1]) >> 7) : 0));
        if (quint8(in[0]) & 0x80) r[15] = char(quint8(r[15]) ^ 0x87);
        return r;
    };
    QByteArray k1 = dbl(aes128(key, QByteArray(16, 0)));
    QByteArray k2 = dbl(k1);
    int n = (msg.size() + 15) / 16;
    bool complete = n > 0 && msg.size() % 16 == 0;
    if (n == 0) n = 1;
    QByteArray last = msg.mid((n - 1) * 16);
    if (complete) last = bytes::xored(last, k1);
    else { last.append(char(0x80)); while (last.size() < 16) last.append(char(0)); last = bytes::xored(last, k2); }
    QByteArray x(16, 0);
    for (int i = 0; i < n - 1; ++i) x = aes128(key, bytes::xored(x, msg.mid(i * 16, 16)));
    return aes128(key, bytes::xored(x, last));
}
static QByteArray ivHeader(quint32 count, quint8 bearer, quint8 dir)
{
    QByteArray h;
    bytes::put32(h, count);
    h.append(char(((bearer & 0x1f) << 3) | ((dir & 1) << 2)));
    h.append(QByteArray(3, 0));
    return h;
}
bool algSupported(int alg) { return alg == 0 || alg == 2; }

QByteArray nasMac(int alg, const QByteArray &key, quint32 count, quint8 bearer, quint8 dir, const QByteArray &msg)
{
    if (alg == 2) return cmac(key, ivHeader(count, bearer, dir) + msg).left(4);
    return QByteArray(4, 0);
}
QByteArray nasCipher(int alg, const QByteArray &key, quint32 count, quint8 bearer, quint8 dir, const QByteArray &msg)
{
    if (alg != 2) return msg;
    QByteArray ctr = ivHeader(count, bearer, dir) + QByteArray(8, 0);
    QByteArray out = msg;
    for (int off = 0; off < msg.size(); off += 16) {
        QByteArray ks = aes128(key, ctr);
        for (int i = 0; i < 16 && off + i < msg.size(); ++i) out[off + i] = char(out[off + i] ^ ks[i]);
        for (int i = 15; i >= 0; --i) { ctr[i] = char(quint8(ctr[i]) + 1); if (ctr[i] != 0) break; }
    }
    return out;
}

} // namespace crypto
