// 3GPP security primitives: AES-128, Milenage (TS 35.206), KDF (TS 33.220),
// key hierarchies for EPS (TS 33.401) and 5GS (TS 33.501), NIA2/NEA2 (= EIA2/EEA2).
// Self-contained: no OpenSSL dependency.
#pragma once
#include <QByteArray>
#include <QString>

namespace crypto {

QByteArray aes128(const QByteArray &key, const QByteArray &block);
QByteArray hmacSha256(const QByteArray &key, const QByteArray &msg);
QByteArray sha256(const QByteArray &msg);
// Generic 3GPP KDF: HMAC-SHA-256(key, FC || P0 || L0 || P1 || L1 ...)
QByteArray kdf(const QByteArray &key, quint8 fc, const QList<QByteArray> &params);

QByteArray opcFromOp(const QByteArray &k, const QByteArray &op);

struct MilenageOut {
    QByteArray macA, macS, res, ck, ik, ak, akStar;
};
MilenageOut milenage(const QByteArray &k, const QByteArray &opc, const QByteArray &rand,
                     const QByteArray &sqn, const QByteArray &amf);

// --- 5GS key hierarchy (TS 33.501 Annex A)
QString servingNetworkName(const QString &mcc, const QString &mnc);
QByteArray kausf(const QByteArray &ck, const QByteArray &ik, const QString &snn, const QByteArray &sqnXorAk);
QByteArray resStar(const QByteArray &ck, const QByteArray &ik, const QString &snn, const QByteArray &rand, const QByteArray &res);
QByteArray kseaf(const QByteArray &kausf, const QString &snn);
QByteArray kamf(const QByteArray &kseaf, const QString &supiDigits, const QByteArray &abba);
QByteArray nasKey5g(const QByteArray &kamf, quint8 algType, quint8 algId); // algType 1=enc 2=int
QByteArray kgnb(const QByteArray &kamf, quint32 ulCount);

// --- EPS key hierarchy (TS 33.401 Annex A)
QByteArray kasme(const QByteArray &ck, const QByteArray &ik, const QByteArray &plmn, const QByteArray &sqnXorAk);
QByteArray nasKeyEps(const QByteArray &kasme, quint8 algType, quint8 algId);
QByteArray kenb(const QByteArray &kasme, quint32 ulCount);

// --- NAS algorithms. alg: 0 = null, 2 = AES based (128-NIA2/EIA2, 128-NEA2/EEA2)
QByteArray nasMac(int alg, const QByteArray &key, quint32 count, quint8 bearer, quint8 dir, const QByteArray &msg);
QByteArray nasCipher(int alg, const QByteArray &key, quint32 count, quint8 bearer, quint8 dir, const QByteArray &msg);
bool algSupported(int alg);

} // namespace crypto
