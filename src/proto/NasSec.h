// NAS security context and message protection shared by EPS NAS (TS 24.301) and 5GS NAS (TS 24.501).
#pragma once
#include <QByteArray>
#include "core/Crypto.h"
#include "core/Bytes.h"

struct NasSecCtx {
    bool active = false;
    int intAlg = 0;
    int encAlg = 0;
    QByteArray kInt, kEnc;
    quint32 ulCount = 0;
    quint32 dlCount = 0;
    int ksi = 7;                 // 7 = no key available
    void reset() { *this = NasSecCtx(); }
};

struct NasProtected {
    bool isProtected = false;
    int hdr = 0;                 // security header type
    QByteArray mac;
    quint8 sn = 0;
    QByteArray payload;          // possibly ciphered inner message
};

namespace nassec {

enum Dir { Uplink = 0, Downlink = 1 };

// Builds MAC || SN || (ciphered) payload and advances the uplink counter.
inline QByteArray protectBody(NasSecCtx &ctx, const QByteArray &plain, bool cipher)
{
    quint32 count = ctx.ulCount;
    QByteArray enc = cipher ? crypto::nasCipher(ctx.encAlg, ctx.kEnc, count, 0, Uplink, plain) : plain;
    QByteArray snMsg;
    snMsg.append(char(count & 0xff));
    snMsg.append(enc);
    QByteArray mac = crypto::nasMac(ctx.intAlg, ctx.kInt, count, 0, Uplink, snMsg);
    ctx.ulCount = count + 1;
    return mac + snMsg;
}

inline quint32 estimateDlCount(const NasSecCtx &ctx, quint8 sn)
{
    quint32 count = (ctx.dlCount & ~quint32(0xff)) | sn;
    if (count + 128 < ctx.dlCount) count += 256;   // sequence number wrapped
    return count;
}

// Verifies the MAC of a downlink message and deciphers it when required.
inline bool unprotectBody(NasSecCtx &ctx, const NasProtected &in, bool ciphered, QByteArray *plain)
{
    quint32 count = estimateDlCount(ctx, in.sn);
    QByteArray snMsg;
    snMsg.append(char(in.sn));
    snMsg.append(in.payload);
    QByteArray mac = crypto::nasMac(ctx.intAlg, ctx.kInt, count, 0, Downlink, snMsg);
    bool ok = (mac == in.mac);
    if (plain) *plain = ciphered ? crypto::nasCipher(ctx.encAlg, ctx.kEnc, count, 0, Downlink, in.payload) : in.payload;
    if (ok) ctx.dlCount = count + 1;
    return ok;
}

} // namespace nassec
