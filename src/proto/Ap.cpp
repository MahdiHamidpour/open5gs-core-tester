#include "Ap.h"
#include "core/Aper.h"

QByteArray apEncodeContainer(const QList<ApIe> &ies)
{
    AperWriter w;
    w.bit(false);                         // extension marker of the message SEQUENCE
    w.constrainedInt(ies.size(), 0, 65535);
    for (const ApIe &ie : ies) {
        w.constrainedInt(ie.id, 0, 65535);
        w.bits(quint64(ie.crit), 2);
        w.openType(ie.value);
    }
    return w.finish();
}

QList<ApIe> apDecodeContainer(const QByteArray &b, bool *ok)
{
    QList<ApIe> ies;
    AperReader r(b);
    r.bit();
    int n = int(r.constrainedInt(0, 65535));
    for (int i = 0; i < n && r.ok(); ++i) {
        ApIe ie;
        ie.id = int(r.constrainedInt(0, 65535));
        ie.crit = int(r.bits(2));
        ie.value = r.openType();
        if (r.ok()) ies.append(ie);
    }
    if (ok) *ok = r.ok();
    return ies;
}

QByteArray apEncode(const ApPdu &pdu)
{
    AperWriter w;
    w.bit(false);                         // CHOICE extension marker
    w.bits(quint64(pdu.type), 2);
    w.constrainedInt(pdu.proc, 0, 255);
    w.bits(quint64(pdu.crit), 2);
    w.openType(apEncodeContainer(pdu.ies));
    return w.finish();
}

ApPdu apDecode(const QByteArray &b)
{
    ApPdu p;
    AperReader r(b);
    if (r.bit()) return p;
    p.type = int(r.bits(2));
    p.proc = int(r.constrainedInt(0, 255));
    p.crit = int(r.bits(2));
    QByteArray body = r.openType();
    if (!r.ok()) return p;
    bool ok = false;
    p.ies = apDecodeContainer(body, &ok);
    p.valid = ok;
    return p;
}

QString apTypeName(int type)
{
    switch (type) {
    case 0: return "initiatingMessage";
    case 1: return "successfulOutcome";
    case 2: return "unsuccessfulOutcome";
    }
    return "unknown";
}
QString apCritName(int crit)
{
    switch (crit) { case 0: return "reject"; case 1: return "ignore"; case 2: return "notify"; }
    return "?";
}
