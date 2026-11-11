#include "S1ap.h"
#include "ApNames.h"
#include "core/Aper.h"

namespace s1ap {

static const qint64 kMaxMmeId = 4294967295LL;
static const qint64 kMaxEnbId = 16777215LL;

QByteArray encMmeUeId(quint32 id) { AperWriter w; w.constrainedInt(id, 0, kMaxMmeId); return w.finish(); }
QByteArray encEnbUeId(quint32 id) { AperWriter w; w.constrainedInt(id, 0, kMaxEnbId); return w.finish(); }
static QByteArray encNas(const QByteArray &nas) { AperWriter w; w.octetStringUnc(nas); return w.finish(); }
static QByteArray plmnOf(const CoreConfig &c) { return bytes::plmn(c.mcc, c.mnc); }
static QByteArray tacOf(const CoreConfig &c) { QByteArray t; bytes::put16(t, quint16(c.tac)); return t; }

static QByteArray encTai(const CoreConfig &c)
{
    AperWriter w;
    w.bit(false); w.bit(false);
    w.octetStringFixed(plmnOf(c));
    w.octetStringFixed(tacOf(c));
    return w.finish();
}
static QByteArray encCgi(const CoreConfig &c)
{
    AperWriter w;
    w.bit(false); w.bit(false);
    w.octetStringFixed(plmnOf(c));
    quint32 cell = ((c.enbId & 0xfffff) << 8) | (c.cellId & 0xff);
    QByteArray b; bytes::put32(b, cell << 4);
    w.bitStringFixed(b, 28);
    return w.finish();
}
static QByteArray encCause(int group, int value, int rootCount)
{
    AperWriter w;
    w.bit(false);
    w.bits(quint64(group), 3);
    w.enumerated(value, rootCount, true);
    return w.finish();
}
static QByteArray encSupportedTas(const CoreConfig &c)
{
    AperWriter w;
    w.constrainedInt(1, 1, 256);
    w.bit(false); w.bit(false);
    w.octetStringFixed(tacOf(c));
    w.constrainedInt(1, 1, 6);
    w.octetStringFixed(plmnOf(c));
    return w.finish();
}
static QByteArray build(int type, int proc, int crit, const QList<ApIe> &ies)
{
    ApPdu p; p.type = type; p.proc = proc; p.crit = crit; p.ies = ies;
    return apEncode(p);
}
static ApIe ie(int id, int crit, const QByteArray &v) { ApIe i; i.id = id; i.crit = crit; i.value = v; return i; }

static void putErabId(AperWriter &w, int id) { w.bit(false); w.constrainedInt(id, 0, 15); }

// SEQUENCE OF ProtocolIE-SingleContainer
static QByteArray encSingleList(int itemId, int crit, const QList<QByteArray> &items)
{
    AperWriter w;
    w.constrainedInt(items.size(), 1, 256);
    for (const QByteArray &v : items) {
        w.constrainedInt(itemId, 0, 65535);
        w.bits(quint64(crit), 2);
        w.openType(v);
    }
    return w.finish();
}
static QByteArray encErabTnlList(int itemId, const QList<ErabTnl> &erabs)
{
    QList<QByteArray> items;
    for (const ErabTnl &e : erabs) {
        AperWriter w;
        w.bit(false); w.bit(false);
        putErabId(w, e.erabId);
        w.bitString(e.enbAddr, 32, 1, 160, true);
        QByteArray teid; bytes::put32(teid, e.enbTeid);
        w.octetStringFixed(teid);
        items << w.finish();
    }
    return encSingleList(itemId, Ignore, items);
}

// ------------------------------------------------------------ messages
QByteArray s1SetupRequest(const CoreConfig &c)
{
    AperWriter g;
    g.bit(false); g.bit(false);
    g.octetStringFixed(plmnOf(c));
    g.bit(false); g.bits(0, 1);                    // ENB-ID: macroENB-ID
    QByteArray id; bytes::put24(id, (c.enbId & 0xfffff) << 4);
    g.bitStringFixed(id, 20);
    AperWriter name; name.printableString(c.nodeName.toLatin1().left(150), 1, 150, true);
    AperWriter drx; drx.enumerated(2, 4, true);
    return build(ApPdu::Initiating, S1Setup, Reject, {
        ie(Global_ENB_ID, Reject, g.finish()),
        ie(eNBname, Ignore, name.finish()),
        ie(SupportedTAs, Reject, encSupportedTas(c)),
        ie(DefaultPagingDRX, Ignore, drx.finish()) });
}

QByteArray reset(const CoreConfig &)
{
    AperWriter rt; rt.bit(false); rt.bits(0, 1); rt.enumerated(0, 1, true);
    return build(ApPdu::Initiating, Reset, Reject, {
        ie(Cause, Ignore, encCause(4, 5, 6)),     // misc: unspecified
        ie(ResetType, Reject, rt.finish()) });
}

QByteArray enbConfigurationUpdate(const CoreConfig &c)
{
    return build(ApPdu::Initiating, ENBConfigurationUpdate, Reject, {
        ie(SupportedTAs, Reject, encSupportedTas(c)) });
}

QByteArray initialUeMessage(const CoreConfig &c, quint32 enbUeId, const QByteArray &nas, int rrcCause, const QByteArray &sTmsi)
{
    QList<ApIe> ies;
    AperWriter cause; cause.enumerated(rrcCause, 5, true);
    ies << ie(eNB_UE_S1AP_ID, Reject, encEnbUeId(enbUeId))
        << ie(NAS_PDU, Reject, encNas(nas))
        << ie(TAI, Reject, encTai(c))
        << ie(EUTRAN_CGI, Ignore, encCgi(c))
        << ie(RRC_Establishment_Cause, Ignore, cause.finish());
    if (sTmsi.size() == 5) {
        AperWriter w;
        w.bit(false); w.bit(false);
        w.octetStringFixed(sTmsi.left(1));
        w.octetStringFixed(sTmsi.mid(1, 4));
        ies << ie(S_TMSI, Reject, w.finish());
    }
    return build(ApPdu::Initiating, InitialUEMessage, Ignore, ies);
}

QByteArray uplinkNasTransport(const CoreConfig &c, quint32 mmeUeId, quint32 enbUeId, const QByteArray &nas)
{
    return build(ApPdu::Initiating, UplinkNASTransport, Ignore, {
        ie(MME_UE_S1AP_ID, Reject, encMmeUeId(mmeUeId)),
        ie(eNB_UE_S1AP_ID, Reject, encEnbUeId(enbUeId)),
        ie(NAS_PDU, Reject, encNas(nas)),
        ie(EUTRAN_CGI, Ignore, encCgi(c)),
        ie(TAI, Ignore, encTai(c)) });
}

static QList<ApIe> ids(quint32 mmeUeId, quint32 enbUeId, int crit)
{
    return { ie(MME_UE_S1AP_ID, crit, encMmeUeId(mmeUeId)), ie(eNB_UE_S1AP_ID, crit, encEnbUeId(enbUeId)) };
}

QByteArray initialContextSetupResponse(quint32 mmeUeId, quint32 enbUeId, const QList<ErabTnl> &erabs)
{
    QList<ApIe> l = ids(mmeUeId, enbUeId, Ignore);
    l << ie(E_RABSetupListCtxtSURes, Ignore, encErabTnlList(E_RABSetupItemCtxtSURes, erabs));
    return build(ApPdu::Successful, InitialContextSetup, Reject, l);
}

QByteArray erabSetupResponse(quint32 mmeUeId, quint32 enbUeId, const QList<ErabTnl> &erabs)
{
    QList<ApIe> l = ids(mmeUeId, enbUeId, Ignore);
    if (!erabs.isEmpty()) l << ie(E_RABSetupListBearerSURes, Ignore, encErabTnlList(E_RABSetupItemBearerSURes, erabs));
    return build(ApPdu::Successful, E_RABSetup, Reject, l);
}

QByteArray erabReleaseResponse(quint32 mmeUeId, quint32 enbUeId, const QList<int> &erabIds)
{
    QList<QByteArray> items;
    for (int id : erabIds) { AperWriter w; w.bit(false); w.bit(false); putErabId(w, id); items << w.finish(); }
    QList<ApIe> l = ids(mmeUeId, enbUeId, Ignore);
    if (!items.isEmpty()) l << ie(E_RABReleaseListBearerRelComp, Ignore, encSingleList(E_RABReleaseItemBearerRelComp, Ignore, items));
    return build(ApPdu::Successful, E_RABRelease, Reject, l);
}

QByteArray erabModifyResponse(quint32 mmeUeId, quint32 enbUeId)
{
    return build(ApPdu::Successful, E_RABModify, Reject, ids(mmeUeId, enbUeId, Ignore));
}

QByteArray ueContextReleaseRequest(quint32 mmeUeId, quint32 enbUeId, int radioCause)
{
    QList<ApIe> l = ids(mmeUeId, enbUeId, Reject);
    l << ie(Cause, Ignore, encCause(0, radioCause, 36));
    return build(ApPdu::Initiating, UEContextReleaseRequest, Ignore, l);
}

QByteArray ueContextReleaseComplete(quint32 mmeUeId, quint32 enbUeId)
{
    return build(ApPdu::Successful, UEContextRelease, Reject, ids(mmeUeId, enbUeId, Ignore));
}

QByteArray ueCapabilityInfoIndication(quint32 mmeUeId, quint32 enbUeId, const QByteArray &cap)
{
    QList<ApIe> l = ids(mmeUeId, enbUeId, Reject);
    l << ie(UERadioCapability, Ignore, encNas(cap));
    return build(ApPdu::Initiating, UECapabilityInfoIndication, Ignore, l);
}

QByteArray errorIndication(int protocolCause)
{
    return build(ApPdu::Initiating, ErrorIndication, Ignore, { ie(Cause, Ignore, encCause(3, protocolCause, 7)) });
}

QByteArray mmeConfigurationUpdateAck() { return build(ApPdu::Successful, MMEConfigurationUpdate, Reject, {}); }

// ------------------------------------------------------------ decoders
bool decUeIds(const ApPdu &p, quint32 *mmeUeId, quint32 *enbUeId)
{
    bool any = false;
    if (const ApIe *a = p.find(MME_UE_S1AP_ID)) { AperReader r(a->value); if (mmeUeId) *mmeUeId = quint32(r.constrainedInt(0, kMaxMmeId)); any = true; }
    if (const ApIe *a = p.find(eNB_UE_S1AP_ID)) { AperReader r(a->value); if (enbUeId) *enbUeId = quint32(r.constrainedInt(0, kMaxEnbId)); any = true; }
    if (const ApIe *a = p.find(UE_S1AP_IDs)) {
        AperReader r(a->value);
        if (!r.bit()) {
            int ch = int(r.bits(1));
            if (ch == 0) {
                r.bit(); r.bit();
                quint32 mme = quint32(r.constrainedInt(0, kMaxMmeId));
                quint32 enb = quint32(r.constrainedInt(0, kMaxEnbId));
                if (mmeUeId) *mmeUeId = mme;
                if (enbUeId) *enbUeId = enb;
            } else if (mmeUeId) *mmeUeId = quint32(r.constrainedInt(0, kMaxMmeId));
            any = r.ok();
        }
    }
    return any;
}

QByteArray decNasPdu(const ApPdu &p)
{
    const ApIe *a = p.find(NAS_PDU);
    if (!a) return QByteArray();
    AperReader r(a->value);
    return r.octetStringUnc();
}

static void skipBitRate(AperReader &r) { r.constrainedInt(0, 10000000000LL); }

QList<ErabSetup> decErabSetupList(const QByteArray &ieValue, bool ctxt)
{
    QList<ErabSetup> out;
    AperReader l(ieValue);
    int n = int(l.constrainedInt(1, 256));
    for (int i = 0; i < n && l.ok(); ++i) {
        l.constrainedInt(0, 65535);
        l.bits(2);
        QByteArray item = l.openType();
        if (!l.ok()) break;
        AperReader r(item);
        ErabSetup e;
        r.bit();
        bool hasNas = true;
        if (ctxt) { hasNas = r.bit(); r.bit(); } else { r.bit(); }
        r.bit(); e.erabId = int(r.constrainedInt(0, 15));
        // E-RABLevelQoSParameters
        r.bit();
        bool hasGbr = r.bit();
        r.bit();
        e.qci = int(r.constrainedInt(0, 255));
        r.bit(); r.bit();                      // ARP: ext, iE-Extensions
        r.bits(4); r.bits(1); r.bits(1);
        if (hasGbr) { r.bit(); r.bit(); for (int k = 0; k < 4; ++k) skipBitRate(r); }
        e.sgwAddr = r.bitString(1, 160, true).left(4);
        e.sgwTeid = bytes::get32(r.octetStringFixed(4), 0);
        if (hasNas) e.nas = r.octetStringUnc();
        if (r.ok()) out.append(e);
    }
    return out;
}

QList<int> decErabReleaseList(const QByteArray &ieValue)
{
    QList<int> out;
    AperReader l(ieValue);
    int n = int(l.constrainedInt(1, 256));
    for (int i = 0; i < n && l.ok(); ++i) {
        l.constrainedInt(0, 65535);
        l.bits(2);
        QByteArray item = l.openType();
        AperReader r(item);
        r.bit(); r.bit(); r.bit();
        int id = int(r.constrainedInt(0, 15));
        if (r.ok()) out.append(id);
    }
    return out;
}

bool decPagingTmsi(const QByteArray &ieValue, QByteArray *sTmsi)
{
    AperReader r(ieValue);
    if (r.bit() || r.bits(1) != 0) return false;
    r.bit(); r.bit();
    QByteArray mmec = r.octetStringFixed(1);
    QByteArray tmsi = r.octetStringFixed(4);
    if (!r.ok()) return false;
    if (sTmsi) *sTmsi = mmec + tmsi;
    return true;
}

QString decCause(const QByteArray &ieValue)
{
    static const char *groups[] = { "radioNetwork", "transport", "nas", "protocol", "misc" };
    static const int roots[] = { 36, 2, 4, 7, 6 };
    AperReader r(ieValue);
    if (r.bit()) return "extension";
    int g = int(r.bits(3));
    if (g > 4) return "unknown";
    return QString("%1 (%2)").arg(groups[g]).arg(r.enumerated(roots[g], true));
}

// ------------------------------------------------------------ names
QString procName(int proc)
{
    for (const auto &p : s1apProcNames) if (p.first == proc) return p.second;
    return QString("proc-%1").arg(proc);
}
QString ieName(int id)
{
    for (const auto &p : s1apIeNames) if (p.first == id) return p.second;
    return QString("ie-%1").arg(id);
}

QString messageName(const ApPdu &p)
{
    switch (p.proc) {
    case S1Setup: return p.type == 0 ? "S1SetupRequest" : p.type == 1 ? "S1SetupResponse" : "S1SetupFailure";
    case InitialContextSetup: return p.type == 0 ? "InitialContextSetupRequest" : p.type == 1 ? "InitialContextSetupResponse" : "InitialContextSetupFailure";
    case E_RABSetup: return p.type == 0 ? "E-RABSetupRequest" : "E-RABSetupResponse";
    case E_RABModify: return p.type == 0 ? "E-RABModifyRequest" : "E-RABModifyResponse";
    case E_RABRelease: return p.type == 0 ? "E-RABReleaseCommand" : "E-RABReleaseResponse";
    case UEContextRelease: return p.type == 0 ? "UEContextReleaseCommand" : "UEContextReleaseComplete";
    case UEContextReleaseRequest: return "UEContextReleaseRequest";
    case Reset: return p.type == 0 ? "Reset" : "ResetAcknowledge";
    case DownlinkNASTransport: return "DownlinkNASTransport";
    case UplinkNASTransport: return "UplinkNASTransport";
    case InitialUEMessage: return "InitialUEMessage";
    case ENBConfigurationUpdate: return p.type == 0 ? "ENBConfigurationUpdate" : p.type == 1 ? "ENBConfigurationUpdateAcknowledge" : "ENBConfigurationUpdateFailure";
    case MMEConfigurationUpdate: return p.type == 0 ? "MMEConfigurationUpdate" : "MMEConfigurationUpdateAcknowledge";
    }
    QString n = procName(p.proc);
    if (p.type == 1) return n + "Acknowledge";
    if (p.type == 2) return n + "Failure";
    return n;
}

Field describe(const ApPdu &p)
{
    Field root("S1AP", messageName(p));
    root.add("PDU type", apTypeName(p.type));
    root.add("procedureCode", QString("%1 (%2)").arg(procName(p.proc)).arg(p.proc));
    root.add("criticality", apCritName(p.crit));
    Field &ies = root.add("protocolIEs", QString("%1 item(s)").arg(p.ies.size()));
    for (const ApIe &e : p.ies) {
        QString val;
        AperReader r(e.value);
        switch (e.id) {
        case MME_UE_S1AP_ID: val = QString::number(r.constrainedInt(0, kMaxMmeId)); break;
        case eNB_UE_S1AP_ID: val = QString::number(r.constrainedInt(0, kMaxEnbId)); break;
        case Cause: val = decCause(e.value); break;
        case NAS_PDU: val = bytes::toHex(r.octetStringUnc()); break;
        case MMEname: case eNBname: {
            if (!r.bit()) { int n = int(r.constrainedInt(1, 150)); r.align(); val = QString::fromLatin1(r.raw(n)); }
            break; }
        default: val = bytes::toHex(e.value); break;
        }
        Field &f = ies.add(QString("%1 (%2)").arg(ieName(e.id)).arg(e.id), val);
        f.add("criticality", apCritName(e.crit));
        f.add("raw value", bytes::toHex(e.value));
        if (e.id == E_RABToBeSetupListCtxtSUReq || e.id == E_RABToBeSetupListBearerSUReq) {
            for (const ErabSetup &s : decErabSetupList(e.value, e.id == E_RABToBeSetupListCtxtSUReq)) {
                Field &sf = f.add("E-RAB", QString::number(s.erabId));
                sf.add("QCI", QString::number(s.qci));
                sf.add("SGW S1-U address", bytes::ipv4ToString(s.sgwAddr));
                sf.add("SGW TEID", QString("0x%1").arg(s.sgwTeid, 8, 16, QChar('0')));
                if (!s.nas.isEmpty()) sf.add("NAS-PDU", bytes::toHex(s.nas));
            }
        }
    }
    return root;
}

} // namespace s1ap
