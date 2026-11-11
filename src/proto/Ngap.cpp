#include "Ngap.h"
#include "ApNames.h"
#include "core/Aper.h"

namespace ngap {

static const qint64 kMaxAmfUeId = 1099511627775LL;
static const qint64 kMaxRanUeId = 4294967295LL;

// ------------------------------------------------------------ IE encoders
QByteArray encAmfUeId(quint64 id) { AperWriter w; w.constrainedInt(qint64(id), 0, kMaxAmfUeId); return w.finish(); }
QByteArray encRanUeId(quint32 id) { AperWriter w; w.constrainedInt(id, 0, kMaxRanUeId); return w.finish(); }
QByteArray encNasPdu(const QByteArray &nas) { AperWriter w; w.octetStringUnc(nas); return w.finish(); }

static QByteArray plmnOf(const CoreConfig &c) { return bytes::plmn(c.mcc, c.mnc); }
static QByteArray tacOf(const CoreConfig &c) { QByteArray t; bytes::put24(t, c.tac); return t; }

static void putSNssai(AperWriter &w, int sst, const QByteArray &sd)
{
    w.bit(false);                 // extension
    w.bit(!sd.isEmpty());         // sD present
    w.bit(false);                 // iE-Extensions
    w.octetStringFixed(QByteArray(1, char(sst)));
    if (!sd.isEmpty()) w.octetStringFixed(sd.left(3));
}

QByteArray encUserLocation(const CoreConfig &c)
{
    AperWriter w;
    w.bits(1, 2);                 // CHOICE userLocationInformationNR
    w.bit(false); w.bits(0, 2);   // ext, timeStamp, iE-Extensions
    // NR-CGI
    w.bit(false); w.bit(false);
    w.octetStringFixed(plmnOf(c));
    quint64 nci = (quint64(c.gnbId & 0xffffff) << 12) | (c.cellId & 0xfff);
    QByteArray nciBytes;
    quint64 shifted = nci << 4;   // 36 bits, left aligned in 5 octets
    for (int i = 4; i >= 0; --i) nciBytes.append(char(shifted >> (i * 8)));
    w.bitStringFixed(nciBytes, 36);
    // TAI
    w.bit(false); w.bit(false);
    w.octetStringFixed(plmnOf(c));
    w.octetStringFixed(tacOf(c));
    return w.finish();
}

QByteArray encSupportedTaList(const CoreConfig &c)
{
    AperWriter w;
    w.constrainedInt(1, 1, 256);              // one SupportedTAItem
    w.bit(false); w.bit(false);
    w.octetStringFixed(tacOf(c));
    w.constrainedInt(1, 1, 12);               // BroadcastPLMNList
    w.bit(false); w.bit(false);
    w.octetStringFixed(plmnOf(c));
    w.constrainedInt(1, 1, 1024);             // SliceSupportList
    w.bit(false); w.bit(false);
    putSNssai(w, c.sst, bytes::fromHex(c.sd));
    return w.finish();
}

static QByteArray encCause(int group, int value, int rootCount)
{
    AperWriter w;
    w.bits(quint64(group), 3);                // radioNetwork, transport, nas, protocol, misc, ext
    w.enumerated(value, rootCount, true);
    return w.finish();
}
QByteArray encCauseRadio(int value) { return encCause(0, value, 45); }
QByteArray encCauseNas(int value) { return encCause(2, value, 4); }
QByteArray encCauseMisc(int value) { return encCause(4, value, 6); }
static QByteArray encCauseProtocol(int value) { return encCause(3, value, 7); }

static QByteArray encGlobalRanNodeId(const CoreConfig &c)
{
    AperWriter w;
    w.bits(0, 2);                             // CHOICE globalGNB-ID
    w.bit(false); w.bit(false);
    w.octetStringFixed(plmnOf(c));
    w.bits(0, 1);                             // GNB-ID CHOICE gNB-ID
    QByteArray id; bytes::put24(id, c.gnbId & 0xffffff);
    w.bitString(id, 24, 22, 32, false);
    return w.finish();
}

static QByteArray encTransfer(const SessionTnl &s)
{
    AperWriter w;                             // PDUSessionResourceSetupResponseTransfer
    w.bit(false); w.bits(0, 4);
    w.bit(false); w.bit(false);               // QosFlowPerTNLInformation
    w.bits(0, 1);                             // UPTransportLayerInformation: gTPTunnel
    w.bit(false); w.bit(false);
    w.bitString(s.gnbAddr, 32, 1, 160, true);
    QByteArray teid; bytes::put32(teid, s.gnbTeid);
    w.octetStringFixed(teid);
    w.constrainedInt(1, 1, 64);               // AssociatedQosFlowList
    w.bit(false); w.bits(0, 2);
    w.bit(false); w.constrainedInt(s.qfi, 0, 63);
    return w.finish();
}

static QByteArray encSessionResList(const QList<SessionTnl> &sessions)
{
    AperWriter w;
    w.constrainedInt(sessions.size(), 1, 256);
    for (const SessionTnl &s : sessions) {
        w.bit(false); w.bit(false);
        w.constrainedInt(s.psi, 0, 255);
        w.octetStringUnc(encTransfer(s));
    }
    return w.finish();
}

static QByteArray build(int type, int proc, int crit, const QList<ApIe> &ies)
{
    ApPdu p; p.type = type; p.proc = proc; p.crit = crit; p.ies = ies;
    return apEncode(p);
}
static ApIe ie(int id, int crit, const QByteArray &v) { ApIe i; i.id = id; i.crit = crit; i.value = v; return i; }

// ------------------------------------------------------------ messages
QByteArray ngSetupRequest(const CoreConfig &c)
{
    AperWriter name; name.printableString(c.nodeName.toLatin1().left(150), 1, 150, true);
    AperWriter drx; drx.enumerated(2, 4, true);   // v128
    return build(ApPdu::Initiating, NGSetup, Reject, {
        ie(GlobalRANNodeID, Reject, encGlobalRanNodeId(c)),
        ie(RANNodeName, Ignore, name.finish()),
        ie(SupportedTAList, Reject, encSupportedTaList(c)),
        ie(DefaultPagingDRX, Ignore, drx.finish()) });
}

QByteArray ngReset(const CoreConfig &)
{
    AperWriter rt; rt.bits(0, 2); rt.enumerated(0, 1, true);  // nG-Interface: reset-all
    return build(ApPdu::Initiating, NGReset, Reject, {
        ie(Cause, Ignore, encCauseMisc(5)),                   // unspecified
        ie(ResetType, Reject, rt.finish()) });
}

QByteArray ranConfigurationUpdate(const CoreConfig &c)
{
    return build(ApPdu::Initiating, RANConfigurationUpdate, Reject, {
        ie(SupportedTAList, Reject, encSupportedTaList(c)) });
}

QByteArray initialUeMessage(const CoreConfig &c, quint32 ranUeId, const QByteArray &nas, int rrcCause, const QByteArray &sTmsi)
{
    QList<ApIe> ies;
    ies << ie(RAN_UE_NGAP_ID, Reject, encRanUeId(ranUeId))
        << ie(NAS_PDU, Reject, encNasPdu(nas))
        << ie(UserLocationInformation, Reject, encUserLocation(c));
    AperWriter cause; cause.enumerated(rrcCause, 10, true);
    ies << ie(RRCEstablishmentCause, Ignore, cause.finish());
    if (sTmsi.size() == 6) {
        AperWriter w;
        w.bit(false); w.bit(false);
        quint16 setPtr = bytes::get16(sTmsi, 0);
        w.bits(setPtr >> 6, 10);
        w.bits(setPtr & 0x3f, 6);
        w.octetStringFixed(sTmsi.mid(2, 4));
        ies << ie(FiveG_S_TMSI, Reject, w.finish());
    }
    AperWriter ctx; ctx.enumerated(0, 1, true);
    ies << ie(UEContextRequest, Ignore, ctx.finish());
    return build(ApPdu::Initiating, InitialUEMessage, Ignore, ies);
}

QByteArray uplinkNasTransport(const CoreConfig &c, quint64 amfUeId, quint32 ranUeId, const QByteArray &nas)
{
    return build(ApPdu::Initiating, UplinkNASTransport, Ignore, {
        ie(AMF_UE_NGAP_ID, Reject, encAmfUeId(amfUeId)),
        ie(RAN_UE_NGAP_ID, Reject, encRanUeId(ranUeId)),
        ie(NAS_PDU, Reject, encNasPdu(nas)),
        ie(UserLocationInformation, Ignore, encUserLocation(c)) });
}

QByteArray initialContextSetupResponse(quint64 amfUeId, quint32 ranUeId, const QList<SessionTnl> &sessions)
{
    QList<ApIe> ies;
    ies << ie(AMF_UE_NGAP_ID, Ignore, encAmfUeId(amfUeId)) << ie(RAN_UE_NGAP_ID, Ignore, encRanUeId(ranUeId));
    if (!sessions.isEmpty()) ies << ie(PDUSessionResourceSetupListCxtRes, Ignore, encSessionResList(sessions));
    return build(ApPdu::Successful, InitialContextSetup, Reject, ies);
}

QByteArray initialContextSetupFailure(quint64 amfUeId, quint32 ranUeId, int radioCause)
{
    return build(ApPdu::Unsuccessful, InitialContextSetup, Reject, {
        ie(AMF_UE_NGAP_ID, Ignore, encAmfUeId(amfUeId)),
        ie(RAN_UE_NGAP_ID, Ignore, encRanUeId(ranUeId)),
        ie(Cause, Ignore, encCauseRadio(radioCause)) });
}

QByteArray pduSessionResourceSetupResponse(quint64 amfUeId, quint32 ranUeId, const QList<SessionTnl> &sessions)
{
    return build(ApPdu::Successful, PDUSessionResourceSetup, Reject, {
        ie(AMF_UE_NGAP_ID, Ignore, encAmfUeId(amfUeId)),
        ie(RAN_UE_NGAP_ID, Ignore, encRanUeId(ranUeId)),
        ie(PDUSessionResourceSetupListSURes, Ignore, encSessionResList(sessions)) });
}

QByteArray pduSessionResourceReleaseResponse(quint64 amfUeId, quint32 ranUeId, const QList<int> &psis)
{
    AperWriter w;
    w.constrainedInt(psis.size(), 1, 256);
    for (int psi : psis) {
        w.bit(false); w.bit(false);
        w.constrainedInt(psi, 0, 255);
        w.octetStringUnc(QByteArray(1, 0));   // empty PDUSessionResourceReleaseResponseTransfer
    }
    return build(ApPdu::Successful, PDUSessionResourceRelease, Reject, {
        ie(AMF_UE_NGAP_ID, Ignore, encAmfUeId(amfUeId)),
        ie(RAN_UE_NGAP_ID, Ignore, encRanUeId(ranUeId)),
        ie(PDUSessionResourceReleasedListRelRes, Ignore, w.finish()) });
}

QByteArray pduSessionResourceModifyResponse(quint64 amfUeId, quint32 ranUeId)
{
    return build(ApPdu::Successful, PDUSessionResourceModify, Reject, {
        ie(AMF_UE_NGAP_ID, Ignore, encAmfUeId(amfUeId)),
        ie(RAN_UE_NGAP_ID, Ignore, encRanUeId(ranUeId)) });
}

QByteArray ueContextReleaseRequest(quint64 amfUeId, quint32 ranUeId, int radioCause)
{
    return build(ApPdu::Initiating, UEContextReleaseRequest, Ignore, {
        ie(AMF_UE_NGAP_ID, Reject, encAmfUeId(amfUeId)),
        ie(RAN_UE_NGAP_ID, Reject, encRanUeId(ranUeId)),
        ie(Cause, Ignore, encCauseRadio(radioCause)) });
}

QByteArray ueContextReleaseComplete(quint64 amfUeId, quint32 ranUeId)
{
    return build(ApPdu::Successful, UEContextRelease, Reject, {
        ie(AMF_UE_NGAP_ID, Ignore, encAmfUeId(amfUeId)),
        ie(RAN_UE_NGAP_ID, Ignore, encRanUeId(ranUeId)) });
}

QByteArray ueRadioCapabilityInfoIndication(quint64 amfUeId, quint32 ranUeId, const QByteArray &cap)
{
    return build(ApPdu::Initiating, UERadioCapabilityInfoIndication, Ignore, {
        ie(AMF_UE_NGAP_ID, Reject, encAmfUeId(amfUeId)),
        ie(RAN_UE_NGAP_ID, Reject, encRanUeId(ranUeId)),
        ie(UERadioCapability, Ignore, encNasPdu(cap)) });
}

QByteArray errorIndication(quint64 amfUeId, quint32 ranUeId, bool withIds, int protocolCause)
{
    QList<ApIe> ies;
    if (withIds) ies << ie(AMF_UE_NGAP_ID, Ignore, encAmfUeId(amfUeId)) << ie(RAN_UE_NGAP_ID, Ignore, encRanUeId(ranUeId));
    ies << ie(Cause, Ignore, encCauseProtocol(protocolCause));
    return build(ApPdu::Initiating, ErrorIndication, Ignore, ies);
}

QByteArray amfConfigurationUpdateAck()
{
    return build(ApPdu::Successful, AMFConfigurationUpdate, Reject, {});
}

// ------------------------------------------------------------ decoders
bool decUeIds(const ApPdu &p, quint64 *amfUeId, quint32 *ranUeId)
{
    bool any = false;
    if (const ApIe *a = p.find(AMF_UE_NGAP_ID)) {
        AperReader r(a->value);
        if (amfUeId) *amfUeId = quint64(r.constrainedInt(0, kMaxAmfUeId));
        any = true;
    }
    if (const ApIe *a = p.find(RAN_UE_NGAP_ID)) {
        AperReader r(a->value);
        if (ranUeId) *ranUeId = quint32(r.constrainedInt(0, kMaxRanUeId));
        any = true;
    }
    if (const ApIe *a = p.find(UE_NGAP_IDs)) {
        AperReader r(a->value);
        int ch = int(r.bits(2));
        if (ch == 0) {
            r.bit(); r.bit();
            quint64 amf = quint64(r.constrainedInt(0, kMaxAmfUeId));
            quint32 ran = quint32(r.constrainedInt(0, kMaxRanUeId));
            if (amfUeId) *amfUeId = amf;
            if (ranUeId) *ranUeId = ran;
            any = r.ok();
        } else if (ch == 1) {
            if (amfUeId) *amfUeId = quint64(r.constrainedInt(0, kMaxAmfUeId));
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

static void decTransfer(const QByteArray &transfer, PduSessionSetup &s)
{
    for (const ApIe &t : apDecodeContainer(transfer)) {
        if (t.id == UL_NGU_UP_TNLInformation) {
            AperReader r(t.value);
            if (r.bits(1) != 0) continue;
            r.bit(); r.bit();
            s.upfAddr = r.bitString(1, 160, true).left(4);
            s.upfTeid = bytes::get32(r.octetStringFixed(4), 0);
        } else if (t.id == QosFlowSetupRequestList) {
            AperReader r(t.value);
            r.constrainedInt(1, 64);
            r.bit(); r.bits(2);
            if (!r.bit()) s.qfi = int(r.constrainedInt(0, 63));
        }
    }
}

QList<PduSessionSetup> decSessionSetupList(const QByteArray &ieValue)
{
    QList<PduSessionSetup> out;
    AperReader r(ieValue);
    int n = int(r.constrainedInt(1, 256));
    for (int i = 0; i < n && r.ok(); ++i) {
        PduSessionSetup s;
        r.bit();
        bool hasNas = r.bit();
        r.bit();
        s.psi = int(r.constrainedInt(0, 255));
        if (hasNas) s.nas = r.octetStringUnc();
        r.bit();
        bool hasSd = r.bit();
        r.bit();
        s.sst = quint8(r.octetStringFixed(1)[0]);
        if (hasSd) s.sd = r.octetStringFixed(3);
        QByteArray transfer = r.octetStringUnc();
        if (!r.ok()) break;
        decTransfer(transfer, s);
        out.append(s);
    }
    return out;
}

QList<int> decSessionReleaseList(const QByteArray &ieValue)
{
    QList<int> out;
    AperReader r(ieValue);
    int n = int(r.constrainedInt(1, 256));
    for (int i = 0; i < n && r.ok(); ++i) {
        r.bit(); r.bit();
        int psi = int(r.constrainedInt(0, 255));
        r.octetStringUnc();
        if (r.ok()) out.append(psi);
    }
    return out;
}

bool decPagingTmsi(const QByteArray &ieValue, QByteArray *sTmsi)
{
    AperReader r(ieValue);
    if (r.bits(1) != 0) return false;
    r.bit(); r.bit();
    quint16 set = quint16(r.bits(10));
    quint16 ptr = quint16(r.bits(6));
    QByteArray tmsi = r.octetStringFixed(4);
    if (!r.ok()) return false;
    QByteArray out; bytes::put16(out, quint16((set << 6) | ptr)); out.append(tmsi);
    if (sTmsi) *sTmsi = out;
    return true;
}

QString decCause(const QByteArray &ieValue)
{
    static const char *groups[] = { "radioNetwork", "transport", "nas", "protocol", "misc", "extension" };
    static const int roots[] = { 45, 2, 4, 7, 6, 1 };
    AperReader r(ieValue);
    int g = int(r.bits(3));
    if (g > 4) return "extension";
    int v = r.enumerated(roots[g], true);
    return QString("%1 (%2)").arg(groups[g]).arg(v);
}

QString decPrintable(const QByteArray &ieValue)
{
    AperReader r(ieValue);
    if (r.bit()) return QString();
    int n = int(r.constrainedInt(1, 150));
    r.align();
    return QString::fromLatin1(r.raw(n));
}

// ------------------------------------------------------------ names
QString procName(int proc)
{
    for (const auto &p : ngapProcNames) if (p.first == proc) return p.second;
    return QString("proc-%1").arg(proc);
}
QString ieName(int id)
{
    for (const auto &p : ngapIeNames) if (p.first == id) return p.second;
    return QString("ie-%1").arg(id);
}

QString messageName(const ApPdu &p)
{
    QString n = procName(p.proc);
    // class 1 procedures: Request / Response / Failure naming
    switch (p.proc) {
    case NGSetup: case InitialContextSetup: case PDUSessionResourceSetup: case PDUSessionResourceModify:
    case UEContextModification:
        return n + (p.type == 0 ? "Request" : p.type == 1 ? "Response" : "Failure");
    case PDUSessionResourceRelease:
        return n + (p.type == 0 ? "Command" : "Response");
    case UEContextRelease:
        return n + (p.type == 0 ? "Command" : "Complete");
    case NGReset:
        return p.type == 0 ? "NGReset" : "NGResetAcknowledge";
    case RANConfigurationUpdate: case AMFConfigurationUpdate:
        return n + (p.type == 0 ? "" : p.type == 1 ? "Acknowledge" : "Failure");
    case PathSwitchRequest:
        return n + (p.type == 0 ? "" : p.type == 1 ? "Acknowledge" : "Failure");
    }
    if (p.type == 1) return n + "Acknowledge";
    if (p.type == 2) return n + "Failure";
    return n;
}

Field describe(const ApPdu &p)
{
    Field root("NGAP", messageName(p));
    root.add("PDU type", apTypeName(p.type));
    root.add("procedureCode", QString("%1 (%2)").arg(procName(p.proc)).arg(p.proc));
    root.add("criticality", apCritName(p.crit));
    Field &ies = root.add("protocolIEs", QString("%1 item(s)").arg(p.ies.size()));
    for (const ApIe &e : p.ies) {
        QString val;
        AperReader r(e.value);
        switch (e.id) {
        case AMF_UE_NGAP_ID: val = QString::number(r.constrainedInt(0, kMaxAmfUeId)); break;
        case RAN_UE_NGAP_ID: val = QString::number(r.constrainedInt(0, kMaxRanUeId)); break;
        case Cause: val = decCause(e.value); break;
        case AMFName: case RANNodeName: val = decPrintable(e.value); break;
        case RelativeAMFCapacity: val = QString::number(r.constrainedInt(0, 255)); break;
        case NAS_PDU: val = bytes::toHex(r.octetStringUnc()); break;
        default: val = bytes::toHex(e.value); break;
        }
        Field &f = ies.add(QString("%1 (%2)").arg(ieName(e.id)).arg(e.id), val);
        f.add("criticality", apCritName(e.crit));
        f.add("raw value", bytes::toHex(e.value));
        if (e.id == PDUSessionResourceSetupListSUReq || e.id == PDUSessionResourceSetupListCxtReq) {
            for (const PduSessionSetup &s : decSessionSetupList(e.value)) {
                Field &sf = f.add("PDU session", QString::number(s.psi));
                sf.add("S-NSSAI", QString("SST %1 SD %2").arg(s.sst).arg(bytes::toHex(s.sd)));
                sf.add("UPF N3 address", bytes::ipv4ToString(s.upfAddr));
                sf.add("UPF TEID", QString("0x%1").arg(s.upfTeid, 8, 16, QChar('0')));
                sf.add("QFI", QString::number(s.qfi));
                if (!s.nas.isEmpty()) sf.add("NAS-PDU", bytes::toHex(s.nas));
            }
        }
    }
    return root;
}

} // namespace ngap
