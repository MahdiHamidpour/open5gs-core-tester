#include "NasEps.h"

namespace naseps {
using namespace bytes;

Msg parse(const QByteArray &plain)
{
    Msg m;
    if (plain.size() < 2) return m;
    m.pd = u8(plain, 0) & 0x0f;
    if (m.pd == PdEmm) {
        m.type = u8(plain, 1);
        m.body = plain.mid(2);
        m.valid = true;
    } else if (m.pd == PdEsm && plain.size() >= 3) {
        m.ebi = u8(plain, 0) >> 4;
        m.pti = u8(plain, 1);
        m.type = u8(plain, 2);
        m.body = plain.mid(3);
        m.valid = true;
    }
    return m;
}

NasProtected parseOuter(const QByteArray &raw)
{
    NasProtected p;
    int hdr = u8(raw, 0) >> 4;
    if (raw.size() >= 6 && (u8(raw, 0) & 0x0f) == PdEmm && hdr != 0 && hdr < 12) {
        p.isProtected = true;
        p.hdr = hdr;
        p.mac = raw.mid(1, 4);
        p.sn = u8(raw, 5);
        p.payload = raw.mid(6);
    } else {
        p.payload = raw;
    }
    return p;
}

QByteArray protect(NasSecCtx &ctx, const QByteArray &plain, int hdr)
{
    QByteArray out;
    put8(out, quint8((hdr << 4) | PdEmm));
    out.append(nassec::protectBody(ctx, plain, hdr == IntegrityCiphered || hdr == IntegrityCipheredNew));
    return out;
}

QByteArray serviceRequest(NasSecCtx &ctx)
{
    QByteArray b;
    put8(b, quint8((ServiceRequestHdr << 4) | PdEmm));
    put8(b, quint8(((ctx.ksi & 7) << 5) | (ctx.ulCount & 0x1f)));
    QByteArray mac = crypto::nasMac(ctx.intAlg, ctx.kInt, ctx.ulCount, 0, nassec::Uplink, b);
    ctx.ulCount++;
    b.append(mac.right(2));
    return b;
}

QMap<int, QByteArray> parseOptional(const QByteArray &b, int offset)
{
    QMap<int, QByteArray> out;
    int i = offset;
    while (i < b.size()) {
        int iei = u8(b, i);
        if (iei >= 0x80) { out.insert(iei & 0xf0, QByteArray(1, char(iei & 0x0f))); i += 1; continue; }
        int fixed = 0;
        switch (iei) {
        case 0x13: case 0x52: fixed = 5; break;      // LAI, TAI
        case 0x53: case 0x17: case 0x59: case 0x5d: case 0x58: fixed = 1; break;
        case 0x55: case 0x56: case 0x19: fixed = 4; break;
        case 0x5c: fixed = 2; break;
        }
        if (fixed) { out.insert(iei, b.mid(i + 1, fixed)); i += 1 + fixed; continue; }
        if (i + 2 > b.size()) break;
        int len = u8(b, i + 1);
        out.insert(iei, b.mid(i + 2, len));
        i += 2 + len;
    }
    return out;
}

// ------------------------------------------------------------ identities
QByteArray imsiIdentity(const QString &imsi)
{
    QByteArray v;
    bool odd = imsi.size() % 2;
    put8(v, quint8((imsi[0].digitValue() << 4) | (odd ? 0x08 : 0) | 0x01));
    for (int i = 1; i < imsi.size(); i += 2) {
        quint8 lo = quint8(imsi[i].digitValue());
        quint8 hi = i + 1 < imsi.size() ? quint8(imsi[i + 1].digitValue()) : 0x0f;
        put8(v, quint8((hi << 4) | lo));
    }
    return v;
}

QByteArray imeisvIdentity(const QString &imeisv)
{
    QString d = imeisv.leftJustified(16, '0').left(16);
    QByteArray v;
    put8(v, quint8((d[0].digitValue() << 4) | 0x03));
    for (int i = 1; i < 15; i += 2) put8(v, quint8((d[i + 1].digitValue() << 4) | d[i].digitValue()));
    put8(v, quint8(0xf0 | d[15].digitValue()));
    return v;
}

QByteArray gutiToSTmsi(const QByteArray &guti) { return guti.size() >= 11 ? guti.mid(6, 5) : QByteArray(); }

static QByteArray emm(int type) { QByteArray b; put8(b, PdEmm); put8(b, quint8(type)); return b; }
static void putLv(QByteArray &b, const QByteArray &v) { put8(b, quint8(v.size())); b.append(v); }
static void putLvE(QByteArray &b, const QByteArray &v) { put16(b, quint16(v.size())); b.append(v); }
static QByteArray apnValue(const QString &apn)
{
    QByteArray v;
    for (const QString &label : apn.split('.')) { put8(v, quint8(label.size())); v.append(label.toLatin1()); }
    return v;
}
static QByteArray ueNetworkCapability() { return fromHex("a020"); }   // EEA0/EEA2, EIA2

// ------------------------------------------------------------ EMM
QByteArray attachRequest(int ksi, const QByteArray &identity, const QByteArray &esm, int attachType)
{
    QByteArray b = emm(AttachRequest);
    put8(b, quint8((ksi << 4) | attachType));
    putLv(b, identity);
    putLv(b, ueNetworkCapability());
    putLvE(b, esm);
    return b;
}
QByteArray attachComplete(const QByteArray &esm) { QByteArray b = emm(AttachComplete); putLvE(b, esm); return b; }
QByteArray authenticationResponse(const QByteArray &res) { QByteArray b = emm(AuthenticationResponse); putLv(b, res); return b; }
QByteArray authenticationFailure(int cause, const QByteArray &auts)
{
    QByteArray b = emm(AuthenticationFailure);
    put8(b, quint8(cause));
    if (!auts.isEmpty()) { put8(b, 0x30); putLv(b, auts); }
    return b;
}
QByteArray securityModeComplete(const QString &imeisv)
{
    QByteArray b = emm(SecurityModeComplete);
    if (!imeisv.isEmpty()) { put8(b, 0x23); putLv(b, imeisvIdentity(imeisv)); }
    return b;
}
QByteArray securityModeReject(int cause) { QByteArray b = emm(SecurityModeReject); put8(b, quint8(cause)); return b; }
QByteArray identityResponse(const QByteArray &identity) { QByteArray b = emm(IdentityResponse); putLv(b, identity); return b; }
QByteArray detachRequest(bool switchOff, int ksi, const QByteArray &identity)
{
    QByteArray b = emm(DetachRequest);
    put8(b, quint8((ksi << 4) | (switchOff ? 0x08 : 0) | 0x01));
    putLv(b, identity);
    return b;
}
QByteArray detachAccept() { return emm(DetachAccept); }
QByteArray tauRequest(int ksi, int updateType, bool active, const QByteArray &guti)
{
    QByteArray b = emm(TauRequest);
    put8(b, quint8((ksi << 4) | (active ? 0x08 : 0) | (updateType & 7)));
    putLv(b, guti);
    put8(b, 0x58); putLv(b, ueNetworkCapability());
    return b;
}
QByteArray tauComplete() { return emm(TauComplete); }
QByteArray gutiReallocationComplete() { return emm(GutiReallocationComplete); }
QByteArray emmStatus(int cause) { QByteArray b = emm(EmmStatus); put8(b, quint8(cause)); return b; }

// ------------------------------------------------------------ ESM
static QByteArray esm(int ebi, int pti, int type)
{
    QByteArray b; put8(b, quint8((ebi << 4) | PdEsm)); put8(b, quint8(pti)); put8(b, quint8(type)); return b;
}
QByteArray pdnConnectivityRequest(int pti, bool esmInfoFlag, const QString &apn)
{
    QByteArray b = esm(0, pti, PdnConnectivityRequest);
    put8(b, 0x11);                                    // PDN type IPv4, request type initial
    if (esmInfoFlag) put8(b, 0xd1);                   // ESM information transfer flag
    if (!apn.isEmpty()) { put8(b, 0x28); putLv(b, apnValue(apn)); }
    return b;
}
QByteArray pdnDisconnectRequest(int pti, int linkedEbi)
{
    QByteArray b = esm(0, pti, PdnDisconnectRequest);
    put8(b, quint8(linkedEbi & 0x0f));
    return b;
}
QByteArray esmInformationResponse(int pti, const QString &apn)
{
    QByteArray b = esm(0, pti, EsmInformationResponse);
    if (!apn.isEmpty()) { put8(b, 0x28); putLv(b, apnValue(apn)); }
    return b;
}
QByteArray esmSimple(int ebi, int pti, int type) { return esm(ebi, pti, type); }
QByteArray bearerResourceAllocationRequest(int pti, int linkedEbi)
{
    QByteArray b = esm(0, pti, BearerResourceAllocationRequest);
    put8(b, quint8(linkedEbi & 0x0f));
    // TFT: create new TFT, one uplink packet filter matching remote port 5060
    putLv(b, fromHex("2120100350" "13c4"));
    // EPS QoS: QCI 1, 64 kbps GBR
    putLv(b, fromHex("0140404040"));
    return b;
}

// ------------------------------------------------------------ decoders
AuthReq decAuthenticationRequest(const Msg &m)
{
    AuthReq a;
    a.ksi = u8(m.body, 0) & 0x07;
    a.rand = m.body.mid(1, 16);
    a.autn = m.body.mid(18, u8(m.body, 17));
    return a;
}
Smc decSecurityModeCommand(const Msg &m)
{
    Smc s;
    s.encAlg = (u8(m.body, 0) >> 4) & 7;
    s.intAlg = u8(m.body, 0) & 7;
    s.ksi = u8(m.body, 1) & 7;
    int len = u8(m.body, 2);
    auto opt = parseOptional(m.body, 3 + len);
    if (opt.contains(0xc0)) s.imeisvRequested = (u8(opt[0xc0], 0) & 1) != 0;
    return s;
}
AttachAcc decAttachAccept(const Msg &m)
{
    AttachAcc a;
    int i = 2;                                 // attach result, T3412
    i += 1 + u8(m.body, i);                    // TAI list
    int len = get16(m.body, i);
    a.esm = m.body.mid(i + 2, len);
    auto opt = parseOptional(m.body, i + 2 + len);
    if (opt.contains(0x50) && (u8(opt[0x50], 0) & 7) == 6) a.guti = opt[0x50];
    return a;
}
DefaultBearer decActivateDefaultBearer(const Msg &m)
{
    DefaultBearer d;
    int i = 0;
    i += 1 + u8(m.body, i);                    // EPS QoS
    int apnLen = u8(m.body, i);
    QByteArray apn = m.body.mid(i + 1, apnLen);
    QStringList labels;
    for (int k = 0; k < apn.size();) { int l = u8(apn, k); labels << QString::fromLatin1(apn.mid(k + 1, l)); k += 1 + l; }
    d.apn = labels.join('.');
    i += 1 + apnLen;
    int addrLen = u8(m.body, i);
    if ((u8(m.body, i + 1) & 7) == 1) d.address = m.body.mid(i + 2, 4);
    else if ((u8(m.body, i + 1) & 7) == 3) d.address = m.body.mid(i + 2 + 8, 4);
    Q_UNUSED(addrLen);
    return d;
}
QByteArray decTauAcceptGuti(const Msg &m)
{
    auto opt = parseOptional(m.body, 1);
    if (opt.contains(0x50) && (u8(opt[0x50], 0) & 7) == 6) return opt[0x50];
    return QByteArray();
}

// ------------------------------------------------------------ names
QString msgName(int pd, int type)
{
    if (pd == PdEmm) switch (type) {
    case AttachRequest: return "Attach Request";
    case AttachAccept: return "Attach Accept";
    case AttachComplete: return "Attach Complete";
    case AttachReject: return "Attach Reject";
    case DetachRequest: return "Detach Request";
    case DetachAccept: return "Detach Accept";
    case TauRequest: return "Tracking Area Update Request";
    case TauAccept: return "Tracking Area Update Accept";
    case TauComplete: return "Tracking Area Update Complete";
    case TauReject: return "Tracking Area Update Reject";
    case ExtendedServiceRequest: return "Extended Service Request";
    case ServiceReject: return "Service Reject";
    case GutiReallocationCommand: return "GUTI Reallocation Command";
    case GutiReallocationComplete: return "GUTI Reallocation Complete";
    case AuthenticationRequest: return "Authentication Request";
    case AuthenticationResponse: return "Authentication Response";
    case AuthenticationReject: return "Authentication Reject";
    case IdentityRequest: return "Identity Request";
    case IdentityResponse: return "Identity Response";
    case AuthenticationFailure: return "Authentication Failure";
    case SecurityModeCommand: return "Security Mode Command";
    case SecurityModeComplete: return "Security Mode Complete";
    case SecurityModeReject: return "Security Mode Reject";
    case EmmStatus: return "EMM Status";
    case EmmInformation: return "EMM Information";
    case DownlinkNasTransport: return "Downlink NAS Transport";
    case UplinkNasTransport: return "Uplink NAS Transport";
    }
    if (pd == PdEsm) switch (type) {
    case ActivateDefaultBearerRequest: return "Activate Default EPS Bearer Context Request";
    case ActivateDefaultBearerAccept: return "Activate Default EPS Bearer Context Accept";
    case ActivateDefaultBearerReject: return "Activate Default EPS Bearer Context Reject";
    case ActivateDedicatedBearerRequest: return "Activate Dedicated EPS Bearer Context Request";
    case ActivateDedicatedBearerAccept: return "Activate Dedicated EPS Bearer Context Accept";
    case ActivateDedicatedBearerReject: return "Activate Dedicated EPS Bearer Context Reject";
    case ModifyBearerRequest: return "Modify EPS Bearer Context Request";
    case ModifyBearerAccept: return "Modify EPS Bearer Context Accept";
    case ModifyBearerReject: return "Modify EPS Bearer Context Reject";
    case DeactivateBearerRequest: return "Deactivate EPS Bearer Context Request";
    case DeactivateBearerAccept: return "Deactivate EPS Bearer Context Accept";
    case PdnConnectivityRequest: return "PDN Connectivity Request";
    case PdnConnectivityReject: return "PDN Connectivity Reject";
    case PdnDisconnectRequest: return "PDN Disconnect Request";
    case PdnDisconnectReject: return "PDN Disconnect Reject";
    case BearerResourceAllocationRequest: return "Bearer Resource Allocation Request";
    case BearerResourceAllocationReject: return "Bearer Resource Allocation Reject";
    case BearerResourceModificationRequest: return "Bearer Resource Modification Request";
    case BearerResourceModificationReject: return "Bearer Resource Modification Reject";
    case EsmInformationRequest: return "ESM Information Request";
    case EsmInformationResponse: return "ESM Information Response";
    case EsmStatus: return "ESM Status";
    }
    return QString("NAS message 0x%1").arg(type, 2, 16, QChar('0'));
}

QString causeNameEmm(int cause)
{
    switch (cause) {
    case 2: return "IMSI unknown in HSS";
    case 3: return "Illegal UE";
    case 5: return "IMEI not accepted";
    case 6: return "Illegal ME";
    case 7: return "EPS services not allowed";
    case 8: return "EPS services and non-EPS services not allowed";
    case 9: return "UE identity cannot be derived by the network";
    case 10: return "Implicitly detached";
    case 11: return "PLMN not allowed";
    case 12: return "Tracking area not allowed";
    case 13: return "Roaming not allowed in this tracking area";
    case 14: return "EPS services not allowed in this PLMN";
    case 15: return "No suitable cells in tracking area";
    case 17: return "Network failure";
    case 19: return "ESM failure";
    case 20: return "MAC failure";
    case 21: return "Synch failure";
    case 22: return "Congestion";
    case 23: return "UE security capabilities mismatch";
    case 24: return "Security mode rejected, unspecified";
    case 26: return "Non-EPS authentication unacceptable";
    case 40: return "No EPS bearer context activated";
    case 95: return "Semantically incorrect message";
    case 96: return "Invalid mandatory information";
    case 97: return "Message type non-existent or not implemented";
    case 98: return "Message type not compatible with the protocol state";
    case 99: return "Information element non-existent or not implemented";
    case 101: return "Message not compatible with the protocol state";
    case 111: return "Protocol error, unspecified";
    }
    return QString("cause %1").arg(cause);
}

Field describe(const QByteArray &plain)
{
    if ((u8(plain, 0) >> 4) == ServiceRequestHdr && (u8(plain, 0) & 0x0f) == PdEmm) {
        Field f("EMM", "Service Request");
        f.add("KSI", QString::number(u8(plain, 1) >> 5));
        f.add("Sequence number (short)", QString::number(u8(plain, 1) & 0x1f));
        f.add("Short MAC", toHex(plain.mid(2, 2)));
        return f;
    }
    Msg m = parse(plain);
    Field root(m.pd == PdEsm ? "ESM" : "EMM", m.valid ? msgName(m.pd, m.type) : "undecodable");
    if (!m.valid) { root.add("raw", toHex(plain)); return root; }
    root.add("Message type", QString("0x%1").arg(m.type, 2, 16, QChar('0')));
    if (m.pd == PdEsm) {
        root.add("EPS bearer identity", QString::number(m.ebi));
        root.add("PTI", QString::number(m.pti));
    }
    if (m.pd == PdEmm) switch (m.type) {
    case AuthenticationRequest: {
        AuthReq a = decAuthenticationRequest(m);
        root.add("KSI", QString::number(a.ksi));
        root.add("RAND", toHex(a.rand));
        root.add("AUTN", toHex(a.autn));
        break; }
    case SecurityModeCommand: {
        Smc s = decSecurityModeCommand(m);
        root.add("Ciphering algorithm", QString("EEA%1").arg(s.encAlg));
        root.add("Integrity algorithm", QString("EIA%1").arg(s.intAlg));
        root.add("IMEISV requested", s.imeisvRequested ? "yes" : "no");
        break; }
    case AttachAccept: {
        AttachAcc a = decAttachAccept(m);
        if (!a.guti.isEmpty()) {
            Field &g = root.add("GUTI", toHex(a.guti));
            g.add("PLMN", plmnToString(a.guti.mid(1, 3)));
            g.add("MME group / code", QString("%1 / %2").arg(get16(a.guti, 4)).arg(u8(a.guti, 6)));
            g.add("M-TMSI", "0x" + toHex(a.guti.mid(7, 4)));
        }
        if (!a.esm.isEmpty()) root.children.append(describe(a.esm));
        break; }
    case AttachRequest: {
        int idLen = u8(m.body, 1);
        root.add("EPS attach type", QString::number(u8(m.body, 0) & 7));
        root.add("EPS mobile identity", toHex(m.body.mid(2, idLen)));
        int i = 2 + idLen;
        i += 1 + u8(m.body, i);
        root.children.append(describe(m.body.mid(i + 2, get16(m.body, i))));
        break; }
    case AttachComplete:
        root.children.append(describe(m.body.mid(2, get16(m.body, 0))));
        break;
    case AttachReject: case TauReject: case ServiceReject: case EmmStatus: case AuthenticationFailure: case SecurityModeReject: {
        int c = u8(m.body, 0);
        root.add("EMM cause", QString("%1 (%2)").arg(c).arg(causeNameEmm(c)));
        break; }
    case AuthenticationResponse: root.add("RES", toHex(m.body.mid(1))); break;
    }
    if (m.pd == PdEsm) switch (m.type) {
    case ActivateDefaultBearerRequest: {
        DefaultBearer d = decActivateDefaultBearer(m);
        root.add("APN", d.apn);
        root.add("PDN address", ipv4ToString(d.address));
        break; }
    case PdnConnectivityReject: case PdnDisconnectReject: case EsmStatus: case BearerResourceAllocationReject:
    case BearerResourceModificationReject: case DeactivateBearerRequest:
        root.add("ESM cause", QString::number(u8(m.body, 0))); break;
    }
    root.add("raw", toHex(plain));
    return root;
}

} // namespace naseps
