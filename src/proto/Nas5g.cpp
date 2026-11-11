#include "Nas5g.h"

namespace nas5g {
using namespace bytes;

Msg parse(const QByteArray &plain)
{
    Msg m;
    if (plain.size() < 3) return m;
    m.epd = u8(plain, 0);
    if (m.epd == EpdMm) {
        m.type = u8(plain, 2);
        m.body = plain.mid(3);
        m.valid = true;
    } else if (m.epd == EpdSm && plain.size() >= 4) {
        m.psi = u8(plain, 1);
        m.pti = u8(plain, 2);
        m.type = u8(plain, 3);
        m.body = plain.mid(4);
        m.valid = true;
    }
    return m;
}

NasProtected parseOuter(const QByteArray &raw)
{
    NasProtected p;
    if (raw.size() >= 7 && u8(raw, 0) == EpdMm && (u8(raw, 1) & 0x0f) != 0) {
        p.isProtected = true;
        p.hdr = u8(raw, 1) & 0x0f;
        p.mac = raw.mid(2, 4);
        p.sn = u8(raw, 6);
        p.payload = raw.mid(7);
    } else {
        p.payload = raw;
    }
    return p;
}

QByteArray protect(NasSecCtx &ctx, const QByteArray &plain, int hdr)
{
    QByteArray out;
    put8(out, EpdMm);
    put8(out, quint8(hdr));
    out.append(nassec::protectBody(ctx, plain, hdr == IntegrityCiphered || hdr == IntegrityCipheredNew));
    return out;
}

QMap<int, QByteArray> parseOptional(const QByteArray &b, int offset)
{
    QMap<int, QByteArray> out;
    int i = offset;
    while (i < b.size()) {
        int iei = u8(b, i);
        if (iei >= 0x80) {                        // TV, half octet value
            out.insert(iei & 0xf0, QByteArray(1, char(iei & 0x0f)));
            i += 1;
            continue;
        }
        int fixed = 0;
        switch (iei) { case 0x12: case 0x58: case 0x59: case 0x56: case 0x47: fixed = 1; break; case 0x49: fixed = 7; break; }
        if (fixed) { out.insert(iei, b.mid(i + 1, fixed)); i += 1 + fixed; continue; }
        if (iei >= 0x70 && iei <= 0x7f) {         // TLV-E
            if (i + 3 > b.size()) break;
            int len = get16(b, i + 1);
            out.insert(iei, b.mid(i + 3, len));
            i += 3 + len;
        } else {                                  // TLV
            if (i + 2 > b.size()) break;
            int len = u8(b, i + 1);
            out.insert(iei, b.mid(i + 2, len));
            i += 2 + len;
        }
    }
    return out;
}

// ------------------------------------------------------------ identities
QByteArray suci(const Subscriber &s, const CoreConfig &c)
{
    QString mcc = s.imsi.left(3);
    QString mnc = s.imsi.mid(3, c.mnc.size());
    QString msin = s.imsi.mid(3 + c.mnc.size());
    QByteArray v;
    put8(v, 0x01);                                // SUPI format IMSI, type SUCI
    v.append(plmn(mcc, mnc));
    put8(v, 0x00); put8(v, 0x00);                 // routing indicator 0000
    put8(v, 0x00);                                // protection scheme: null
    put8(v, 0x00);                                // home network public key identifier
    v.append(bcd(msin));
    return v;
}

QByteArray imeisvIdentity(const QString &imeisv)
{
    QString d = imeisv.leftJustified(16, '0').left(16);
    QByteArray v;
    put8(v, quint8((d[0].digitValue() << 4) | 0x05));   // even number of digits, type IMEISV
    for (int i = 1; i < 15; i += 2) put8(v, quint8((d[i + 1].digitValue() << 4) | d[i].digitValue()));
    put8(v, quint8(0xf0 | d[15].digitValue()));
    return v;
}

QByteArray gutiToSTmsi(const QByteArray &guti)
{
    return guti.size() >= 11 ? guti.mid(5, 6) : QByteArray();
}

static void putLvE(QByteArray &b, const QByteArray &v) { put16(b, quint16(v.size())); b.append(v); }
static QByteArray mmHeader(int type) { QByteArray b; put8(b, EpdMm); put8(b, 0); put8(b, quint8(type)); return b; }
static QByteArray smHeader(int psi, int pti, int type)
{
    QByteArray b; put8(b, EpdSm); put8(b, quint8(psi)); put8(b, quint8(pti)); put8(b, quint8(type)); return b;
}
static QByteArray dnnValue(const QString &dnn)
{
    QByteArray v;
    for (const QString &label : dnn.split('.')) { put8(v, quint8(label.size())); v.append(label.toLatin1()); }
    return v;
}

// ------------------------------------------------------------ 5GMM
QByteArray registrationRequest(int regType, int ngKsi, const QByteArray &identity, const CoreConfig &c,
                               bool cleartextOnly, const QByteArray &nasContainer)
{
    QByteArray b = mmHeader(RegistrationRequest);
    put8(b, quint8((ngKsi << 4) | 0x08 | (regType & 7)));   // follow-on request pending
    putLvE(b, identity);
    if (!cleartextOnly) { put8(b, 0x10); put8(b, 0x01); put8(b, 0x00); }   // 5GMM capability
    put8(b, 0x2e); put8(b, 0x02); put8(b, 0xa0); put8(b, 0x20);            // 5G-EA0/EA2, 5G-IA2
    if (!cleartextOnly) {
        QByteArray sd = fromHex(c.sd);
        QByteArray snssai;
        put8(snssai, sd.isEmpty() ? 1 : 4);
        put8(snssai, quint8(c.sst));
        if (!sd.isEmpty()) snssai.append(sd.left(3));
        put8(b, 0x2f); put8(b, quint8(snssai.size())); b.append(snssai);
    }
    if (!nasContainer.isEmpty()) { put8(b, 0x71); putLvE(b, nasContainer); }
    return b;
}

QByteArray authenticationResponse(const QByteArray &resStar)
{
    QByteArray b = mmHeader(AuthenticationResponse);
    put8(b, 0x2d); put8(b, quint8(resStar.size())); b.append(resStar);
    return b;
}

QByteArray authenticationFailure(int cause, const QByteArray &auts)
{
    QByteArray b = mmHeader(AuthenticationFailure);
    put8(b, quint8(cause));
    if (!auts.isEmpty()) { put8(b, 0x30); put8(b, quint8(auts.size())); b.append(auts); }
    return b;
}

QByteArray securityModeComplete(const QString &imeisv, const QByteArray &nasContainer)
{
    QByteArray b = mmHeader(SecurityModeComplete);
    if (!imeisv.isEmpty()) { put8(b, 0x77); putLvE(b, imeisvIdentity(imeisv)); }
    if (!nasContainer.isEmpty()) { put8(b, 0x71); putLvE(b, nasContainer); }
    return b;
}

QByteArray securityModeReject(int cause) { QByteArray b = mmHeader(SecurityModeReject); put8(b, quint8(cause)); return b; }
QByteArray registrationComplete() { return mmHeader(RegistrationComplete); }

QByteArray identityResponse(const QByteArray &identity)
{
    QByteArray b = mmHeader(IdentityResponse);
    putLvE(b, identity);
    return b;
}

QByteArray deregistrationRequest(bool switchOff, int ngKsi, const QByteArray &identity)
{
    QByteArray b = mmHeader(DeregistrationRequestUe);
    put8(b, quint8((ngKsi << 4) | (switchOff ? 0x08 : 0) | 0x01));   // 3GPP access
    putLvE(b, identity);
    return b;
}

QByteArray deregistrationAcceptNw() { return mmHeader(DeregistrationAcceptNw); }

QByteArray serviceRequest(int ngKsi, int serviceType, const QByteArray &sTmsi, quint16 uplinkDataStatus,
                          quint16 pduSessionStatus, bool cleartextOnly, const QByteArray &nasContainer)
{
    QByteArray b = mmHeader(ServiceRequest);
    put8(b, quint8((serviceType << 4) | (ngKsi & 0x0f)));
    QByteArray id; put8(id, 0xf4); id.append(sTmsi);
    putLvE(b, id);
    if (!cleartextOnly) {
        if (uplinkDataStatus) { put8(b, 0x40); put8(b, 2); put8(b, quint8(uplinkDataStatus)); put8(b, quint8(uplinkDataStatus >> 8)); }
        if (pduSessionStatus) { put8(b, 0x50); put8(b, 2); put8(b, quint8(pduSessionStatus)); put8(b, quint8(pduSessionStatus >> 8)); }
    }
    if (!nasContainer.isEmpty()) { put8(b, 0x71); putLvE(b, nasContainer); }
    return b;
}

QByteArray configurationUpdateComplete() { return mmHeader(ConfigurationUpdateComplete); }
QByteArray status5gmm(int cause) { QByteArray b = mmHeader(Status5gmm); put8(b, quint8(cause)); return b; }

QByteArray ulNasTransport(const QByteArray &smMsg, int psi, int requestType, const CoreConfig &c, bool withDnn)
{
    QByteArray b = mmHeader(UlNasTransport);
    put8(b, 0x01);                                 // payload container type: N1 SM information
    putLvE(b, smMsg);
    put8(b, 0x12); put8(b, quint8(psi));
    if (requestType) put8(b, quint8(0x80 | requestType));
    if (withDnn) {
        QByteArray sd = fromHex(c.sd);
        put8(b, 0x22); put8(b, sd.isEmpty() ? 1 : 4); put8(b, quint8(c.sst));
        if (!sd.isEmpty()) b.append(sd.left(3));
        QByteArray d = dnnValue(c.dnn);
        put8(b, 0x25); put8(b, quint8(d.size())); b.append(d);
    }
    return b;
}

// ------------------------------------------------------------ 5GSM
QByteArray pduSessionEstablishmentRequest(int psi, int pti, int pduType)
{
    QByteArray b = smHeader(psi, pti, PduSessionEstablishmentRequest);
    put8(b, 0xff); put8(b, 0xff);                  // integrity protection maximum data rate
    put8(b, quint8(0x90 | pduType));               // PDU session type
    put8(b, 0xa1);                                 // SSC mode 1
    return b;
}
QByteArray pduSessionReleaseRequest(int psi, int pti)
{
    QByteArray b = smHeader(psi, pti, PduSessionReleaseRequest);
    put8(b, 0x59); put8(b, 0x24);                  // 5GSM cause: regular deactivation
    return b;
}
QByteArray pduSessionReleaseComplete(int psi, int pti) { return smHeader(psi, pti, PduSessionReleaseComplete); }
QByteArray pduSessionModificationRequest(int psi, int pti) { return smHeader(psi, pti, PduSessionModificationRequest); }
QByteArray pduSessionModificationComplete(int psi, int pti) { return smHeader(psi, pti, PduSessionModificationComplete); }

// ------------------------------------------------------------ decoders
AuthReq decAuthenticationRequest(const Msg &m)
{
    AuthReq a;
    const QByteArray &b = m.body;
    a.ngKsi = u8(b, 0) & 0x0f;
    int len = u8(b, 1);
    a.abba = b.mid(2, len);
    int i = 2 + len;
    while (i < b.size()) {
        int iei = u8(b, i);
        if (iei == 0x21) { a.rand = b.mid(i + 1, 16); i += 17; }
        else if (iei == 0x20) { int l = u8(b, i + 1); a.autn = b.mid(i + 2, l); i += 2 + l; }
        else if (iei == 0x78) { i += 3 + get16(b, i + 1); }
        else break;
    }
    return a;
}

Smc decSecurityModeCommand(const Msg &m)
{
    Smc s;
    const QByteArray &b = m.body;
    s.encAlg = u8(b, 0) >> 4;
    s.intAlg = u8(b, 0) & 0x0f;
    s.ngKsi = u8(b, 1) & 0x0f;
    int len = u8(b, 2);
    s.replayedCaps = b.mid(3, len);
    auto opt = parseOptional(b, 3 + len);
    if (opt.contains(0xe0)) s.imeisvRequested = (u8(opt[0xe0], 0) & 1) != 0;
    return s;
}

RegAccept decRegistrationAccept(const Msg &m)
{
    RegAccept r;
    int len = u8(m.body, 0);
    auto opt = parseOptional(m.body, 1 + len);
    if (opt.contains(0x77) && (u8(opt[0x77], 0) & 7) == 2) r.guti = opt[0x77];
    return r;
}

DlTransport decDlNasTransport(const Msg &m)
{
    DlTransport d;
    d.containerType = u8(m.body, 0) & 0x0f;
    int len = get16(m.body, 1);
    d.container = m.body.mid(3, len);
    auto opt = parseOptional(m.body, 3 + len);
    if (opt.contains(0x12)) d.psi = u8(opt[0x12], 0);
    return d;
}

PduAccept decPduSessionEstablishmentAccept(const Msg &m)
{
    PduAccept a;
    const QByteArray &b = m.body;
    a.pduType = u8(b, 0) & 0x07;
    int i = 1;
    i += 2 + get16(b, i);                 // authorized QoS rules
    i += 1 + u8(b, i);                    // session AMBR
    auto opt = parseOptional(b, i);
    if (opt.contains(0x29)) a.address = opt[0x29].mid(1);
    if (opt.contains(0x25)) {
        QByteArray d = opt[0x25];
        QStringList labels;
        for (int k = 0; k < d.size();) { int l = u8(d, k); labels << QString::fromLatin1(d.mid(k + 1, l)); k += 1 + l; }
        a.dnn = labels.join('.');
    }
    return a;
}

int decCause(const Msg &m) { return u8(m.body, 0); }

// ------------------------------------------------------------ names
QString msgName(int epd, int type)
{
    if (epd == EpdMm) switch (type) {
    case RegistrationRequest: return "Registration Request";
    case RegistrationAccept: return "Registration Accept";
    case RegistrationComplete: return "Registration Complete";
    case RegistrationReject: return "Registration Reject";
    case DeregistrationRequestUe: return "Deregistration Request (UE originating)";
    case DeregistrationAcceptUe: return "Deregistration Accept (UE originating)";
    case DeregistrationRequestNw: return "Deregistration Request (UE terminated)";
    case DeregistrationAcceptNw: return "Deregistration Accept (UE terminated)";
    case ServiceRequest: return "Service Request";
    case ServiceReject: return "Service Reject";
    case ServiceAccept: return "Service Accept";
    case ConfigurationUpdateCommand: return "Configuration Update Command";
    case ConfigurationUpdateComplete: return "Configuration Update Complete";
    case AuthenticationRequest: return "Authentication Request";
    case AuthenticationResponse: return "Authentication Response";
    case AuthenticationReject: return "Authentication Reject";
    case AuthenticationFailure: return "Authentication Failure";
    case AuthenticationResult: return "Authentication Result";
    case IdentityRequest: return "Identity Request";
    case IdentityResponse: return "Identity Response";
    case SecurityModeCommand: return "Security Mode Command";
    case SecurityModeComplete: return "Security Mode Complete";
    case SecurityModeReject: return "Security Mode Reject";
    case Status5gmm: return "5GMM Status";
    case Notification: return "Notification";
    case NotificationResponse: return "Notification Response";
    case UlNasTransport: return "UL NAS Transport";
    case DlNasTransport: return "DL NAS Transport";
    }
    if (epd == EpdSm) switch (type) {
    case PduSessionEstablishmentRequest: return "PDU Session Establishment Request";
    case PduSessionEstablishmentAccept: return "PDU Session Establishment Accept";
    case PduSessionEstablishmentReject: return "PDU Session Establishment Reject";
    case 0xc5: return "PDU Session Authentication Command";
    case 0xc6: return "PDU Session Authentication Complete";
    case 0xc7: return "PDU Session Authentication Result";
    case PduSessionModificationRequest: return "PDU Session Modification Request";
    case PduSessionModificationReject: return "PDU Session Modification Reject";
    case PduSessionModificationCommand: return "PDU Session Modification Command";
    case PduSessionModificationComplete: return "PDU Session Modification Complete";
    case PduSessionModificationCommandReject: return "PDU Session Modification Command Reject";
    case PduSessionReleaseRequest: return "PDU Session Release Request";
    case PduSessionReleaseReject: return "PDU Session Release Reject";
    case PduSessionReleaseCommand: return "PDU Session Release Command";
    case PduSessionReleaseComplete: return "PDU Session Release Complete";
    case Status5gsm: return "5GSM Status";
    }
    return QString("NAS message 0x%1").arg(type, 2, 16, QChar('0'));
}

QString causeName5gmm(int cause)
{
    switch (cause) {
    case 3: return "Illegal UE";
    case 5: return "PEI not accepted";
    case 6: return "Illegal ME";
    case 7: return "5GS services not allowed";
    case 9: return "UE identity cannot be derived by the network";
    case 10: return "Implicitly de-registered";
    case 11: return "PLMN not allowed";
    case 12: return "Tracking area not allowed";
    case 13: return "Roaming not allowed in this tracking area";
    case 15: return "No suitable cells in tracking area";
    case 20: return "MAC failure";
    case 21: return "Synch failure";
    case 22: return "Congestion";
    case 23: return "UE security capabilities mismatch";
    case 24: return "Security mode rejected, unspecified";
    case 26: return "Non-5G authentication unacceptable";
    case 27: return "N1 mode not allowed";
    case 28: return "Restricted service area";
    case 62: return "No network slices available";
    case 65: return "Maximum number of PDU sessions reached";
    case 67: return "Insufficient resources for specific slice and DNN";
    case 69: return "Insufficient resources for specific slice";
    case 71: return "ngKSI already in use";
    case 73: return "Serving network not authorized";
    case 90: return "Payload was not forwarded";
    case 91: return "DNN not supported or not subscribed in the slice";
    case 92: return "Insufficient user-plane resources for the PDU session";
    case 95: return "Semantically incorrect message";
    case 96: return "Invalid mandatory information";
    case 97: return "Message type non-existent or not implemented";
    case 98: return "Message type not compatible with the protocol state";
    case 99: return "Information element non-existent or not implemented";
    case 100: return "Conditional IE error";
    case 101: return "Message not compatible with the protocol state";
    case 111: return "Protocol error, unspecified";
    }
    return QString("cause %1").arg(cause);
}

Field describe(const QByteArray &plain)
{
    Msg m = parse(plain);
    Field root(m.epd == EpdSm ? "5GSM" : "5GMM", m.valid ? msgName(m.epd, m.type) : "undecodable");
    if (!m.valid) { root.add("raw", toHex(plain)); return root; }
    root.add("Message type", QString("0x%1").arg(m.type, 2, 16, QChar('0')));
    if (m.epd == EpdSm) {
        root.add("PDU session ID", QString::number(m.psi));
        root.add("PTI", QString::number(m.pti));
    }
    auto cause = [&](const char *label) {
        int c = decCause(m);
        root.add(label, QString("%1 (%2)").arg(c).arg(causeName5gmm(c)));
    };
    if (m.epd == EpdMm) switch (m.type) {
    case AuthenticationRequest: {
        AuthReq a = decAuthenticationRequest(m);
        root.add("ngKSI", QString::number(a.ngKsi));
        root.add("ABBA", toHex(a.abba));
        root.add("RAND", toHex(a.rand));
        root.add("AUTN", toHex(a.autn));
        break; }
    case SecurityModeCommand: {
        Smc s = decSecurityModeCommand(m);
        root.add("Ciphering algorithm", QString("5G-EA%1").arg(s.encAlg));
        root.add("Integrity algorithm", QString("5G-IA%1").arg(s.intAlg));
        root.add("ngKSI", QString::number(s.ngKsi));
        root.add("Replayed UE security capabilities", toHex(s.replayedCaps));
        root.add("IMEISV requested", s.imeisvRequested ? "yes" : "no");
        break; }
    case RegistrationAccept: {
        RegAccept r = decRegistrationAccept(m);
        if (!r.guti.isEmpty()) {
            Field &g = root.add("5G-GUTI", toHex(r.guti));
            g.add("PLMN", plmnToString(r.guti.mid(1, 3)));
            g.add("AMF region", QString::number(u8(r.guti, 4)));
            g.add("AMF set / pointer", QString("%1 / %2").arg(get16(r.guti, 5) >> 6).arg(get16(r.guti, 5) & 0x3f));
            g.add("5G-TMSI", "0x" + toHex(r.guti.mid(7, 4)));
        }
        break; }
    case RegistrationReject: case ServiceReject: case Status5gmm: case AuthenticationFailure: case SecurityModeReject:
        cause("5GMM cause"); break;
    case AuthenticationResponse: root.add("RES*", toHex(m.body.mid(2))); break;
    case RegistrationRequest:
        root.add("Registration type", QString::number(u8(m.body, 0) & 7));
        root.add("ngKSI", QString::number(u8(m.body, 0) >> 4));
        root.add("5GS mobile identity", toHex(m.body.mid(3, get16(m.body, 1))));
        break;
    case UlNasTransport: case DlNasTransport: {
        DlTransport d = decDlNasTransport(m);
        root.add("Payload container type", QString::number(d.containerType));
        if (d.psi) root.add("PDU session ID", QString::number(d.psi));
        if (d.containerType == 1) root.children.append(describe(d.container));
        break; }
    }
    if (m.epd == EpdSm) switch (m.type) {
    case PduSessionEstablishmentAccept: {
        PduAccept a = decPduSessionEstablishmentAccept(m);
        root.add("PDU session type", QString::number(a.pduType));
        root.add("PDU address", ipv4ToString(a.address));
        if (!a.dnn.isEmpty()) root.add("DNN", a.dnn);
        break; }
    case PduSessionEstablishmentReject: case PduSessionReleaseCommand: case PduSessionModificationReject:
    case PduSessionReleaseReject: case Status5gsm:
        root.add("5GSM cause", QString::number(decCause(m))); break;
    }
    root.add("raw", toHex(plain));
    return root;
}

} // namespace nas5g
