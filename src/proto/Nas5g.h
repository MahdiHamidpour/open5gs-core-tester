// 5GS NAS (TS 24.501): 5GMM and 5GSM message builders / parsers for the UE side.
#pragma once
#include "NasSec.h"
#include "sim/Config.h"
#include <QMap>

namespace nas5g {

enum MsgType {
    RegistrationRequest = 0x41, RegistrationAccept = 0x42, RegistrationComplete = 0x43, RegistrationReject = 0x44,
    DeregistrationRequestUe = 0x45, DeregistrationAcceptUe = 0x46, DeregistrationRequestNw = 0x47,
    DeregistrationAcceptNw = 0x48, ServiceRequest = 0x4c, ServiceReject = 0x4d, ServiceAccept = 0x4e,
    ConfigurationUpdateCommand = 0x54, ConfigurationUpdateComplete = 0x55, AuthenticationRequest = 0x56,
    AuthenticationResponse = 0x57, AuthenticationReject = 0x58, AuthenticationFailure = 0x59,
    AuthenticationResult = 0x5a, IdentityRequest = 0x5b, IdentityResponse = 0x5c, SecurityModeCommand = 0x5d,
    SecurityModeComplete = 0x5e, SecurityModeReject = 0x5f, Status5gmm = 0x64, Notification = 0x65,
    NotificationResponse = 0x66, UlNasTransport = 0x67, DlNasTransport = 0x68,
    PduSessionEstablishmentRequest = 0xc1, PduSessionEstablishmentAccept = 0xc2, PduSessionEstablishmentReject = 0xc3,
    PduSessionModificationRequest = 0xc9, PduSessionModificationReject = 0xca, PduSessionModificationCommand = 0xcb,
    PduSessionModificationComplete = 0xcc, PduSessionModificationCommandReject = 0xcd,
    PduSessionReleaseRequest = 0xd1, PduSessionReleaseReject = 0xd2, PduSessionReleaseCommand = 0xd3,
    PduSessionReleaseComplete = 0xd4, Status5gsm = 0xd6
};
enum { EpdMm = 0x7e, EpdSm = 0x2e };
enum SecHdr { Plain = 0, Integrity = 1, IntegrityCiphered = 2, IntegrityNew = 3, IntegrityCipheredNew = 4 };

// A parsed plain NAS message.
struct Msg {
    bool valid = false;
    int epd = 0;
    int type = 0;
    int psi = 0, pti = 0;        // 5GSM only
    QByteArray body;             // octets following the message type
};
Msg parse(const QByteArray &plain);
NasProtected parseOuter(const QByteArray &raw);
QByteArray protect(NasSecCtx &ctx, const QByteArray &plain, int hdr);

// Optional IE (TLV) parser. tv2: IEIs coded as type + 1 value octet.
QMap<int, QByteArray> parseOptional(const QByteArray &b, int offset);

// ---- identities
QByteArray suci(const Subscriber &s, const CoreConfig &c);
QByteArray imeisvIdentity(const QString &imeisv);
QByteArray gutiToSTmsi(const QByteArray &guti);       // 11 octet 5G-GUTI value -> 6 octets (set/ptr + TMSI)

// ---- 5GMM uplink messages (plain)
QByteArray registrationRequest(int regType, int ngKsi, const QByteArray &identity, const CoreConfig &c,
                               bool cleartextOnly, const QByteArray &nasContainer = QByteArray());
QByteArray authenticationResponse(const QByteArray &resStar);
QByteArray authenticationFailure(int cause, const QByteArray &auts = QByteArray());
QByteArray securityModeComplete(const QString &imeisv, const QByteArray &nasContainer);
QByteArray securityModeReject(int cause);
QByteArray registrationComplete();
QByteArray identityResponse(const QByteArray &identity);
QByteArray deregistrationRequest(bool switchOff, int ngKsi, const QByteArray &identity);
QByteArray deregistrationAcceptNw();
QByteArray serviceRequest(int ngKsi, int serviceType, const QByteArray &sTmsi, quint16 uplinkDataStatus,
                          quint16 pduSessionStatus, bool cleartextOnly, const QByteArray &nasContainer = QByteArray());
QByteArray configurationUpdateComplete();
QByteArray status5gmm(int cause);
QByteArray ulNasTransport(const QByteArray &smMsg, int psi, int requestType, const CoreConfig &c, bool withDnn);

// ---- 5GSM uplink messages
QByteArray pduSessionEstablishmentRequest(int psi, int pti, int pduType);
QByteArray pduSessionReleaseRequest(int psi, int pti);
QByteArray pduSessionReleaseComplete(int psi, int pti);
QByteArray pduSessionModificationRequest(int psi, int pti);
QByteArray pduSessionModificationComplete(int psi, int pti);

// ---- downlink decoders
struct AuthReq { int ngKsi = 0; QByteArray abba, rand, autn; };
AuthReq decAuthenticationRequest(const Msg &m);
struct Smc { int encAlg = 0, intAlg = 0, ngKsi = 0; bool imeisvRequested = false; QByteArray replayedCaps; };
Smc decSecurityModeCommand(const Msg &m);
struct RegAccept { QByteArray guti; };
RegAccept decRegistrationAccept(const Msg &m);
struct DlTransport { int containerType = 0; QByteArray container; int psi = 0; };
DlTransport decDlNasTransport(const Msg &m);
struct PduAccept { int pduType = 0; QByteArray address; QString dnn; };
PduAccept decPduSessionEstablishmentAccept(const Msg &m);
int decCause(const Msg &m);   // first octet for reject/status style messages

QString msgName(int epd, int type);
QString causeName5gmm(int cause);
Field describe(const QByteArray &plain);

} // namespace nas5g
