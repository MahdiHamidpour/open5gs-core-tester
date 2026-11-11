// EPS NAS (TS 24.301): EMM and ESM message builders / parsers for the UE side.
#pragma once
#include "NasSec.h"
#include "sim/Config.h"
#include <QMap>

namespace naseps {

enum MsgType {
    AttachRequest = 0x41, AttachAccept = 0x42, AttachComplete = 0x43, AttachReject = 0x44,
    DetachRequest = 0x45, DetachAccept = 0x46, TauRequest = 0x48, TauAccept = 0x49, TauComplete = 0x4a,
    TauReject = 0x4b, ExtendedServiceRequest = 0x4c, ServiceReject = 0x4e, GutiReallocationCommand = 0x50,
    GutiReallocationComplete = 0x51, AuthenticationRequest = 0x52, AuthenticationResponse = 0x53,
    AuthenticationReject = 0x54, IdentityRequest = 0x55, IdentityResponse = 0x56, AuthenticationFailure = 0x5c,
    SecurityModeCommand = 0x5d, SecurityModeComplete = 0x5e, SecurityModeReject = 0x5f, EmmStatus = 0x60,
    EmmInformation = 0x61, DownlinkNasTransport = 0x62, UplinkNasTransport = 0x63,
    ActivateDefaultBearerRequest = 0xc1, ActivateDefaultBearerAccept = 0xc2, ActivateDefaultBearerReject = 0xc3,
    ActivateDedicatedBearerRequest = 0xc5, ActivateDedicatedBearerAccept = 0xc6, ActivateDedicatedBearerReject = 0xc7,
    ModifyBearerRequest = 0xc9, ModifyBearerAccept = 0xca, ModifyBearerReject = 0xcb,
    DeactivateBearerRequest = 0xcd, DeactivateBearerAccept = 0xce, PdnConnectivityRequest = 0xd0,
    PdnConnectivityReject = 0xd1, PdnDisconnectRequest = 0xd2, PdnDisconnectReject = 0xd3,
    BearerResourceAllocationRequest = 0xd4, BearerResourceAllocationReject = 0xd5,
    BearerResourceModificationRequest = 0xd6, BearerResourceModificationReject = 0xd7,
    EsmInformationRequest = 0xd9, EsmInformationResponse = 0xda, EsmStatus = 0xe8
};
enum { PdEmm = 7, PdEsm = 2 };
enum SecHdr { Plain = 0, Integrity = 1, IntegrityCiphered = 2, IntegrityNew = 3, IntegrityCipheredNew = 4, ServiceRequestHdr = 12 };

struct Msg {
    bool valid = false;
    int pd = 0;
    int type = 0;
    int ebi = 0, pti = 0;       // ESM only
    QByteArray body;
};
Msg parse(const QByteArray &plain);
NasProtected parseOuter(const QByteArray &raw);
QByteArray protect(NasSecCtx &ctx, const QByteArray &plain, int hdr);
QByteArray serviceRequest(NasSecCtx &ctx);       // short, integrity protected SERVICE REQUEST
QMap<int, QByteArray> parseOptional(const QByteArray &b, int offset);

QByteArray imsiIdentity(const QString &imsi);
QByteArray imeisvIdentity(const QString &imeisv);
QByteArray gutiToSTmsi(const QByteArray &guti);   // 11 octet GUTI value -> MMEC + M-TMSI

// ---- EMM uplink
QByteArray attachRequest(int ksi, const QByteArray &identity, const QByteArray &esm, int attachType = 1);
QByteArray attachComplete(const QByteArray &esm);
QByteArray authenticationResponse(const QByteArray &res);
QByteArray authenticationFailure(int cause, const QByteArray &auts = QByteArray());
QByteArray securityModeComplete(const QString &imeisv);
QByteArray securityModeReject(int cause);
QByteArray identityResponse(const QByteArray &identity);
QByteArray detachRequest(bool switchOff, int ksi, const QByteArray &identity);
QByteArray detachAccept();
QByteArray tauRequest(int ksi, int updateType, bool active, const QByteArray &guti);
QByteArray tauComplete();
QByteArray gutiReallocationComplete();
QByteArray emmStatus(int cause);

// ---- ESM uplink
QByteArray pdnConnectivityRequest(int pti, bool esmInfoFlag, const QString &apn = QString());
QByteArray pdnDisconnectRequest(int pti, int linkedEbi);
QByteArray esmInformationResponse(int pti, const QString &apn);
QByteArray esmSimple(int ebi, int pti, int type);     // accept style messages without IEs
QByteArray bearerResourceAllocationRequest(int pti, int linkedEbi);

// ---- downlink decoders
struct AuthReq { int ksi = 0; QByteArray rand, autn; };
AuthReq decAuthenticationRequest(const Msg &m);
struct Smc { int encAlg = 0, intAlg = 0, ksi = 0; bool imeisvRequested = false; };
Smc decSecurityModeCommand(const Msg &m);
struct AttachAcc { QByteArray guti, esm; };
AttachAcc decAttachAccept(const Msg &m);
struct DefaultBearer { QString apn; QByteArray address; };
DefaultBearer decActivateDefaultBearer(const Msg &m);
QByteArray decTauAcceptGuti(const Msg &m);

QString msgName(int pd, int type);
QString causeNameEmm(int cause);
Field describe(const QByteArray &plain);

} // namespace naseps
