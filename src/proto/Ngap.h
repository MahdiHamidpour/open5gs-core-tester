// NGAP (TS 38.413) message builders and IE decoders for the gNB side.
#pragma once
#include "Ap.h"
#include "core/Bytes.h"
#include "sim/Config.h"

namespace ngap {

enum Proc {
    AMFConfigurationUpdate = 0, DownlinkNASTransport = 4, ErrorIndication = 9, HandoverNotification = 11,
    InitialContextSetup = 14, InitialUEMessage = 15, NGReset = 20, NGSetup = 21, Paging = 24,
    PathSwitchRequest = 25, PDUSessionResourceModify = 26, PDUSessionResourceRelease = 28,
    PDUSessionResourceSetup = 29, RANConfigurationUpdate = 35, UEContextModification = 40,
    UEContextRelease = 41, UEContextReleaseRequest = 42, UERadioCapabilityInfoIndication = 44,
    UplinkNASTransport = 46
};
enum Ie {
    AllowedNSSAI = 0, AMFName = 1, AMF_UE_NGAP_ID = 10, Cause = 15, DefaultPagingDRX = 21,
    FiveG_S_TMSI = 26, GlobalRANNodeID = 27, GUAMI = 28, NAS_PDU = 38,
    PDUSessionResourceReleasedListRelRes = 70, PDUSessionResourceSetupListCxtReq = 71,
    PDUSessionResourceSetupListCxtRes = 72, PDUSessionResourceSetupListSUReq = 74,
    PDUSessionResourceSetupListSURes = 75, PDUSessionResourceToReleaseListRelCmd = 79,
    PLMNSupportList = 80, RANNodeName = 82, RAN_UE_NGAP_ID = 85, RelativeAMFCapacity = 86,
    ResetType = 88, RRCEstablishmentCause = 90, SecurityKey = 94, ServedGUAMIList = 96,
    SupportedTAList = 102, UEContextRequest = 112, UE_NGAP_IDs = 114, UEPagingIdentity = 115,
    UERadioCapability = 117, UESecurityCapabilities = 119, UserLocationInformation = 121,
    PDUSessionAggregateMaximumBitRate = 130, PDUSessionType = 134, QosFlowSetupRequestList = 136,
    UL_NGU_UP_TNLInformation = 139, PDUSessionResourceModifyListModReq = 64,
    PDUSessionResourceModifyListModRes = 65
};
enum RrcCause { MtAccess = 2, MoSignalling = 3, MoData = 4 };

struct PduSessionSetup {
    int psi = 0;
    QByteArray nas;
    int sst = 0;
    QByteArray sd;
    QByteArray upfAddr;
    quint32 upfTeid = 0;
    int qfi = 1;
};
struct SessionTnl { int psi; QByteArray gnbAddr; quint32 gnbTeid; int qfi; };

// ---- IE value encoders
QByteArray encAmfUeId(quint64 id);
QByteArray encRanUeId(quint32 id);
QByteArray encNasPdu(const QByteArray &nas);
QByteArray encUserLocation(const CoreConfig &c);
QByteArray encSupportedTaList(const CoreConfig &c);
QByteArray encCauseRadio(int value);
QByteArray encCauseNas(int value);
QByteArray encCauseMisc(int value);

// ---- gNB originated messages
QByteArray ngSetupRequest(const CoreConfig &c);
QByteArray ngReset(const CoreConfig &c);
QByteArray ranConfigurationUpdate(const CoreConfig &c);
QByteArray initialUeMessage(const CoreConfig &c, quint32 ranUeId, const QByteArray &nas, int rrcCause,
                            const QByteArray &sTmsi = QByteArray()); // sTmsi: setId(10b)+ptr(6b) 2 bytes + tmsi 4 bytes
QByteArray uplinkNasTransport(const CoreConfig &c, quint64 amfUeId, quint32 ranUeId, const QByteArray &nas);
QByteArray initialContextSetupResponse(quint64 amfUeId, quint32 ranUeId, const QList<SessionTnl> &sessions);
QByteArray initialContextSetupFailure(quint64 amfUeId, quint32 ranUeId, int radioCause);
QByteArray pduSessionResourceSetupResponse(quint64 amfUeId, quint32 ranUeId, const QList<SessionTnl> &sessions);
QByteArray pduSessionResourceReleaseResponse(quint64 amfUeId, quint32 ranUeId, const QList<int> &psis);
QByteArray pduSessionResourceModifyResponse(quint64 amfUeId, quint32 ranUeId);
QByteArray ueContextReleaseRequest(quint64 amfUeId, quint32 ranUeId, int radioCause);
QByteArray ueContextReleaseComplete(quint64 amfUeId, quint32 ranUeId);
QByteArray ueRadioCapabilityInfoIndication(quint64 amfUeId, quint32 ranUeId, const QByteArray &cap);
QByteArray errorIndication(quint64 amfUeId, quint32 ranUeId, bool withIds, int protocolCause);
QByteArray amfConfigurationUpdateAck();

// ---- decoders
bool decUeIds(const ApPdu &p, quint64 *amfUeId, quint32 *ranUeId);
QByteArray decNasPdu(const ApPdu &p);
QList<PduSessionSetup> decSessionSetupList(const QByteArray &ieValue);
QList<int> decSessionReleaseList(const QByteArray &ieValue);
bool decPagingTmsi(const QByteArray &ieValue, QByteArray *sTmsi);
QString decCause(const QByteArray &ieValue);
QString decPrintable(const QByteArray &ieValue);

QString procName(int proc);
QString ieName(int id);
QString messageName(const ApPdu &p);
Field describe(const ApPdu &p);

} // namespace ngap
