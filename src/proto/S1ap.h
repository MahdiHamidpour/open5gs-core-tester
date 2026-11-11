// S1AP (TS 36.413) message builders and IE decoders for the eNB side.
#pragma once
#include "Ap.h"
#include "core/Bytes.h"
#include "sim/Config.h"

namespace s1ap {

enum Proc {
    HandoverPreparation = 0, E_RABSetup = 5, E_RABModify = 6, E_RABRelease = 7, InitialContextSetup = 9,
    Paging = 10, DownlinkNASTransport = 11, InitialUEMessage = 12, UplinkNASTransport = 13, Reset = 14,
    ErrorIndication = 15, S1Setup = 17, UEContextReleaseRequest = 18, UEContextModification = 21,
    UECapabilityInfoIndication = 22, UEContextRelease = 23, ENBConfigurationUpdate = 29,
    MMEConfigurationUpdate = 30
};
enum Ie {
    MME_UE_S1AP_ID = 0, Cause = 2, eNB_UE_S1AP_ID = 8, E_RABReleaseItemBearerRelComp = 15,
    E_RABToBeSetupListBearerSUReq = 16, E_RABToBeSetupItemBearerSUReq = 17, E_RABToBeSetupListCtxtSUReq = 24,
    NAS_PDU = 26, E_RABSetupListBearerSURes = 28, E_RABModifyListBearerModRes = 31, E_RABToBeReleasedList = 33,
    E_RABItem = 35, E_RABSetupItemBearerSURes = 39, UEPagingID = 43, E_RABSetupItemCtxtSURes = 50,
    E_RABSetupListCtxtSURes = 51, E_RABToBeSetupItemCtxtSUReq = 52, Global_ENB_ID = 59, eNBname = 60,
    MMEname = 61, SupportedTAs = 64, TAI = 67, E_RABReleaseListBearerRelComp = 69, UERadioCapability = 74,
    ResetType = 92, S_TMSI = 96, UE_S1AP_IDs = 99, EUTRAN_CGI = 100, RRC_Establishment_Cause = 134,
    DefaultPagingDRX = 137
};
enum RrcCause { MtAccess = 2, MoSignalling = 3, MoData = 4 };

struct ErabSetup { int erabId = 0; int qci = 0; QByteArray sgwAddr; quint32 sgwTeid = 0; QByteArray nas; };
struct ErabTnl { int erabId; QByteArray enbAddr; quint32 enbTeid; };

QByteArray s1SetupRequest(const CoreConfig &c);
QByteArray reset(const CoreConfig &c);
QByteArray enbConfigurationUpdate(const CoreConfig &c);
QByteArray initialUeMessage(const CoreConfig &c, quint32 enbUeId, const QByteArray &nas, int rrcCause,
                            const QByteArray &sTmsi = QByteArray());   // sTmsi: MMEC(1) + M-TMSI(4)
QByteArray uplinkNasTransport(const CoreConfig &c, quint32 mmeUeId, quint32 enbUeId, const QByteArray &nas);
QByteArray initialContextSetupResponse(quint32 mmeUeId, quint32 enbUeId, const QList<ErabTnl> &erabs);
QByteArray erabSetupResponse(quint32 mmeUeId, quint32 enbUeId, const QList<ErabTnl> &erabs);
QByteArray erabReleaseResponse(quint32 mmeUeId, quint32 enbUeId, const QList<int> &erabIds);
QByteArray erabModifyResponse(quint32 mmeUeId, quint32 enbUeId);
QByteArray ueContextReleaseRequest(quint32 mmeUeId, quint32 enbUeId, int radioCause);
QByteArray ueContextReleaseComplete(quint32 mmeUeId, quint32 enbUeId);
QByteArray ueCapabilityInfoIndication(quint32 mmeUeId, quint32 enbUeId, const QByteArray &cap);
QByteArray errorIndication(int protocolCause);
QByteArray mmeConfigurationUpdateAck();
QByteArray encMmeUeId(quint32 id);
QByteArray encEnbUeId(quint32 id);

bool decUeIds(const ApPdu &p, quint32 *mmeUeId, quint32 *enbUeId);
QByteArray decNasPdu(const ApPdu &p);
QList<ErabSetup> decErabSetupList(const QByteArray &ieValue, bool ctxt);
QList<int> decErabReleaseList(const QByteArray &ieValue);
bool decPagingTmsi(const QByteArray &ieValue, QByteArray *sTmsi);
QString decCause(const QByteArray &ieValue);

QString procName(int proc);
QString ieName(int id);
QString messageName(const ApPdu &p);
Field describe(const ApPdu &p);

} // namespace s1ap
