// LTE side: one eNB (S1AP over SCTP, GTP-U on S1-U) hosting several simulated UEs (EMM / ESM).
#pragma once
#include "SimBase.h"
#include "proto/S1ap.h"
#include "proto/NasEps.h"
#include <QMap>

struct BearerLte {
    int ebi = 0;
    bool active = false;
    bool s1uUp = false;
    bool isDefault = true;
    QByteArray ueIp, sgwAddr;
    quint32 sgwTeid = 0, enbTeid = 0;
    QString apn;
};

struct UeLte {
    Subscriber sub;
    enum Emm { Deregistered, Attaching, Registered } emm = Deregistered;
    bool connected = false;
    quint32 enbUeId = 0, mmeUeId = 0;
    bool mmeIdKnown = false;
    NasSecCtx sec;
    QByteArray kasme, pendingKasme;
    QByteArray guti;
    QMap<int, BearerLte> bearers;
    int pti = 0;
    bool switchOffPending = false;
    bool serviceRequestPending = false;
    bool forceSyncFailure = false, forceWrongRes = false, forceMacFailure = false, rejectSecurityMode = false;
    quint16 pingSeq = 0;
};

class SimLte : public SimBase {
    Q_OBJECT
public:
    explicit SimLte(CoreConfig *cfg, QObject *parent = nullptr);
    QString rat() const override { return "LTE"; }
    void connectCore() override;
    void disconnectCore() override;
    bool isConnected() const override;
    void resetState() override;

    int ueCount() const { return m_ues.size(); }
    UeLte &ue(int i) { return m_ues[i]; }
    bool setupDone() const { return m_setupDone; }
    int defaultBearer(int ue) const;

    void s1Setup();
    void s1Reset();
    void enbConfigurationUpdate();
    void sendErrorIndication();
    void attach(int ue, bool withGuti = false);
    void detach(int ue, bool switchOff);
    void releaseUeContext(int ue);
    void serviceRequest(int ue, bool mtAccess = false);
    void trackingAreaUpdate(int ue, bool periodic);
    void pdnConnect(int ue, const QString &apn);
    void pdnDisconnect(int ue, int ebi);
    void requestDedicatedBearer(int ue);
    void ping(int ue, int ebi, const QString &dst);
    void sendCapability(int ue);
    void sendStatus(int ue, int cause);
    void sendRawS1ap(const QByteArray &pdu);
    void sendNas(int ue, const QByteArray &plain, bool protect = true);

private:
    void onReceived(const QByteArray &data);
    void onGpdu(quint32 teid, const QByteArray &inner);
    QByteArray openNas(int ueIdx, const QByteArray &raw, Field *detail, QString *title);
    void dispatchNas(int ueIdx, const QByteArray &plain);
    void handleEmm(int ueIdx, const naseps::Msg &m);
    void handleEsm(int ueIdx, const naseps::Msg &m);
    void handleAuthentication(int ueIdx, const naseps::Msg &m);
    void sendS1ap(const QByteArray &pdu, int ueIdx = -1, const QByteArray &nasPlain = QByteArray(), int secHdr = -1);
    void sendInitialNas(int ueIdx, const QByteArray &plain, const QByteArray &encoded, int rrcCause, bool withTmsi, int secHdr);
    void sendUlNas(int ueIdx, const QByteArray &plain, int secHdr = -1);
    QList<s1ap::ErabTnl> acceptErabs(UeLte &u, const QList<s1ap::ErabSetup> &list);
    int findUeByEnbId(quint32 id) const;
    void ensureGtp();
    void syncUes();

    Transport *m_tr = nullptr;
    GtpU *m_gtp;
    QList<UeLte> m_ues;
    bool m_setupDone = false;
    quint32 m_nextEnbUeId = 1;
    quint32 m_nextTeid = 0x2000;
};
