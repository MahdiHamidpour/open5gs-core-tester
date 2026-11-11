// 5G side: one gNB (NGAP over SCTP, GTP-U on N3) hosting several simulated UEs (5GMM / 5GSM).
#pragma once
#include "SimBase.h"
#include "proto/Ngap.h"
#include "proto/Nas5g.h"
#include <QMap>

struct Session5g {
    int psi = 0;
    bool active = false;       // NAS accept received
    bool n3Up = false;         // tunnel information known
    QByteArray ueIp, upfAddr;
    quint32 upfTeid = 0, gnbTeid = 0;
    int qfi = 1;
};

struct Ue5g {
    Subscriber sub;
    enum Mm { Deregistered, Registering, Registered } mm = Deregistered;
    bool connected = false;    // CM-CONNECTED
    quint32 ranUeId = 0;
    quint64 amfUeId = 0;
    bool amfIdKnown = false;
    NasSecCtx sec;
    QByteArray kamf, pendingKamf;
    int pendingKsi = 0;
    QByteArray guti;
    QByteArray fullRegistrationRequest;
    QMap<int, Session5g> sessions;
    int pti = 0;
    bool switchOffPending = false;
    // negative-test switches (one shot)
    bool forceSyncFailure = false;
    bool forceWrongRes = false;
    bool forceMacFailure = false;
    bool rejectSecurityMode = false;
    quint16 pingSeq = 0;
};

class Sim5G : public SimBase {
    Q_OBJECT
public:
    explicit Sim5G(CoreConfig *cfg, QObject *parent = nullptr);
    QString rat() const override { return "5G"; }
    void connectCore() override;
    void disconnectCore() override;
    bool isConnected() const override;
    void resetState() override;

    int ueCount() const { return m_ues.size(); }
    Ue5g &ue(int i) { return m_ues[i]; }

    // --- node level procedures
    void ngSetup();
    void ngReset();
    void ranConfigurationUpdate();
    void sendErrorIndication();
    // --- UE procedures
    void registerUe(int ue, int regType = 1);
    void establishPduSession(int ue, int psi = 1);
    void releasePduSession(int ue, int psi = 1);
    void modifyPduSession(int ue, int psi = 1);
    void releaseUeContext(int ue);                 // AN release (user inactivity)
    void serviceRequest(int ue, bool withData = true, bool mtAccess = false);
    void deregister(int ue, bool switchOff);
    void ping(int ue, int psi, const QString &dst);
    void sendRadioCapability(int ue);
    void sendStatus(int ue, int cause);
    // --- generic senders for the custom message builder
    void sendRawNgap(const QByteArray &pdu, const QString &label);
    void sendNas(int ue, const QByteArray &plain, bool protect = true);
    bool setupDone() const { return m_setupDone; }

private:
    void onReceived(const QByteArray &data);
    void onGpdu(quint32 teid, const QByteArray &inner);
    QByteArray openNas(int ueIdx, const QByteArray &raw, Field *detail, QString *title);
    void dispatchNas(int ueIdx, const QByteArray &plain);
    void handleMm(int ueIdx, const nas5g::Msg &m);
    void handleSm(int ueIdx, const nas5g::Msg &m);
    void handleAuthentication(int ueIdx, const nas5g::Msg &m);
    void sendNgap(const QByteArray &pdu, int ueIdx = -1, const QByteArray &nasPlain = QByteArray(), int secHdr = -1);
    void sendInitialNas(int ueIdx, const QByteArray &plain, int rrcCause, bool withTmsi, int secHdr);
    void sendUlNas(int ueIdx, const QByteArray &plain, int secHdr = -1);
    void sendSm(int ueIdx, const QByteArray &sm, int psi, int requestType, bool withDnn);
    QList<ngap::SessionTnl> acceptSessions(Ue5g &u, const QList<ngap::PduSessionSetup> &list, int ueIdx);
    int findUeByRanId(quint32 id) const;
    void ensureGtp();
    void syncUes();

    Transport *m_tr = nullptr;
    GtpU *m_gtp;
    QList<Ue5g> m_ues;
    bool m_setupDone = false;
    quint32 m_nextRanUeId = 1;
    quint32 m_nextTeid = 0x1000;
};
