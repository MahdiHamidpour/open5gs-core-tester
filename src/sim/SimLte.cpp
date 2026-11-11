#include "SimLte.h"
#include "core/Crypto.h"

using namespace bytes;

SimLte::SimLte(CoreConfig *cfg, QObject *parent) : SimBase(cfg, parent), m_gtp(new GtpU(this))
{
    connect(m_gtp, &GtpU::gpdu, this, &SimLte::onGpdu);
    syncUes();
}

void SimLte::syncUes()
{
    m_ues.clear();
    for (const Subscriber &s : m_cfg->subscribers)
        if (s.enabled) { UeLte u; u.sub = s; m_ues.append(u); }
}
void SimLte::resetState() { syncUes(); m_setupDone = false; }
bool SimLte::isConnected() const { return m_tr && m_tr->isOpen(); }

void SimLte::connectCore()
{
    disconnectCore();
    m_tr = Transport::create(m_cfg->transport, this);
    connect(m_tr, &Transport::connected, this, [this] {
        info(QString("Connected to MME %1:%2").arg(m_cfg->mmeAddr).arg(m_cfg->mmePort));
        emit connectionChanged(true);
        emit event("sim:Connected", -1, QString());
    });
    connect(m_tr, &Transport::disconnected, this, [this] {
        warn("MME connection closed");
        m_setupDone = false;
        emit connectionChanged(false);
        emit event("fail:Disconnected", -1, "connection closed by peer");
    });
    connect(m_tr, &Transport::failed, this, [this](const QString &r) {
        fail("MME transport: " + r);
        emit connectionChanged(false);
        emit event("fail:Connect", -1, r);
    });
    connect(m_tr, &Transport::received, this, &SimLte::onReceived);
    info(QString("Connecting to MME %1:%2 (%3)").arg(m_cfg->mmeAddr).arg(m_cfg->mmePort).arg(m_cfg->transport.toUpper()));
    m_tr->open(m_cfg->mmeAddr, m_cfg->mmePort, m_cfg->transport == "sctp" ? m_cfg->localAddr : QString(), 18);
}

void SimLte::disconnectCore()
{
    if (m_tr) {
        m_tr->disconnect(this);
        m_tr->close();
        m_tr->deleteLater();
        m_tr = nullptr;
        emit connectionChanged(false);
    }
    m_gtp->close();
    m_setupDone = false;
}

void SimLte::ensureGtp()
{
    if (m_gtp->isBound()) return;
    QString err;
    if (!m_gtp->bind(m_cfg->localAddr, m_cfg->gtpPort, &err))
        warn(QString("GTP-U bind %1:%2 failed: %3").arg(m_cfg->localAddr).arg(m_cfg->gtpPort).arg(err));
}

int SimLte::findUeByEnbId(quint32 id) const
{
    for (int i = 0; i < m_ues.size(); ++i)
        if (m_ues[i].enbUeId == id && id != 0) return i;
    return -1;
}

int SimLte::defaultBearer(int ueIdx) const
{
    for (const BearerLte &b : m_ues[ueIdx].bearers) if (b.active && b.isDefault) return b.ebi;
    return 0;
}

// ------------------------------------------------------------------ sending
void SimLte::sendS1ap(const QByteArray &pdu, int ueIdx, const QByteArray &nasPlain, int secHdr)
{
    ApPdu p = apDecode(pdu);
    TraceEntry e;
    e.time = QDateTime::currentDateTime();
    e.to = "MME";
    e.protocol = "S1AP";
    e.raw = pdu;
    e.ue = ueIdx;
    e.detail = Field("Message");
    e.detail.children.append(s1ap::describe(p));
    if (!nasPlain.isEmpty()) {
        e.from = "UE";
        Field n = naseps::describe(nasPlain);
        if (secHdr > 0) n.add("Security header type", QString::number(secHdr));
        e.title = n.value;
        e.subtitle = s1ap::messageName(p);
        e.protocol = "NAS";
        e.detail.children.append(n);
    } else {
        e.from = "eNB";
        e.title = s1ap::messageName(p);
    }
    if (!m_tr || !m_tr->send(pdu, ueIdx >= 0 ? 1 : 0)) {
        e.error = true;
        e.subtitle = "NOT SENT (no connection)";
        emit event("fail:Send", ueIdx, "not connected to MME");
    }
    emit trace(e);
}

void SimLte::sendInitialNas(int ueIdx, const QByteArray &plain, const QByteArray &encoded, int rrcCause, bool withTmsi, int secHdr)
{
    UeLte &u = m_ues[ueIdx];
    u.enbUeId = m_nextEnbUeId++;
    u.mmeIdKnown = false;
    u.connected = true;
    QByteArray tmsi = withTmsi ? naseps::gutiToSTmsi(u.guti) : QByteArray();
    sendS1ap(s1ap::initialUeMessage(*m_cfg, u.enbUeId, encoded, rrcCause, tmsi), ueIdx, plain, secHdr);
}

void SimLte::sendUlNas(int ueIdx, const QByteArray &plain, int secHdr)
{
    UeLte &u = m_ues[ueIdx];
    if (!u.connected || !u.mmeIdKnown) {
        emit event("fail:NoConnection", ueIdx, "UE is not in ECM-CONNECTED");
        return;
    }
    int hdr = secHdr >= 0 ? secHdr : (u.sec.active ? naseps::IntegrityCiphered : naseps::Plain);
    QByteArray nas = hdr > 0 ? naseps::protect(u.sec, plain, hdr) : plain;
    sendS1ap(s1ap::uplinkNasTransport(*m_cfg, u.mmeUeId, u.enbUeId, nas), ueIdx, plain, hdr);
}

void SimLte::sendNas(int ueIdx, const QByteArray &plain, bool protect) { sendUlNas(ueIdx, plain, protect ? -1 : 0); }
void SimLte::sendRawS1ap(const QByteArray &pdu) { sendS1ap(pdu); }

// ------------------------------------------------------------------ procedures
void SimLte::s1Setup() { sendS1ap(s1ap::s1SetupRequest(*m_cfg)); }
void SimLte::s1Reset()
{
    sendS1ap(s1ap::reset(*m_cfg));
    for (UeLte &u : m_ues) { u.connected = false; u.mmeIdKnown = false; }
}
void SimLte::enbConfigurationUpdate() { sendS1ap(s1ap::enbConfigurationUpdate(*m_cfg)); }
void SimLte::sendErrorIndication() { sendS1ap(s1ap::errorIndication(6)); }

void SimLte::attach(int ueIdx, bool withGuti)
{
    UeLte &u = m_ues[ueIdx];
    bool useGuti = withGuti && !u.guti.isEmpty() && u.sec.active;
    u.bearers.clear();
    u.emm = UeLte::Attaching;
    u.pti = (u.pti % 254) + 1;
    QByteArray esm = naseps::pdnConnectivityRequest(u.pti, !m_cfg->apn.isEmpty());
    if (useGuti) {
        QByteArray msg = naseps::attachRequest(u.sec.ksi, u.guti, esm);
        QByteArray enc = naseps::protect(u.sec, msg, naseps::Integrity);
        sendInitialNas(ueIdx, msg, enc, s1ap::MoSignalling, true, naseps::Integrity);
    } else {
        u.sec.reset();
        QByteArray msg = naseps::attachRequest(7, naseps::imsiIdentity(u.sub.imsi), esm);
        sendInitialNas(ueIdx, msg, msg, s1ap::MoSignalling, false, 0);
    }
}

void SimLte::detach(int ueIdx, bool switchOff)
{
    UeLte &u = m_ues[ueIdx];
    bool haveCtx = u.sec.active && !u.guti.isEmpty();
    QByteArray msg = naseps::detachRequest(switchOff, haveCtx ? u.sec.ksi : 7, haveCtx ? u.guti : naseps::imsiIdentity(u.sub.imsi));
    u.switchOffPending = switchOff;
    if (u.connected && u.mmeIdKnown) { sendUlNas(ueIdx, msg); return; }
    QByteArray enc = haveCtx ? naseps::protect(u.sec, msg, naseps::Integrity) : msg;
    sendInitialNas(ueIdx, msg, enc, s1ap::MoSignalling, haveCtx, haveCtx ? naseps::Integrity : 0);
}

void SimLte::releaseUeContext(int ueIdx)
{
    UeLte &u = m_ues[ueIdx];
    if (!u.connected || !u.mmeIdKnown) { emit event("fail:NoConnection", ueIdx, "UE is already idle"); return; }
    sendS1ap(s1ap::ueContextReleaseRequest(u.mmeUeId, u.enbUeId, 20), ueIdx);
}

void SimLte::serviceRequest(int ueIdx, bool mtAccess)
{
    UeLte &u = m_ues[ueIdx];
    if (!u.sec.active || u.guti.isEmpty()) { emit event("fail:NotRegistered", ueIdx, "UE has no GUTI / security context"); return; }
    for (BearerLte &b : u.bearers) b.s1uUp = false;
    u.serviceRequestPending = true;
    QByteArray msg = naseps::serviceRequest(u.sec);
    sendInitialNas(ueIdx, msg, msg, mtAccess ? s1ap::MtAccess : s1ap::MoData, true, naseps::ServiceRequestHdr);
}

void SimLte::trackingAreaUpdate(int ueIdx, bool periodic)
{
    UeLte &u = m_ues[ueIdx];
    if (!u.sec.active || u.guti.isEmpty()) { emit event("fail:NotRegistered", ueIdx, "UE has no GUTI / security context"); return; }
    QByteArray msg = naseps::tauRequest(u.sec.ksi, periodic ? 3 : 0, false, u.guti);
    if (u.connected && u.mmeIdKnown) { sendUlNas(ueIdx, msg); return; }
    QByteArray enc = naseps::protect(u.sec, msg, naseps::Integrity);
    sendInitialNas(ueIdx, msg, enc, s1ap::MoSignalling, true, naseps::Integrity);
}

void SimLte::pdnConnect(int ueIdx, const QString &apn)
{
    UeLte &u = m_ues[ueIdx];
    u.pti = (u.pti % 254) + 1;
    sendUlNas(ueIdx, naseps::pdnConnectivityRequest(u.pti, false, apn));
}

void SimLte::pdnDisconnect(int ueIdx, int ebi)
{
    UeLte &u = m_ues[ueIdx];
    u.pti = (u.pti % 254) + 1;
    sendUlNas(ueIdx, naseps::pdnDisconnectRequest(u.pti, ebi));
}

void SimLte::requestDedicatedBearer(int ueIdx)
{
    UeLte &u = m_ues[ueIdx];
    u.pti = (u.pti % 254) + 1;
    sendUlNas(ueIdx, naseps::bearerResourceAllocationRequest(u.pti, defaultBearer(ueIdx)));
}

void SimLte::sendCapability(int ueIdx)
{
    UeLte &u = m_ues[ueIdx];
    sendS1ap(s1ap::ueCapabilityInfoIndication(u.mmeUeId, u.enbUeId, fromHex("00a0")), ueIdx);
}

void SimLte::sendStatus(int ueIdx, int cause) { sendUlNas(ueIdx, naseps::emmStatus(cause)); }

void SimLte::ping(int ueIdx, int ebi, const QString &dst)
{
    UeLte &u = m_ues[ueIdx];
    if (!ebi) ebi = defaultBearer(ueIdx);
    if (!u.bearers.contains(ebi) || !u.bearers[ebi].active || !u.bearers[ebi].s1uUp) {
        emit event("fail:NoBearer", ueIdx, "no active EPS bearer with user plane");
        return;
    }
    ensureGtp();
    BearerLte &b = u.bearers[ebi];
    quint16 seq = ++u.pingSeq;
    QByteArray pkt = GtpU::icmpEchoRequest(b.ueIp, ipv4FromString(dst), quint16(ueIdx + 1), seq);
    bool ok = m_gtp->sendGpdu(b.sgwAddr, b.sgwTeid, -1, pkt);
    TraceEntry e;
    e.time = QDateTime::currentDateTime();
    e.from = "UE"; e.to = "SGW-U"; e.protocol = "GTP-U"; e.ue = ueIdx;
    e.title = QString("ICMP Echo Request seq=%1").arg(seq);
    e.subtitle = QString("%1 -> %2, TEID 0x%3").arg(ipv4ToString(b.ueIp), dst).arg(b.sgwTeid, 8, 16, QChar('0'));
    e.raw = pkt;
    e.error = !ok;
    e.detail = Field("GTP-U G-PDU", e.title);
    e.detail.add("SGW-U address", ipv4ToString(b.sgwAddr));
    e.detail.add("TEID", QString("0x%1").arg(b.sgwTeid, 8, 16, QChar('0')));
    e.detail.add("Inner IP packet", toHex(pkt));
    emit trace(e);
    if (!ok) emit event("fail:Ping", ueIdx, "could not send GTP-U packet");
}

void SimLte::onGpdu(quint32 teid, const QByteArray &inner)
{
    for (int i = 0; i < m_ues.size(); ++i)
        for (const BearerLte &b : m_ues[i].bearers) {
            if (b.enbTeid != teid) continue;
            quint16 id = 0, seq = 0;
            QByteArray src;
            bool reply = GtpU::parseIcmpEchoReply(inner, &id, &seq, &src);
            TraceEntry e;
            e.time = QDateTime::currentDateTime();
            e.from = "SGW-U"; e.to = "UE"; e.protocol = "GTP-U"; e.ue = i;
            e.title = reply ? QString("ICMP Echo Reply seq=%1").arg(seq) : QString("Downlink packet (%1 bytes)").arg(inner.size());
            e.subtitle = QString("TEID 0x%1").arg(teid, 8, 16, QChar('0'));
            e.raw = inner;
            e.detail = Field("GTP-U G-PDU", e.title);
            e.detail.add("Inner IP packet", toHex(inner));
            emit trace(e);
            if (reply) emit event("sim:PingReply", i, QString("reply from %1 seq=%2").arg(ipv4ToString(src)).arg(seq));
            return;
        }
}

// ------------------------------------------------------------------ receiving
QList<s1ap::ErabTnl> SimLte::acceptErabs(UeLte &u, const QList<s1ap::ErabSetup> &list)
{
    QList<s1ap::ErabTnl> out;
    ensureGtp();
    for (const s1ap::ErabSetup &e : list) {
        BearerLte &b = u.bearers[e.erabId];
        b.ebi = e.erabId;
        b.sgwAddr = e.sgwAddr;
        b.sgwTeid = e.sgwTeid;
        if (!b.enbTeid) b.enbTeid = m_nextTeid++;
        b.s1uUp = true;
        out.append({ e.erabId, ipv4FromString(m_cfg->localAddr), b.enbTeid });
    }
    return out;
}

QByteArray SimLte::openNas(int ueIdx, const QByteArray &raw, Field *detail, QString *title)
{
    NasProtected outer = naseps::parseOuter(raw);
    QByteArray plain = outer.payload;
    QString sec = "plain";
    bool macOk = true;
    if (outer.isProtected && ueIdx >= 0) {
        UeLte &u = m_ues[ueIdx];
        if (outer.hdr == naseps::IntegrityNew) {
            naseps::Msg m = naseps::parse(plain);
            if (m.valid && m.type == naseps::SecurityModeCommand) {
                naseps::Smc s = naseps::decSecurityModeCommand(m);
                QByteArray kasme = u.pendingKasme.isEmpty() ? u.kasme : u.pendingKasme;
                NasSecCtx n;
                n.intAlg = s.intAlg; n.encAlg = s.encAlg; n.ksi = s.ksi;
                n.kInt = crypto::nasKeyEps(kasme, 2, quint8(s.intAlg));
                n.kEnc = crypto::nasKeyEps(kasme, 1, quint8(s.encAlg));
                macOk = crypto::algSupported(s.intAlg) && nassec::unprotectBody(n, outer, false, nullptr);
                if (macOk) { n.active = true; u.sec = n; u.kasme = kasme; u.pendingKasme.clear(); }
            }
        } else if (u.sec.active) {
            bool ciphered = outer.hdr == naseps::IntegrityCiphered || outer.hdr == naseps::IntegrityCipheredNew;
            macOk = nassec::unprotectBody(u.sec, outer, ciphered, &plain);
        } else {
            macOk = false;
        }
        sec = QString("header type %1, SN %2, MAC %3 (%4)").arg(outer.hdr).arg(outer.sn)
                  .arg(toHex(outer.mac), macOk ? "valid" : "INVALID");
        if (!macOk) {
            warn(QString("UE %1: NAS integrity check failed").arg(u.sub.imsi));
            emit event("sim:NasMacFailure", ueIdx, "downlink NAS MAC verification failed");
        }
    }
    Field f = naseps::describe(plain);
    f.add("Security", sec);
    QString t = f.value;
    for (const Field &c : f.children) if (c.name == "ESM") t = f.value + " / " + c.value;
    if (title && title->isEmpty()) *title = t;
    if (detail) detail->children.append(f);
    return macOk ? plain : QByteArray();
}

void SimLte::onReceived(const QByteArray &data)
{
    ApPdu p = apDecode(data);
    TraceEntry e;
    e.time = QDateTime::currentDateTime();
    e.from = "MME"; e.to = "eNB"; e.protocol = "S1AP"; e.raw = data;
    e.detail = Field("Message");
    if (!p.valid) { e.title = "Undecodable S1AP PDU"; e.error = true; emit trace(e); return; }
    e.detail.children.append(s1ap::describe(p));
    QString name = s1ap::messageName(p);

    quint32 mmeId = 0, enbId = 0;
    bool hasIds = s1ap::decUeIds(p, &mmeId, &enbId);
    int ueIdx = hasIds ? findUeByEnbId(enbId) : -1;
    if (hasIds && ueIdx < 0 && mmeId)
        for (int i = 0; i < m_ues.size(); ++i) if (m_ues[i].mmeIdKnown && m_ues[i].mmeUeId == mmeId) ueIdx = i;
    if (ueIdx >= 0 && p.find(s1ap::MME_UE_S1AP_ID)) { m_ues[ueIdx].mmeUeId = mmeId; m_ues[ueIdx].mmeIdKnown = true; }
    e.ue = ueIdx;

    QList<QByteArray> nasRaw;
    QList<s1ap::ErabSetup> erabs;
    QByteArray top = s1ap::decNasPdu(p);
    if (!top.isEmpty()) nasRaw << top;
    if (const ApIe *l = p.find(s1ap::E_RABToBeSetupListCtxtSUReq)) erabs = s1ap::decErabSetupList(l->value, true);
    if (const ApIe *l = p.find(s1ap::E_RABToBeSetupListBearerSUReq)) erabs = s1ap::decErabSetupList(l->value, false);
    for (const auto &s : erabs) if (!s.nas.isEmpty()) nasRaw << s.nas;

    QList<QByteArray> nasPlain;
    QString nasTitle;
    for (const QByteArray &n : nasRaw) {
        QByteArray plain = openNas(ueIdx, n, &e.detail, &nasTitle);
        if (!plain.isEmpty()) nasPlain << plain;
    }
    if (!nasRaw.isEmpty()) { e.to = "UE"; e.protocol = "NAS"; e.title = nasTitle; e.subtitle = name; }
    else e.title = name;
    if (p.type == ApPdu::Unsuccessful || p.proc == s1ap::ErrorIndication) e.error = true;
    emit trace(e);

    QString info;
    if (const ApIe *c = p.find(s1ap::Cause)) info = "cause: " + s1ap::decCause(c->value);
    if (p.type == ApPdu::Unsuccessful || p.proc == s1ap::ErrorIndication) emit event("fail:" + name, ueIdx, info);
    emit event("s1ap:" + name, ueIdx, info);

    switch (p.proc) {
    case s1ap::S1Setup:
        if (p.type == ApPdu::Successful) { m_setupDone = true; this->info("S1 Setup complete"); }
        break;
    case s1ap::InitialContextSetup:
        if (p.type == ApPdu::Initiating && ueIdx >= 0) {
            UeLte &u = m_ues[ueIdx];
            sendS1ap(s1ap::initialContextSetupResponse(u.mmeUeId, u.enbUeId, acceptErabs(u, erabs)), ueIdx);
            if (u.serviceRequestPending) {
                u.serviceRequestPending = false;
                emit event("sim:ServiceAccepted", ueIdx, "bearers re-established");
            }
        }
        break;
    case s1ap::E_RABSetup:
        if (p.type == ApPdu::Initiating && ueIdx >= 0) {
            UeLte &u = m_ues[ueIdx];
            sendS1ap(s1ap::erabSetupResponse(u.mmeUeId, u.enbUeId, acceptErabs(u, erabs)), ueIdx);
        }
        break;
    case s1ap::E_RABModify:
        if (p.type == ApPdu::Initiating && ueIdx >= 0)
            sendS1ap(s1ap::erabModifyResponse(m_ues[ueIdx].mmeUeId, m_ues[ueIdx].enbUeId), ueIdx);
        break;
    case s1ap::E_RABRelease:
        if (p.type == ApPdu::Initiating && ueIdx >= 0) {
            UeLte &u = m_ues[ueIdx];
            QList<int> ids;
            if (const ApIe *l = p.find(s1ap::E_RABToBeReleasedList)) ids = s1ap::decErabReleaseList(l->value);
            for (int id : ids) if (u.bearers.contains(id)) u.bearers[id].s1uUp = false;
            sendS1ap(s1ap::erabReleaseResponse(u.mmeUeId, u.enbUeId, ids), ueIdx);
        }
        break;
    case s1ap::UEContextRelease:
        if (p.type == ApPdu::Initiating && ueIdx >= 0) {
            UeLte &u = m_ues[ueIdx];
            sendS1ap(s1ap::ueContextReleaseComplete(u.mmeUeId, u.enbUeId), ueIdx);
            u.connected = false;
            u.mmeIdKnown = false;
            u.enbUeId = 0;
            for (BearerLte &b : u.bearers) b.s1uUp = false;
            if (u.switchOffPending) {
                u.switchOffPending = false;
                u.emm = UeLte::Deregistered;
                u.bearers.clear();
                emit event("sim:Detached", ueIdx, "switch-off");
            }
            emit event("sim:Idle", ueIdx, info);
        }
        break;
    case s1ap::Paging:
        if (const ApIe *id = p.find(s1ap::UEPagingID)) {
            QByteArray tmsi;
            if (s1ap::decPagingTmsi(id->value, &tmsi))
                for (int i = 0; i < m_ues.size(); ++i)
                    if (naseps::gutiToSTmsi(m_ues[i].guti) == tmsi) {
                        emit event("sim:Paged", i, "S-TMSI " + toHex(tmsi));
                        if (!m_ues[i].connected) serviceRequest(i, true);
                    }
        }
        break;
    case s1ap::MMEConfigurationUpdate:
        if (p.type == ApPdu::Initiating) sendS1ap(s1ap::mmeConfigurationUpdateAck());
        break;
    }

    if (ueIdx >= 0) for (const QByteArray &plain : nasPlain) dispatchNas(ueIdx, plain);
}

void SimLte::dispatchNas(int ueIdx, const QByteArray &plain)
{
    naseps::Msg m = naseps::parse(plain);
    if (!m.valid) return;
    if (m.pd == naseps::PdEmm) handleEmm(ueIdx, m);
    else handleEsm(ueIdx, m);
}

void SimLte::handleAuthentication(int ueIdx, const naseps::Msg &m)
{
    UeLte &u = m_ues[ueIdx];
    naseps::AuthReq a = naseps::decAuthenticationRequest(m);
    QByteArray k = fromHex(u.sub.k);
    QByteArray opc = u.sub.opIsOp ? crypto::opcFromOp(k, fromHex(u.sub.opc)) : fromHex(u.sub.opc);
    if (a.rand.size() != 16 || a.autn.size() != 16 || k.size() != 16 || opc.size() != 16) {
        emit event("fail:Authentication", ueIdx, "malformed RAND/AUTN or subscriber key");
        return;
    }
    QByteArray amf = a.autn.mid(6, 2);
    crypto::MilenageOut probe = crypto::milenage(k, opc, a.rand, QByteArray(6, 0), amf);
    QByteArray sqn = xored(a.autn.left(6), probe.ak);
    crypto::MilenageOut mil = crypto::milenage(k, opc, a.rand, sqn, amf);
    if (mil.macA != a.autn.mid(8, 8) || u.forceMacFailure) {
        bool forced = u.forceMacFailure;
        u.forceMacFailure = false;
        sendUlNas(ueIdx, naseps::authenticationFailure(20));
        if (!forced) emit event("fail:Authentication", ueIdx, "AUTN MAC mismatch: K/OPc do not match the subscriber database");
        return;
    }
    if (u.forceSyncFailure) {
        u.forceSyncFailure = false;
        crypto::MilenageOut rs = crypto::milenage(k, opc, a.rand, sqn, QByteArray(2, 0));
        sendUlNas(ueIdx, naseps::authenticationFailure(21, xored(sqn, rs.akStar) + rs.macS));
        return;
    }
    u.pendingKasme = crypto::kasme(mil.ck, mil.ik, plmn(m_cfg->mcc, m_cfg->mnc), a.autn.left(6));
    QByteArray res = mil.res;
    if (u.forceWrongRes) { u.forceWrongRes = false; res[0] = char(res[0] ^ 0xff); }
    sendUlNas(ueIdx, naseps::authenticationResponse(res));
}

void SimLte::handleEmm(int ueIdx, const naseps::Msg &m)
{
    UeLte &u = m_ues[ueIdx];
    QString name = naseps::msgName(m.pd, m.type);
    QString info;
    switch (m.type) {
    case naseps::AuthenticationRequest:
        emit event("nas:" + name, ueIdx, info);
        handleAuthentication(ueIdx, m);
        return;
    case naseps::SecurityModeCommand: {
        naseps::Smc s = naseps::decSecurityModeCommand(m);
        info = QString("EEA%1 / EIA%2").arg(s.encAlg).arg(s.intAlg);
        emit event("nas:" + name, ueIdx, info);
        if (u.rejectSecurityMode || !crypto::algSupported(s.intAlg) || !crypto::algSupported(s.encAlg)) {
            bool forced = u.rejectSecurityMode;
            u.rejectSecurityMode = false;
            u.sec.reset();
            sendUlNas(ueIdx, naseps::securityModeReject(forced ? 24 : 23), 0);
            if (!forced) emit event("fail:SecurityMode", ueIdx, "algorithm not supported by the simulator: " + info);
            return;
        }
        sendUlNas(ueIdx, naseps::securityModeComplete(s.imeisvRequested ? u.sub.imeisv : QString()), naseps::IntegrityCipheredNew);
        return; }
    case naseps::AttachAccept: {
        naseps::AttachAcc a = naseps::decAttachAccept(m);
        if (!a.guti.isEmpty()) u.guti = a.guti;
        naseps::Msg esm = naseps::parse(a.esm);
        int ebi = esm.ebi;
        if (esm.valid && esm.type == naseps::ActivateDefaultBearerRequest) {
            naseps::DefaultBearer d = naseps::decActivateDefaultBearer(esm);
            BearerLte &b = u.bearers[ebi];
            b.ebi = ebi; b.active = true; b.isDefault = true; b.ueIp = d.address; b.apn = d.apn;
            info = QString("EBI %1, UE IP %2, APN %3").arg(ebi).arg(ipv4ToString(d.address), d.apn);
        }
        u.emm = UeLte::Registered;
        emit event("nas:" + name, ueIdx, info);
        sendUlNas(ueIdx, naseps::attachComplete(naseps::esmSimple(ebi, 0, naseps::ActivateDefaultBearerAccept)));
        emit event("sim:Attached", ueIdx, info);
        return; }
    case naseps::AttachReject: case naseps::TauReject: case naseps::ServiceReject: case naseps::AuthenticationReject:
        if (m.type != naseps::AuthenticationReject) info = naseps::causeNameEmm(u8(m.body, 0));
        u.emm = UeLte::Deregistered;
        u.serviceRequestPending = false;
        emit event("nas:" + name, ueIdx, info);
        emit event("fail:" + name, ueIdx, info);
        return;
    case naseps::IdentityRequest: {
        int type = u8(m.body, 0) & 7;
        emit event("nas:" + name, ueIdx, QString("identity type %1").arg(type));
        sendUlNas(ueIdx, naseps::identityResponse(type == 1 ? naseps::imsiIdentity(u.sub.imsi) : naseps::imeisvIdentity(u.sub.imeisv)));
        return; }
    case naseps::TauAccept: {
        QByteArray guti = naseps::decTauAcceptGuti(m);
        emit event("nas:" + name, ueIdx, info);
        if (!guti.isEmpty()) { u.guti = guti; sendUlNas(ueIdx, naseps::tauComplete()); }
        emit event("sim:TauAccepted", ueIdx, info);
        return; }
    case naseps::GutiReallocationCommand:
        emit event("nas:" + name, ueIdx, info);
        if ((u8(m.body, 1) & 7) == 6) u.guti = m.body.mid(1, u8(m.body, 0));
        sendUlNas(ueIdx, naseps::gutiReallocationComplete());
        return;
    case naseps::DetachAccept:
        u.emm = UeLte::Deregistered;
        u.bearers.clear();
        emit event("nas:" + name, ueIdx, info);
        emit event("sim:Detached", ueIdx, info);
        return;
    case naseps::DetachRequest:
        emit event("nas:" + name, ueIdx, info);
        sendUlNas(ueIdx, naseps::detachAccept());
        u.emm = UeLte::Deregistered;
        u.bearers.clear();
        emit event("sim:NetworkDetached", ueIdx, info);
        return;
    case naseps::EmmStatus:
        info = naseps::causeNameEmm(u8(m.body, 0));
        break;
    }
    emit event("nas:" + name, ueIdx, info);
}

void SimLte::handleEsm(int ueIdx, const naseps::Msg &m)
{
    UeLte &u = m_ues[ueIdx];
    QString name = naseps::msgName(m.pd, m.type);
    QString info;
    switch (m.type) {
    case naseps::EsmInformationRequest:
        emit event("nas:" + name, ueIdx, info);
        sendUlNas(ueIdx, naseps::esmInformationResponse(m.pti, m_cfg->apn));
        return;
    case naseps::ActivateDefaultBearerRequest: {
        naseps::DefaultBearer d = naseps::decActivateDefaultBearer(m);
        BearerLte &b = u.bearers[m.ebi];
        b.ebi = m.ebi; b.active = true; b.isDefault = true; b.ueIp = d.address; b.apn = d.apn;
        info = QString("EBI %1, UE IP %2, APN %3").arg(m.ebi).arg(ipv4ToString(d.address), d.apn);
        emit event("nas:" + name, ueIdx, info);
        sendUlNas(ueIdx, naseps::esmSimple(m.ebi, 0, naseps::ActivateDefaultBearerAccept));
        emit event("sim:PdnConnected", ueIdx, info);
        return; }
    case naseps::ActivateDedicatedBearerRequest: {
        BearerLte &b = u.bearers[m.ebi];
        b.ebi = m.ebi; b.active = true; b.isDefault = false;
        int linked = u8(m.body, 0) & 0x0f;
        if (u.bearers.contains(linked)) b.ueIp = u.bearers[linked].ueIp;
        info = QString("EBI %1 linked to %2").arg(m.ebi).arg(linked);
        emit event("nas:" + name, ueIdx, info);
        sendUlNas(ueIdx, naseps::esmSimple(m.ebi, 0, naseps::ActivateDedicatedBearerAccept));
        emit event("sim:DedicatedBearerActivated", ueIdx, info);
        return; }
    case naseps::ModifyBearerRequest:
        emit event("nas:" + name, ueIdx, info);
        sendUlNas(ueIdx, naseps::esmSimple(m.ebi, 0, naseps::ModifyBearerAccept));
        emit event("sim:BearerModified", ueIdx, info);
        return;
    case naseps::DeactivateBearerRequest:
        info = QString("EBI %1, ESM cause %2").arg(m.ebi).arg(u8(m.body, 0));
        emit event("nas:" + name, ueIdx, info);
        sendUlNas(ueIdx, naseps::esmSimple(m.ebi, 0, naseps::DeactivateBearerAccept));
        u.bearers.remove(m.ebi);
        emit event("sim:BearerDeactivated", ueIdx, info);
        return;
    case naseps::PdnConnectivityReject: case naseps::PdnDisconnectReject: case naseps::BearerResourceAllocationReject:
    case naseps::BearerResourceModificationReject:
        info = QString("ESM cause %1").arg(u8(m.body, 0));
        emit event("nas:" + name, ueIdx, info);
        emit event("fail:" + name, ueIdx, info);
        return;
    }
    emit event("nas:" + name, ueIdx, info);
}
