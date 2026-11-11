#include "Sim5G.h"
#include "core/Crypto.h"

using namespace bytes;

Sim5G::Sim5G(CoreConfig *cfg, QObject *parent) : SimBase(cfg, parent), m_gtp(new GtpU(this))
{
    connect(m_gtp, &GtpU::gpdu, this, &Sim5G::onGpdu);
    syncUes();
}

void Sim5G::syncUes()
{
    m_ues.clear();
    for (const Subscriber &s : m_cfg->subscribers)
        if (s.enabled) { Ue5g u; u.sub = s; m_ues.append(u); }
}

void Sim5G::resetState()
{
    syncUes();
    m_setupDone = false;
}

bool Sim5G::isConnected() const { return m_tr && m_tr->isOpen(); }

void Sim5G::connectCore()
{
    disconnectCore();
    m_tr = Transport::create(m_cfg->transport, this);
    connect(m_tr, &Transport::connected, this, [this] {
        info(QString("Connected to AMF %1:%2").arg(m_cfg->amfAddr).arg(m_cfg->amfPort));
        emit connectionChanged(true);
        emit event("sim:Connected", -1, QString());
    });
    connect(m_tr, &Transport::disconnected, this, [this] {
        warn("AMF connection closed");
        m_setupDone = false;
        emit connectionChanged(false);
        emit event("fail:Disconnected", -1, "connection closed by peer");
    });
    connect(m_tr, &Transport::failed, this, [this](const QString &r) {
        fail("AMF transport: " + r);
        emit connectionChanged(false);
        emit event("fail:Connect", -1, r);
    });
    connect(m_tr, &Transport::received, this, &Sim5G::onReceived);
    info(QString("Connecting to AMF %1:%2 (%3)").arg(m_cfg->amfAddr).arg(m_cfg->amfPort).arg(m_cfg->transport.toUpper()));
    m_tr->open(m_cfg->amfAddr, m_cfg->amfPort, m_cfg->transport == "sctp" ? m_cfg->localAddr : QString(), 60);
}

void Sim5G::disconnectCore()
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

void Sim5G::ensureGtp()
{
    if (m_gtp->isBound()) return;
    QString err;
    if (!m_gtp->bind(m_cfg->localAddr, m_cfg->gtpPort, &err))
        warn(QString("GTP-U bind %1:%2 failed: %3").arg(m_cfg->localAddr).arg(m_cfg->gtpPort).arg(err));
}

int Sim5G::findUeByRanId(quint32 id) const
{
    for (int i = 0; i < m_ues.size(); ++i)
        if (m_ues[i].ranUeId == id && m_ues[i].ranUeId != 0) return i;
    return -1;
}

// ------------------------------------------------------------------ sending
void Sim5G::sendNgap(const QByteArray &pdu, int ueIdx, const QByteArray &nasPlain, int secHdr)
{
    ApPdu p = apDecode(pdu);
    TraceEntry e;
    e.time = QDateTime::currentDateTime();
    e.to = "AMF";
    e.protocol = "NGAP";
    e.raw = pdu;
    e.ue = ueIdx;
    e.detail = Field("Message");
    e.detail.children.append(ngap::describe(p));
    if (!nasPlain.isEmpty()) {
        e.from = "UE";
        Field n = nas5g::describe(nasPlain);
        if (secHdr > 0) n.add("Security header type", QString::number(secHdr));
        nas5g::Msg m = nas5g::parse(nasPlain);
        e.title = n.value;
        if (m.type == nas5g::UlNasTransport && !n.children.isEmpty())
            for (const Field &c : n.children) if (c.name == "5GSM") e.title = c.value;
        e.subtitle = ngap::messageName(p);
        e.protocol = "NAS";
        e.detail.children.append(n);
    } else {
        e.from = "gNB";
        e.title = ngap::messageName(p);
    }
    if (!m_tr || !m_tr->send(pdu, ueIdx >= 0 ? 1 : 0)) {
        e.error = true;
        e.subtitle = "NOT SENT (no connection)";
        emit event("fail:Send", ueIdx, "not connected to AMF");
    }
    emit trace(e);
}

void Sim5G::sendInitialNas(int ueIdx, const QByteArray &plain, int rrcCause, bool withTmsi, int secHdr)
{
    Ue5g &u = m_ues[ueIdx];
    u.ranUeId = m_nextRanUeId++;
    u.amfIdKnown = false;
    u.connected = true;
    QByteArray nas = secHdr > 0 ? nas5g::protect(u.sec, plain, secHdr) : plain;
    QByteArray tmsi = withTmsi ? nas5g::gutiToSTmsi(u.guti) : QByteArray();
    sendNgap(ngap::initialUeMessage(*m_cfg, u.ranUeId, nas, rrcCause, tmsi), ueIdx, plain, secHdr);
}

void Sim5G::sendUlNas(int ueIdx, const QByteArray &plain, int secHdr)
{
    Ue5g &u = m_ues[ueIdx];
    if (!u.connected || !u.amfIdKnown) {
        warn(QString("UE %1 has no NAS signalling connection").arg(u.sub.imsi));
        emit event("fail:NoConnection", ueIdx, "UE is not in CM-CONNECTED");
        return;
    }
    int hdr = secHdr >= 0 ? secHdr : (u.sec.active ? nas5g::IntegrityCiphered : nas5g::Plain);
    QByteArray nas = hdr > 0 ? nas5g::protect(u.sec, plain, hdr) : plain;
    sendNgap(ngap::uplinkNasTransport(*m_cfg, u.amfUeId, u.ranUeId, nas), ueIdx, plain, hdr);
}

void Sim5G::sendNas(int ueIdx, const QByteArray &plain, bool protect)
{
    sendUlNas(ueIdx, plain, protect ? -1 : 0);
}

void Sim5G::sendRawNgap(const QByteArray &pdu, const QString &) { sendNgap(pdu); }

void Sim5G::sendSm(int ueIdx, const QByteArray &sm, int psi, int requestType, bool withDnn)
{
    sendUlNas(ueIdx, nas5g::ulNasTransport(sm, psi, requestType, *m_cfg, withDnn));
}

// ------------------------------------------------------------------ node procedures
void Sim5G::ngSetup() { sendNgap(ngap::ngSetupRequest(*m_cfg)); }
void Sim5G::ngReset()
{
    sendNgap(ngap::ngReset(*m_cfg));
    for (Ue5g &u : m_ues) { u.connected = false; u.amfIdKnown = false; }
}
void Sim5G::ranConfigurationUpdate() { sendNgap(ngap::ranConfigurationUpdate(*m_cfg)); }
void Sim5G::sendErrorIndication() { sendNgap(ngap::errorIndication(0, 0, false, 6)); }

// ------------------------------------------------------------------ UE procedures
void Sim5G::registerUe(int ueIdx, int regType)
{
    Ue5g &u = m_ues[ueIdx];
    bool haveCtx = u.sec.active && !u.guti.isEmpty();
    if (regType == 1 || !haveCtx) {
        u.sec.reset();
        u.sessions.clear();
        u.mm = Ue5g::Registering;
        QByteArray id = nas5g::suci(u.sub, *m_cfg);
        u.fullRegistrationRequest = nas5g::registrationRequest(1, 7, id, *m_cfg, false);
        sendInitialNas(ueIdx, nas5g::registrationRequest(1, 7, id, *m_cfg, true), ngap::MoSignalling, false, 0);
        return;
    }
    u.mm = Ue5g::Registering;
    QByteArray full = nas5g::registrationRequest(regType, u.sec.ksi, u.guti, *m_cfg, false);
    u.fullRegistrationRequest = full;
    QByteArray container = crypto::nasCipher(u.sec.encAlg, u.sec.kEnc, u.sec.ulCount, 0, nassec::Uplink, full);
    QByteArray outer = nas5g::registrationRequest(regType, u.sec.ksi, u.guti, *m_cfg, true, container);
    if (u.connected && u.amfIdKnown) sendUlNas(ueIdx, outer, nas5g::Integrity);
    else sendInitialNas(ueIdx, outer, ngap::MoSignalling, true, nas5g::Integrity);
}

void Sim5G::establishPduSession(int ueIdx, int psi)
{
    Ue5g &u = m_ues[ueIdx];
    Session5g s; s.psi = psi;
    u.sessions[psi] = s;
    u.pti = (u.pti % 254) + 1;
    sendSm(ueIdx, nas5g::pduSessionEstablishmentRequest(psi, u.pti, 1), psi, 1, true);
}

void Sim5G::releasePduSession(int ueIdx, int psi)
{
    Ue5g &u = m_ues[ueIdx];
    u.pti = (u.pti % 254) + 1;
    sendSm(ueIdx, nas5g::pduSessionReleaseRequest(psi, u.pti), psi, 0, false);
}

void Sim5G::modifyPduSession(int ueIdx, int psi)
{
    Ue5g &u = m_ues[ueIdx];
    u.pti = (u.pti % 254) + 1;
    sendSm(ueIdx, nas5g::pduSessionModificationRequest(psi, u.pti), psi, 0, false);
}

void Sim5G::releaseUeContext(int ueIdx)
{
    Ue5g &u = m_ues[ueIdx];
    if (!u.connected || !u.amfIdKnown) { emit event("fail:NoConnection", ueIdx, "UE is already idle"); return; }
    sendNgap(ngap::ueContextReleaseRequest(u.amfUeId, u.ranUeId, 20), ueIdx);   // user-inactivity
}

void Sim5G::serviceRequest(int ueIdx, bool withData, bool mtAccess)
{
    Ue5g &u = m_ues[ueIdx];
    if (!u.sec.active || u.guti.isEmpty()) { emit event("fail:NotRegistered", ueIdx, "UE has no 5G-GUTI / security context"); return; }
    quint16 status = 0;
    for (int psi : u.sessions.keys()) if (u.sessions[psi].active) status |= quint16(1 << psi);
    quint16 uplink = withData ? status : 0;
    QByteArray tmsi = nas5g::gutiToSTmsi(u.guti);
    int type = mtAccess ? 2 : (withData && uplink ? 1 : 0);
    QByteArray full = nas5g::serviceRequest(u.sec.ksi, type, tmsi, uplink, status, false);
    QByteArray outer = full;
    if (uplink || status) {
        QByteArray container = crypto::nasCipher(u.sec.encAlg, u.sec.kEnc, u.sec.ulCount, 0, nassec::Uplink, full);
        outer = nas5g::serviceRequest(u.sec.ksi, type, tmsi, 0, 0, true, container);
    }
    for (Session5g &s : u.sessions) s.n3Up = false;
    sendInitialNas(ueIdx, outer, mtAccess ? ngap::MtAccess : ngap::MoData, true, nas5g::Integrity);
}

void Sim5G::deregister(int ueIdx, bool switchOff)
{
    Ue5g &u = m_ues[ueIdx];
    bool haveCtx = u.sec.active && !u.guti.isEmpty();
    QByteArray id = haveCtx ? u.guti : nas5g::suci(u.sub, *m_cfg);
    QByteArray msg = nas5g::deregistrationRequest(switchOff, haveCtx ? u.sec.ksi : 7, id);
    u.switchOffPending = switchOff;
    if (u.connected && u.amfIdKnown) sendUlNas(ueIdx, msg);
    else sendInitialNas(ueIdx, msg, ngap::MoSignalling, haveCtx, haveCtx ? nas5g::Integrity : 0);
}

void Sim5G::sendRadioCapability(int ueIdx)
{
    Ue5g &u = m_ues[ueIdx];
    sendNgap(ngap::ueRadioCapabilityInfoIndication(u.amfUeId, u.ranUeId, fromHex("00a0")), ueIdx);
}

void Sim5G::sendStatus(int ueIdx, int cause) { sendUlNas(ueIdx, nas5g::status5gmm(cause)); }

void Sim5G::ping(int ueIdx, int psi, const QString &dst)
{
    Ue5g &u = m_ues[ueIdx];
    if (!u.sessions.contains(psi) || !u.sessions[psi].active || !u.sessions[psi].n3Up) {
        emit event("fail:NoSession", ueIdx, QString("PDU session %1 has no active user plane").arg(psi));
        return;
    }
    ensureGtp();
    Session5g &s = u.sessions[psi];
    quint16 seq = ++u.pingSeq;
    QByteArray pkt = GtpU::icmpEchoRequest(s.ueIp, ipv4FromString(dst), quint16(ueIdx + 1), seq);
    bool ok = m_gtp->sendGpdu(s.upfAddr, s.upfTeid, s.qfi, pkt);
    TraceEntry e;
    e.time = QDateTime::currentDateTime();
    e.from = "UE"; e.to = "UPF"; e.protocol = "GTP-U"; e.ue = ueIdx;
    e.title = QString("ICMP Echo Request seq=%1").arg(seq);
    e.subtitle = QString("%1 -> %2, TEID 0x%3").arg(ipv4ToString(s.ueIp), dst).arg(s.upfTeid, 8, 16, QChar('0'));
    e.raw = pkt;
    e.error = !ok;
    e.detail = Field("GTP-U G-PDU", e.title);
    e.detail.add("UPF address", ipv4ToString(s.upfAddr));
    e.detail.add("TEID", QString("0x%1").arg(s.upfTeid, 8, 16, QChar('0')));
    e.detail.add("QFI", QString::number(s.qfi));
    e.detail.add("Inner IP packet", toHex(pkt));
    emit trace(e);
    if (!ok) emit event("fail:Ping", ueIdx, "could not send GTP-U packet");
}

void Sim5G::onGpdu(quint32 teid, const QByteArray &inner)
{
    for (int i = 0; i < m_ues.size(); ++i) {
        for (const Session5g &s : m_ues[i].sessions) {
            if (s.gnbTeid != teid) continue;
            quint16 id = 0, seq = 0;
            QByteArray src;
            bool reply = GtpU::parseIcmpEchoReply(inner, &id, &seq, &src);
            TraceEntry e;
            e.time = QDateTime::currentDateTime();
            e.from = "UPF"; e.to = "UE"; e.protocol = "GTP-U"; e.ue = i;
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
}

// ------------------------------------------------------------------ receiving
QList<ngap::SessionTnl> Sim5G::acceptSessions(Ue5g &u, const QList<ngap::PduSessionSetup> &list, int)
{
    QList<ngap::SessionTnl> out;
    ensureGtp();
    for (const ngap::PduSessionSetup &p : list) {
        Session5g &s = u.sessions[p.psi];
        s.psi = p.psi;
        s.upfAddr = p.upfAddr;
        s.upfTeid = p.upfTeid;
        s.qfi = p.qfi;
        if (!s.gnbTeid) s.gnbTeid = m_nextTeid++;
        s.n3Up = true;
        out.append({ p.psi, ipv4FromString(m_cfg->localAddr), s.gnbTeid, s.qfi });
    }
    return out;
}

QByteArray Sim5G::openNas(int ueIdx, const QByteArray &raw, Field *detail, QString *title)
{
    NasProtected outer = nas5g::parseOuter(raw);
    QByteArray plain = outer.payload;
    QString sec = "plain";
    bool macOk = true;
    if (outer.isProtected && ueIdx >= 0) {
        Ue5g &u = m_ues[ueIdx];
        if (outer.hdr == nas5g::IntegrityNew) {
            nas5g::Msg m = nas5g::parse(plain);
            if (m.valid && m.type == nas5g::SecurityModeCommand) {
                nas5g::Smc s = nas5g::decSecurityModeCommand(m);
                QByteArray kamf = u.pendingKamf.isEmpty() ? u.kamf : u.pendingKamf;
                NasSecCtx n;
                n.intAlg = s.intAlg; n.encAlg = s.encAlg; n.ksi = s.ngKsi;
                n.kInt = crypto::nasKey5g(kamf, 2, quint8(s.intAlg));
                n.kEnc = crypto::nasKey5g(kamf, 1, quint8(s.encAlg));
                n.dlCount = 0;
                macOk = crypto::algSupported(s.intAlg) && nassec::unprotectBody(n, outer, false, nullptr);
                if (macOk) { n.active = true; u.sec = n; u.kamf = kamf; u.pendingKamf.clear(); }
            }
        } else if (u.sec.active) {
            bool ciphered = outer.hdr == nas5g::IntegrityCiphered || outer.hdr == nas5g::IntegrityCipheredNew;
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
    Field f = nas5g::describe(plain);
    f.add("Security", sec);
    QString t = f.value;
    for (const Field &c : f.children) if (c.name == "5GSM") t = c.value;
    if (title && title->isEmpty()) *title = t;
    if (detail) detail->children.append(f);
    return macOk ? plain : QByteArray();
}

void Sim5G::onReceived(const QByteArray &data)
{
    ApPdu p = apDecode(data);
    TraceEntry e;
    e.time = QDateTime::currentDateTime();
    e.from = "AMF"; e.to = "gNB"; e.protocol = "NGAP"; e.raw = data;
    e.detail = Field("Message");
    if (!p.valid) {
        e.title = "Undecodable NGAP PDU"; e.error = true;
        emit trace(e);
        return;
    }
    e.detail.children.append(ngap::describe(p));
    QString name = ngap::messageName(p);

    quint64 amfId = 0; quint32 ranId = 0;
    bool hasIds = ngap::decUeIds(p, &amfId, &ranId);
    int ueIdx = hasIds ? findUeByRanId(ranId) : -1;
    if (hasIds && ueIdx < 0 && amfId)       // UE-NGAP-IDs with AMF id only
        for (int i = 0; i < m_ues.size(); ++i) if (m_ues[i].amfIdKnown && m_ues[i].amfUeId == amfId) ueIdx = i;
    if (ueIdx >= 0 && p.find(ngap::AMF_UE_NGAP_ID)) { m_ues[ueIdx].amfUeId = amfId; m_ues[ueIdx].amfIdKnown = true; }
    e.ue = ueIdx;

    // collect NAS PDUs carried by this message
    QList<QByteArray> nasRaw;
    QList<ngap::PduSessionSetup> sessions;
    QByteArray top = ngap::decNasPdu(p);
    if (!top.isEmpty()) nasRaw << top;
    for (int id : { int(ngap::PDUSessionResourceSetupListSUReq), int(ngap::PDUSessionResourceSetupListCxtReq) })
        if (const ApIe *l = p.find(id)) {
            sessions = ngap::decSessionSetupList(l->value);
            for (const auto &s : sessions) if (!s.nas.isEmpty()) nasRaw << s.nas;
        }
    QList<QByteArray> nasPlain;
    QString nasTitle;
    for (const QByteArray &n : nasRaw) {
        QByteArray plain = openNas(ueIdx, n, &e.detail, &nasTitle);
        if (!plain.isEmpty()) nasPlain << plain;
    }
    if (!nasRaw.isEmpty()) { e.to = "UE"; e.protocol = "NAS"; e.title = nasTitle; e.subtitle = name; }
    else e.title = name;
    if (p.type == ApPdu::Unsuccessful || p.proc == ngap::ErrorIndication) e.error = true;
    emit trace(e);

    QString info;
    if (const ApIe *c = p.find(ngap::Cause)) info = "cause: " + ngap::decCause(c->value);
    if (p.type == ApPdu::Unsuccessful || p.proc == ngap::ErrorIndication) emit event("fail:" + name, ueIdx, info);
    emit event("ngap:" + name, ueIdx, info);

    switch (p.proc) {
    case ngap::NGSetup:
        if (p.type == ApPdu::Successful) {
            m_setupDone = true;
            if (const ApIe *n = p.find(ngap::AMFName)) this->info("NG Setup complete, AMF name: " + ngap::decPrintable(n->value));
        }
        break;
    case ngap::InitialContextSetup:
        if (p.type == ApPdu::Initiating && ueIdx >= 0) {
            Ue5g &u = m_ues[ueIdx];
            sendNgap(ngap::initialContextSetupResponse(u.amfUeId, u.ranUeId, acceptSessions(u, sessions, ueIdx)), ueIdx);
        }
        break;
    case ngap::PDUSessionResourceSetup:
        if (p.type == ApPdu::Initiating && ueIdx >= 0) {
            Ue5g &u = m_ues[ueIdx];
            sendNgap(ngap::pduSessionResourceSetupResponse(u.amfUeId, u.ranUeId, acceptSessions(u, sessions, ueIdx)), ueIdx);
        }
        break;
    case ngap::PDUSessionResourceRelease:
        if (p.type == ApPdu::Initiating && ueIdx >= 0) {
            Ue5g &u = m_ues[ueIdx];
            QList<int> psis;
            if (const ApIe *l = p.find(ngap::PDUSessionResourceToReleaseListRelCmd)) psis = ngap::decSessionReleaseList(l->value);
            for (int psi : psis) if (u.sessions.contains(psi)) u.sessions[psi].n3Up = false;
            if (!psis.isEmpty()) sendNgap(ngap::pduSessionResourceReleaseResponse(u.amfUeId, u.ranUeId, psis), ueIdx);
        }
        break;
    case ngap::PDUSessionResourceModify:
        if (p.type == ApPdu::Initiating && ueIdx >= 0)
            sendNgap(ngap::pduSessionResourceModifyResponse(m_ues[ueIdx].amfUeId, m_ues[ueIdx].ranUeId), ueIdx);
        break;
    case ngap::UEContextRelease:
        if (p.type == ApPdu::Initiating && ueIdx >= 0) {
            Ue5g &u = m_ues[ueIdx];
            sendNgap(ngap::ueContextReleaseComplete(u.amfUeId, u.ranUeId), ueIdx);
            u.connected = false;
            u.amfIdKnown = false;
            u.ranUeId = 0;
            for (Session5g &s : u.sessions) s.n3Up = false;
            if (u.switchOffPending) {
                u.switchOffPending = false;
                u.mm = Ue5g::Deregistered;
                u.sessions.clear();
                emit event("sim:Deregistered", ueIdx, "switch-off");
            }
            emit event("sim:Idle", ueIdx, info);
        }
        break;
    case ngap::Paging:
        if (const ApIe *id = p.find(ngap::UEPagingIdentity)) {
            QByteArray tmsi;
            if (ngap::decPagingTmsi(id->value, &tmsi))
                for (int i = 0; i < m_ues.size(); ++i)
                    if (nas5g::gutiToSTmsi(m_ues[i].guti) == tmsi) {
                        emit event("sim:Paged", i, "5G-S-TMSI " + toHex(tmsi));
                        if (!m_ues[i].connected) serviceRequest(i, true, true);
                    }
        }
        break;
    case ngap::AMFConfigurationUpdate:
        if (p.type == ApPdu::Initiating) sendNgap(ngap::amfConfigurationUpdateAck());
        break;
    }

    if (ueIdx >= 0) for (const QByteArray &plain : nasPlain) dispatchNas(ueIdx, plain);
}

void Sim5G::dispatchNas(int ueIdx, const QByteArray &plain)
{
    nas5g::Msg m = nas5g::parse(plain);
    if (!m.valid) return;
    if (m.epd == nas5g::EpdMm) handleMm(ueIdx, m);
    else handleSm(ueIdx, m);
}

void Sim5G::handleAuthentication(int ueIdx, const nas5g::Msg &m)
{
    Ue5g &u = m_ues[ueIdx];
    nas5g::AuthReq a = nas5g::decAuthenticationRequest(m);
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
        warn(QString("UE %1: AUTN MAC %2, sending Authentication Failure (MAC failure)")
                 .arg(u.sub.imsi, forced ? "failure forced by test" : "mismatch - check K/OPc"));
        sendUlNas(ueIdx, nas5g::authenticationFailure(20));
        if (!forced) emit event("fail:Authentication", ueIdx, "AUTN MAC mismatch: K/OPc do not match the subscriber database");
        return;
    }
    if (u.forceSyncFailure) {
        u.forceSyncFailure = false;
        crypto::MilenageOut rs = crypto::milenage(k, opc, a.rand, sqn, QByteArray(2, 0));
        QByteArray auts = xored(sqn, rs.akStar) + rs.macS;
        sendUlNas(ueIdx, nas5g::authenticationFailure(21, auts));
        return;
    }
    QString snn = crypto::servingNetworkName(m_cfg->mcc, m_cfg->mnc);
    QByteArray res = crypto::resStar(mil.ck, mil.ik, snn, a.rand, mil.res);
    QByteArray kausf = crypto::kausf(mil.ck, mil.ik, snn, a.autn.left(6));
    QByteArray kseaf = crypto::kseaf(kausf, snn);
    u.pendingKamf = crypto::kamf(kseaf, u.sub.imsi, a.abba);
    u.pendingKsi = a.ngKsi;
    if (u.forceWrongRes) { u.forceWrongRes = false; res[0] = char(res[0] ^ 0xff); }
    sendUlNas(ueIdx, nas5g::authenticationResponse(res));
}

void Sim5G::handleMm(int ueIdx, const nas5g::Msg &m)
{
    Ue5g &u = m_ues[ueIdx];
    QString name = nas5g::msgName(m.epd, m.type);
    QString info;
    switch (m.type) {
    case nas5g::AuthenticationRequest:
        emit event("nas:" + name, ueIdx, info);
        handleAuthentication(ueIdx, m);
        return;
    case nas5g::SecurityModeCommand: {
        nas5g::Smc s = nas5g::decSecurityModeCommand(m);
        info = QString("5G-EA%1 / 5G-IA%2").arg(s.encAlg).arg(s.intAlg);
        emit event("nas:" + name, ueIdx, info);
        if (u.rejectSecurityMode || !crypto::algSupported(s.intAlg) || !crypto::algSupported(s.encAlg)) {
            bool forced = u.rejectSecurityMode;
            u.rejectSecurityMode = false;
            u.sec.reset();
            sendUlNas(ueIdx, nas5g::securityModeReject(forced ? 24 : 23), 0);
            if (!forced) emit event("fail:SecurityMode", ueIdx, "algorithm not supported by the simulator: " + info);
            return;
        }
        u.sec.ulCount = 0;
        sendUlNas(ueIdx, nas5g::securityModeComplete(s.imeisvRequested ? u.sub.imeisv : QString(), u.fullRegistrationRequest),
                  nas5g::IntegrityCipheredNew);
        return; }
    case nas5g::RegistrationAccept: {
        nas5g::RegAccept r = nas5g::decRegistrationAccept(m);
        if (!r.guti.isEmpty()) u.guti = r.guti;
        u.mm = Ue5g::Registered;
        info = "5G-GUTI " + toHex(u.guti);
        emit event("nas:" + name, ueIdx, info);
        sendUlNas(ueIdx, nas5g::registrationComplete());
        emit event("sim:Registered", ueIdx, info);
        return; }
    case nas5g::RegistrationReject: case nas5g::ServiceReject: case nas5g::AuthenticationReject: {
        if (m.type != nas5g::AuthenticationReject) info = nas5g::causeName5gmm(nas5g::decCause(m));
        u.mm = Ue5g::Deregistered;
        emit event("nas:" + name, ueIdx, info);
        emit event("fail:" + name, ueIdx, info);
        return; }
    case nas5g::IdentityRequest: {
        int type = u8(m.body, 0) & 7;
        emit event("nas:" + name, ueIdx, QString("identity type %1").arg(type));
        QByteArray id = type == 5 || type == 3 ? nas5g::imeisvIdentity(u.sub.imeisv) : nas5g::suci(u.sub, *m_cfg);
        sendUlNas(ueIdx, nas5g::identityResponse(id));
        return; }
    case nas5g::ConfigurationUpdateCommand: {
        auto opt = nas5g::parseOptional(m.body, 0);
        if (opt.contains(0x77) && (u8(opt[0x77], 0) & 7) == 2) u.guti = opt[0x77];
        emit event("nas:" + name, ueIdx, info);
        if (opt.contains(0xd0) && (u8(opt[0xd0], 0) & 1)) sendUlNas(ueIdx, nas5g::configurationUpdateComplete());
        return; }
    case nas5g::ServiceAccept:
        emit event("nas:" + name, ueIdx, info);
        emit event("sim:ServiceAccepted", ueIdx, info);
        return;
    case nas5g::DeregistrationAcceptUe:
        u.mm = Ue5g::Deregistered;
        u.sessions.clear();
        emit event("nas:" + name, ueIdx, info);
        emit event("sim:Deregistered", ueIdx, info);
        return;
    case nas5g::DeregistrationRequestNw:
        emit event("nas:" + name, ueIdx, info);
        sendUlNas(ueIdx, nas5g::deregistrationAcceptNw());
        u.mm = Ue5g::Deregistered;
        u.sessions.clear();
        emit event("sim:NetworkDeregistered", ueIdx, info);
        return;
    case nas5g::DlNasTransport: {
        nas5g::DlTransport d = nas5g::decDlNasTransport(m);
        emit event("nas:" + name, ueIdx, info);
        auto opt = nas5g::parseOptional(m.body, 3 + d.container.size());
        if (opt.contains(0x58)) {       // AMF could not forward the payload
            info = nas5g::causeName5gmm(u8(opt[0x58], 0));
            emit event("fail:DL NAS Transport", ueIdx, "payload not forwarded: " + info);
        } else if (d.containerType == 1) {
            nas5g::Msg sm = nas5g::parse(d.container);
            if (sm.valid) handleSm(ueIdx, sm);
        }
        return; }
    case nas5g::Status5gmm:
        info = nas5g::causeName5gmm(nas5g::decCause(m));
        break;
    }
    emit event("nas:" + name, ueIdx, info);
}

void Sim5G::handleSm(int ueIdx, const nas5g::Msg &m)
{
    Ue5g &u = m_ues[ueIdx];
    QString name = nas5g::msgName(m.epd, m.type);
    QString info;
    switch (m.type) {
    case nas5g::PduSessionEstablishmentAccept: {
        nas5g::PduAccept a = nas5g::decPduSessionEstablishmentAccept(m);
        Session5g &s = u.sessions[m.psi];
        s.psi = m.psi;
        s.active = true;
        s.ueIp = a.address.left(4);
        info = QString("PSI %1, UE IP %2, DNN %3").arg(m.psi).arg(ipv4ToString(s.ueIp), a.dnn);
        emit event("nas:" + name, ueIdx, info);
        emit event("sim:PduSessionEstablished", ueIdx, info);
        return; }
    case nas5g::PduSessionEstablishmentReject: case nas5g::PduSessionReleaseReject: case nas5g::PduSessionModificationReject:
        info = QString("5GSM cause %1").arg(nas5g::decCause(m));
        u.sessions.remove(m.type == nas5g::PduSessionEstablishmentReject ? m.psi : -1);
        emit event("nas:" + name, ueIdx, info);
        emit event("fail:" + name, ueIdx, info);
        return;
    case nas5g::PduSessionReleaseCommand:
        info = QString("PSI %1, 5GSM cause %2").arg(m.psi).arg(nas5g::decCause(m));
        emit event("nas:" + name, ueIdx, info);
        sendSm(ueIdx, nas5g::pduSessionReleaseComplete(m.psi, m.pti), m.psi, 0, false);
        u.sessions.remove(m.psi);
        emit event("sim:PduSessionReleased", ueIdx, info);
        return;
    case nas5g::PduSessionModificationCommand:
        emit event("nas:" + name, ueIdx, info);
        sendSm(ueIdx, nas5g::pduSessionModificationComplete(m.psi, m.pti), m.psi, 0, false);
        emit event("sim:PduSessionModified", ueIdx, info);
        return;
    }
    emit event("nas:" + name, ueIdx, info);
}
