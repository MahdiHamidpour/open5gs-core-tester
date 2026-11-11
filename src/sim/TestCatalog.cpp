// Built-in test cases. Each one is composed from precondition steps (skipped when already satisfied)
// followed by the procedure under test.
#include "Scenario.h"

namespace {

using Steps = QList<Step>;

Step step(const QString &label, std::function<void()> action, const QStringList &waitFor, int timeoutMs = 0,
          std::function<bool()> skipIf = nullptr)
{
    Step s; s.label = label; s.action = std::move(action); s.waitFor = waitFor; s.timeoutMs = timeoutMs; s.skipIf = std::move(skipIf);
    return s;
}
Step settle(int ms = 300) { return step("Settle", nullptr, {}, ms); }

// ------------------------------------------------------------------ 5G building blocks
Steps nrLink(TestContext c)
{
    return {
        step("Connect to AMF (SCTP)", [c] { c.nr->connectCore(); }, { "sim:Connected" }, 0, [c] { return c.nr->isConnected(); }),
        step("NG Setup", [c] { c.nr->ngSetup(); }, { "ngap:NGSetupResponse" }, 0, [c] { return c.nr->setupDone(); }),
    };
}
Steps nrRegistered(TestContext c)
{
    Steps s = nrLink(c);
    s << step("Initial registration", [c] { c.nr->registerUe(c.ue, 1); }, { "sim:Registered" }, 0,
              [c] { return c.nr->ue(c.ue).mm == Ue5g::Registered; });
    return s;
}
Steps nrConnected(TestContext c)
{
    Steps s = nrRegistered(c);
    s << step("Service request (leave CM-IDLE)", [c] { c.nr->serviceRequest(c.ue, true); }, { "sim:ServiceAccepted" }, 0,
              [c] { return c.nr->ue(c.ue).connected; });
    return s;
}
bool nrSessionUp(TestContext c, int psi)
{
    const Ue5g &u = c.nr->ue(c.ue);
    return u.sessions.contains(psi) && u.sessions[psi].active;
}
Steps nrSession(TestContext c, int psi = 1)
{
    Steps s = nrConnected(c);
    s << step("PDU session establishment", [c, psi] { c.nr->establishPduSession(c.ue, psi); }, { "sim:PduSessionEstablished" }, 0,
              [c, psi] { return nrSessionUp(c, psi); });
    return s;
}
Steps nrIdle(TestContext c)
{
    return { step("AN release (go to CM-IDLE)", [c] { c.nr->releaseUeContext(c.ue); }, { "sim:Idle" }, 0,
                  [c] { return !c.nr->ue(c.ue).connected; }) };
}
Steps nrFresh(TestContext c)   // make sure the UE starts deregistered
{
    return { step("Deregister (clean start)", [c] { c.nr->deregister(c.ue, true); }, { "sim:Deregistered" }, 0,
                  [c] { return c.nr->ue(c.ue).mm != Ue5g::Registered; }),
             settle() };
}

// ------------------------------------------------------------------ LTE building blocks
Steps lteLink(TestContext c)
{
    return {
        step("Connect to MME (SCTP)", [c] { c.lte->connectCore(); }, { "sim:Connected" }, 0, [c] { return c.lte->isConnected(); }),
        step("S1 Setup", [c] { c.lte->s1Setup(); }, { "s1ap:S1SetupResponse" }, 0, [c] { return c.lte->setupDone(); }),
    };
}
Steps lteAttached(TestContext c)
{
    Steps s = lteLink(c);
    s << step("Attach", [c] { c.lte->attach(c.ue); }, { "sim:Attached" }, 0,
              [c] { return c.lte->ue(c.ue).emm == UeLte::Registered; });
    return s;
}
Steps lteConnected(TestContext c)
{
    Steps s = lteAttached(c);
    s << step("Service request (leave ECM-IDLE)", [c] { c.lte->serviceRequest(c.ue); }, { "sim:ServiceAccepted" }, 0,
              [c] { return c.lte->ue(c.ue).connected; });
    return s;
}
Steps lteIdle(TestContext c)
{
    return { step("S1 release (go to ECM-IDLE)", [c] { c.lte->releaseUeContext(c.ue); }, { "sim:Idle" }, 0,
                  [c] { return !c.lte->ue(c.ue).connected; }) };
}
Steps lteFresh(TestContext c)
{
    return { step("Detach (clean start)", [c] { c.lte->detach(c.ue, true); }, { "sim:Detached" }, 0,
                  [c] { return c.lte->ue(c.ue).emm != UeLte::Registered; }),
             settle() };
}

TestCase tc(const QString &id, const QString &rat, const QString &group, const QString &title, const QString &desc,
            std::function<Steps(TestContext &)> build, const QStringList &tolerated = {})
{
    TestCase t; t.id = id; t.rat = rat; t.group = group; t.title = title; t.description = desc;
    t.build = std::move(build); t.tolerated = tolerated;
    return t;
}

} // namespace

QList<TestCase> allTestCases()
{
    QList<TestCase> l;
    const QString N = "5G", L = "LTE";

    // ============================================================ 5G: NGAP interface management
    l << tc("nr.ngsetup", N, "NGAP interface management", "NG Setup",
            "Opens a fresh SCTP association to the AMF and performs NG Setup (TS 38.413 8.7.1). "
            "Passes when NGSetupResponse is received; NGSetupFailure (wrong PLMN/TAC/slice) fails the test.",
            [](TestContext &c) { TestContext x = c; return Steps{
                step("Connect to AMF (SCTP)", [x] { x.nr->resetState(); x.nr->connectCore(); }, { "sim:Connected" }),
                step("NG Setup", [x] { x.nr->ngSetup(); }, { "ngap:NGSetupResponse" }) }; });
    l << tc("nr.ngreset", N, "NGAP interface management", "NG Reset",
            "gNB initiated NG Reset of the whole interface (TS 38.413 8.7.4). Expects NGResetAcknowledge.",
            [](TestContext &c) { TestContext x = c; Steps s = nrLink(x);
                s << step("NG Reset", [x] { x.nr->ngReset(); }, { "ngap:NGResetAcknowledge" });
                return s; });
    l << tc("nr.ranconfig", N, "NGAP interface management", "RAN Configuration Update",
            "Sends RANConfigurationUpdate with the supported TA list (TS 38.413 8.7.2). Expects the acknowledge.",
            [](TestContext &c) { TestContext x = c; Steps s = nrLink(x);
                s << step("RAN Configuration Update", [x] { x.nr->ranConfigurationUpdate(); }, { "ngap:RANConfigurationUpdateAcknowledge" });
                return s; });
    l << tc("nr.errorind", N, "NGAP interface management", "Error Indication (gNB originated)",
            "Sends an ErrorIndication with a protocol cause. The AMF must keep the association up; "
            "the test passes when the link is still alive after one second.",
            [](TestContext &c) { TestContext x = c; Steps s = nrLink(x);
                s << step("Error Indication", [x] { x.nr->sendErrorIndication(); }, {}, 1000);
                return s; });

    // ============================================================ 5G: 5GMM
    l << tc("nr.register", N, "5GMM registration", "Initial Registration",
            "Full initial registration with SUCI (null scheme): Registration Request, 5G-AKA authentication, "
            "NAS Security Mode, Initial Context Setup, Registration Accept / Complete (TS 23.502 4.2.2.2.2).",
            [](TestContext &c) { TestContext x = c; Steps s = nrLink(x); s << nrFresh(x);
                s << step("Registration Request", [x] { x.nr->registerUe(x.ue, 1); }, { "nas:Authentication Request" });
                s << step("5G-AKA authentication", nullptr, { "nas:Security Mode Command" });
                s << step("NAS security + Initial Context Setup", nullptr, { "sim:Registered" });
                s << settle();
                return s; });
    l << tc("nr.register.periodic", N, "5GMM registration", "Periodic Registration Update",
            "Registration Request with type 'periodic registration updating' on an existing NAS connection, "
            "integrity protected with the current security context.",
            [](TestContext &c) { TestContext x = c; Steps s = nrConnected(x);
                s << step("Registration Request (periodic)", [x] { x.nr->registerUe(x.ue, 3); }, { "sim:Registered" });
                return s; });
    l << tc("nr.register.mobility", N, "5GMM registration", "Mobility Registration Update from CM-IDLE",
            "The UE goes idle and sends a mobility registration update with its 5G-GUTI in an Initial UE Message.",
            [](TestContext &c) { TestContext x = c; Steps s = nrConnected(x); s << nrIdle(x) << settle();
                s << step("Registration Request (mobility)", [x] { x.nr->registerUe(x.ue, 2); }, { "sim:Registered" });
                return s; });
    l << tc("nr.auth.sync", N, "5GMM security", "Authentication with Synch Failure (SQN re-synchronisation)",
            "The UE answers the first Authentication Request with Authentication Failure (cause #21) carrying AUTS. "
            "The network must re-synchronise SQN via UDM/AUSF and send a second challenge.",
            [](TestContext &c) { TestContext x = c; Steps s = nrLink(x); s << nrFresh(x);
                s << step("Registration, UE reports Synch failure", [x] { x.nr->ue(x.ue).forceSyncFailure = true; x.nr->registerUe(x.ue, 1); },
                          { "nas:Authentication Request" });
                s << step("Second challenge after re-sync", nullptr, { "nas:Authentication Request" });
                s << step("Registration completes", nullptr, { "sim:Registered" });
                return s; });
    l << tc("nr.auth.mac", N, "5GMM security", "Authentication Failure (MAC failure)",
            "Negative test: the UE reports MAC failure (cause #20). The AMF is expected to answer with Authentication Reject.",
            [](TestContext &c) { TestContext x = c; Steps s = nrLink(x); s << nrFresh(x);
                s << step("Registration, UE reports MAC failure", [x] { x.nr->ue(x.ue).forceMacFailure = true; x.nr->registerUe(x.ue, 1); },
                          { "nas:Authentication Reject", "sim:Idle" });
                return s; }, { "fail:Authentication Reject" });
    l << tc("nr.auth.res", N, "5GMM security", "Authentication with wrong RES*",
            "Negative test: the UE returns a corrupted RES*. The network must reject the authentication.",
            [](TestContext &c) { TestContext x = c; Steps s = nrLink(x); s << nrFresh(x);
                s << step("Registration with wrong RES*", [x] { x.nr->ue(x.ue).forceWrongRes = true; x.nr->registerUe(x.ue, 1); },
                          { "nas:Authentication Reject", "nas:Registration Reject" });
                return s; }, { "fail:Authentication Reject", "fail:Registration Reject" });
    l << tc("nr.smc.reject", N, "5GMM security", "Security Mode Reject",
            "Negative test: the UE rejects the Security Mode Command (cause #24). The AMF must release the UE.",
            [](TestContext &c) { TestContext x = c; Steps s = nrLink(x); s << nrFresh(x);
                s << step("Registration, UE rejects Security Mode", [x] { x.nr->ue(x.ue).rejectSecurityMode = true; x.nr->registerUe(x.ue, 1); },
                          { "nas:Security Mode Command" });
                s << step("AMF releases the UE", nullptr, { "sim:Idle", "nas:Registration Reject" });
                return s; }, { "fail:Registration Reject" });
    l << tc("nr.service", N, "5GMM connection management", "Service Request (UE triggered)",
            "The UE is moved to CM-IDLE and comes back with a Service Request. With active PDU sessions the "
            "user plane is re-established through Initial Context Setup (TS 23.502 4.2.3.2).",
            [](TestContext &c) { TestContext x = c; Steps s = nrConnected(x); s << nrIdle(x) << settle();
                s << step("Service Request", [x] { x.nr->serviceRequest(x.ue, true); }, { "sim:ServiceAccepted" });
                return s; });
    l << tc("nr.anrelease", N, "5GMM connection management", "AN Release (UE Context Release)",
            "gNB sends UEContextReleaseRequest (user inactivity); AMF answers with UEContextReleaseCommand, "
            "gNB completes (TS 23.502 4.2.6).",
            [](TestContext &c) { TestContext x = c; Steps s = nrConnected(x);
                s << step("UE Context Release Request", [x] { x.nr->releaseUeContext(x.ue); }, { "sim:Idle" });
                return s; });
    l << tc("nr.paging", N, "5GMM connection management", "Paging + network triggered Service Request",
            "Puts the UE in CM-IDLE with an active PDU session and waits up to 60 s for NGAP Paging. "
            "Trigger it from the core side, for example by pinging the UE address on the UPF host. "
            "The UE answers the page with a Service Request.",
            [](TestContext &c) { TestContext x = c; Steps s = nrSession(x); s << nrIdle(x);
                s << step("Waiting for Paging (send downlink data to the UE now)", nullptr, { "sim:Paged" }, 60000);
                s << step("Service Request after paging", nullptr, { "sim:ServiceAccepted" });
                return s; });
    l << tc("nr.dereg", N, "5GMM registration", "UE initiated Deregistration (normal)",
            "Deregistration Request / Accept followed by the release of the NAS signalling connection.",
            [](TestContext &c) { TestContext x = c; Steps s = nrConnected(x);
                s << step("Deregistration Request", [x] { x.nr->deregister(x.ue, false); }, { "sim:Deregistered" });
                s << step("UE context release", nullptr, { "sim:Idle" });
                return s; });
    l << tc("nr.dereg.off", N, "5GMM registration", "UE initiated Deregistration (switch-off)",
            "Deregistration Request with the switch-off flag. No Deregistration Accept is expected; "
            "the AMF releases the UE context.",
            [](TestContext &c) { TestContext x = c; Steps s = nrConnected(x);
                s << step("Deregistration Request (switch-off)", [x] { x.nr->deregister(x.ue, true); }, { "sim:Deregistered" });
                return s; });
    l << tc("nr.status", N, "5GMM common procedures", "5GMM Status (UE originated)",
            "Sends 5GMM STATUS with cause #111. The network must not release the UE.",
            [](TestContext &c) { TestContext x = c; Steps s = nrConnected(x);
                s << step("5GMM Status", [x] { x.nr->sendStatus(x.ue, 111); }, {}, 1000);
                return s; });
    l << tc("nr.radiocap", N, "NGAP UE context", "UE Radio Capability Info Indication",
            "gNB reports the UE radio capability to the AMF. No response is defined.",
            [](TestContext &c) { TestContext x = c; Steps s = nrConnected(x);
                s << step("UE Radio Capability Info Indication", [x] { x.nr->sendRadioCapability(x.ue); }, {}, 1000);
                return s; });

    // ============================================================ 5G: 5GSM + user plane
    l << tc("nr.pdu.establish", N, "5GSM sessions", "PDU Session Establishment (IPv4)",
            "UE requested PDU session establishment for the configured DNN and S-NSSAI, including "
            "NGAP PDU Session Resource Setup towards the UPF (TS 23.502 4.3.2.2.1).",
            [](TestContext &c) { TestContext x = c; Steps s = nrConnected(x);
                s << step("Release existing session", [x] { x.nr->releasePduSession(x.ue, 1); }, { "sim:PduSessionReleased" }, 0,
                          [x] { return !nrSessionUp(x, 1); });
                s << settle();
                s << step("PDU Session Establishment Request", [x] { x.nr->establishPduSession(x.ue, 1); }, { "sim:PduSessionEstablished" });
                return s; });
    l << tc("nr.pdu.second", N, "5GSM sessions", "Second PDU Session (PSI 2)",
            "Establishes an additional PDU session with PDU session identity 2 on the same DNN.",
            [](TestContext &c) { TestContext x = c; Steps s = nrSession(x, 1);
                s << step("PDU Session Establishment Request (PSI 2)", [x] { x.nr->establishPduSession(x.ue, 2); }, { "sim:PduSessionEstablished" }, 0,
                          [x] { return nrSessionUp(x, 2); });
                s << step("Release PSI 2", [x] { x.nr->releasePduSession(x.ue, 2); }, { "sim:PduSessionReleased" });
                return s; });
    l << tc("nr.pdu.modify", N, "5GSM sessions", "PDU Session Modification (UE requested)",
            "Sends PDU Session Modification Request. Either a Modification Command or a Reject is a valid network reaction.",
            [](TestContext &c) { TestContext x = c; Steps s = nrSession(x);
                s << step("PDU Session Modification Request", [x] { x.nr->modifyPduSession(x.ue, 1); },
                          { "sim:PduSessionModified", "nas:PDU Session Modification Reject" });
                return s; }, { "fail:PDU Session Modification Reject" });
    l << tc("nr.pdu.release", N, "5GSM sessions", "PDU Session Release (UE requested)",
            "PDU Session Release Request / Command / Complete with NGAP PDU Session Resource Release (TS 23.502 4.3.4.2).",
            [](TestContext &c) { TestContext x = c; Steps s = nrSession(x);
                s << step("PDU Session Release Request", [x] { x.nr->releasePduSession(x.ue, 1); }, { "sim:PduSessionReleased" });
                return s; });
    l << tc("nr.ping", N, "User plane", "User plane: ICMP ping through GTP-U (N3)",
            "Sends an ICMP echo request from the UE address through the N3 tunnel and waits for the reply. "
            "Target address comes from the configuration (default: the UPF tunnel interface).",
            [](TestContext &c) { TestContext x = c; Steps s = nrSession(x);
                s << settle(500);
                s << step("ICMP echo through GTP-U", [x] { x.nr->ping(x.ue, 1, x.cfg->pingTarget); }, { "sim:PingReply" });
                return s; });
    l << tc("nr.e2e", N, "End-to-end call flows", "5G end-to-end: register, session, data, idle, service request, release",
            "Complete life cycle of one UE on a fresh context.",
            [](TestContext &c) { TestContext x = c; Steps s = nrLink(x); s << nrFresh(x);
                s << step("Initial registration", [x] { x.nr->registerUe(x.ue, 1); }, { "sim:Registered" });
                s << settle();
                s << step("PDU session establishment", [x] { x.nr->establishPduSession(x.ue, 1); }, { "sim:PduSessionEstablished" });
                s << settle(500);
                s << step("Ping", [x] { x.nr->ping(x.ue, 1, x.cfg->pingTarget); }, { "sim:PingReply" });
                s << step("AN release", [x] { x.nr->releaseUeContext(x.ue); }, { "sim:Idle" });
                s << settle();
                s << step("Service request", [x] { x.nr->serviceRequest(x.ue, true); }, { "sim:ServiceAccepted" });
                s << settle(500);
                s << step("Ping after service request", [x] { x.nr->ping(x.ue, 1, x.cfg->pingTarget); }, { "sim:PingReply" });
                s << step("PDU session release", [x] { x.nr->releasePduSession(x.ue, 1); }, { "sim:PduSessionReleased" });
                s << settle();
                s << step("Deregistration", [x] { x.nr->deregister(x.ue, false); }, { "sim:Deregistered" });
                return s; });
    l << tc("nr.multi", N, "End-to-end call flows", "Register all configured UEs",
            "Registers every enabled subscriber one after another (simple load / multi-UE check).",
            [](TestContext &c) { TestContext x = c; Steps s = nrLink(x);
                for (int i = 0; i < x.nr->ueCount(); ++i) {
                    Step st = step(QString("Register UE %1").arg(i + 1), [x, i] { x.nr->registerUe(i, 1); }, { "sim:Registered" }, 0,
                                   [x, i] { return x.nr->ue(i).mm == Ue5g::Registered; });
                    st.anyUe = true;
                    s << st << settle(200);
                }
                return s; });

    // ============================================================ LTE: S1AP management
    l << tc("lte.s1setup", L, "S1AP interface management", "S1 Setup",
            "Opens a fresh SCTP association to the MME and performs S1 Setup (TS 36.413 8.7.3).",
            [](TestContext &c) { TestContext x = c; return Steps{
                step("Connect to MME (SCTP)", [x] { x.lte->resetState(); x.lte->connectCore(); }, { "sim:Connected" }),
                step("S1 Setup", [x] { x.lte->s1Setup(); }, { "s1ap:S1SetupResponse" }) }; });
    l << tc("lte.reset", L, "S1AP interface management", "S1 Reset",
            "eNB initiated Reset of the whole S1 interface. Expects ResetAcknowledge.",
            [](TestContext &c) { TestContext x = c; Steps s = lteLink(x);
                s << step("Reset", [x] { x.lte->s1Reset(); }, { "s1ap:ResetAcknowledge" });
                return s; });
    l << tc("lte.enbconfig", L, "S1AP interface management", "eNB Configuration Update",
            "Sends ENBConfigurationUpdate with the supported TAs. Expects the acknowledge.",
            [](TestContext &c) { TestContext x = c; Steps s = lteLink(x);
                s << step("eNB Configuration Update", [x] { x.lte->enbConfigurationUpdate(); }, { "s1ap:ENBConfigurationUpdateAcknowledge" });
                return s; });
    l << tc("lte.errorind", L, "S1AP interface management", "Error Indication (eNB originated)",
            "Sends an ErrorIndication; the association must stay up.",
            [](TestContext &c) { TestContext x = c; Steps s = lteLink(x);
                s << step("Error Indication", [x] { x.lte->sendErrorIndication(); }, {}, 1000);
                return s; });

    // ============================================================ LTE: EMM
    l << tc("lte.attach", L, "EMM attach / detach", "EPS Attach",
            "Attach Request with IMSI and piggy-backed PDN Connectivity Request, EPS-AKA, NAS Security Mode, "
            "ESM Information, Initial Context Setup, Attach Accept / Complete (TS 23.401 5.3.2.1).",
            [](TestContext &c) { TestContext x = c; Steps s = lteLink(x); s << lteFresh(x);
                s << step("Attach Request", [x] { x.lte->attach(x.ue); }, { "nas:Authentication Request" });
                s << step("EPS-AKA authentication", nullptr, { "nas:Security Mode Command" });
                s << step("NAS security + Initial Context Setup", nullptr, { "sim:Attached" });
                s << settle();
                return s; });
    l << tc("lte.attach.guti", L, "EMM attach / detach", "Attach with GUTI (re-attach)",
            "Detaches and attaches again using the GUTI and the stored security context of the previous attach.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x);
                s << step("Detach", [x] { x.lte->detach(x.ue, false); }, { "sim:Detached" });
                s << step("S1 release", nullptr, { "sim:Idle" }) << settle();
                s << step("Attach Request with GUTI", [x] { x.lte->attach(x.ue, true); }, { "sim:Attached" });
                return s; });
    l << tc("lte.auth.sync", L, "EMM security", "Authentication with Synch Failure (SQN re-synchronisation)",
            "The UE reports Synch failure with AUTS; the HSS must re-synchronise and the MME sends a new challenge.",
            [](TestContext &c) { TestContext x = c; Steps s = lteLink(x); s << lteFresh(x);
                s << step("Attach, UE reports Synch failure", [x] { x.lte->ue(x.ue).forceSyncFailure = true; x.lte->attach(x.ue); },
                          { "nas:Authentication Request" });
                s << step("Second challenge after re-sync", nullptr, { "nas:Authentication Request" });
                s << step("Attach completes", nullptr, { "sim:Attached" });
                return s; });
    l << tc("lte.auth.mac", L, "EMM security", "Authentication Failure (MAC failure)",
            "Negative test: the UE reports MAC failure. The MME is expected to send Authentication Reject.",
            [](TestContext &c) { TestContext x = c; Steps s = lteLink(x); s << lteFresh(x);
                s << step("Attach, UE reports MAC failure", [x] { x.lte->ue(x.ue).forceMacFailure = true; x.lte->attach(x.ue); },
                          { "nas:Authentication Reject", "sim:Idle" });
                return s; }, { "fail:Authentication Reject" });
    l << tc("lte.auth.res", L, "EMM security", "Authentication with wrong RES",
            "Negative test: the UE returns a corrupted RES. The MME must reject the authentication.",
            [](TestContext &c) { TestContext x = c; Steps s = lteLink(x); s << lteFresh(x);
                s << step("Attach with wrong RES", [x] { x.lte->ue(x.ue).forceWrongRes = true; x.lte->attach(x.ue); },
                          { "nas:Authentication Reject", "nas:Attach Reject" });
                return s; }, { "fail:Authentication Reject", "fail:Attach Reject" });
    l << tc("lte.smc.reject", L, "EMM security", "Security Mode Reject",
            "Negative test: the UE rejects the Security Mode Command. The MME must release the UE.",
            [](TestContext &c) { TestContext x = c; Steps s = lteLink(x); s << lteFresh(x);
                s << step("Attach, UE rejects Security Mode", [x] { x.lte->ue(x.ue).rejectSecurityMode = true; x.lte->attach(x.ue); },
                          { "nas:Security Mode Command" });
                s << step("MME releases the UE", nullptr, { "sim:Idle", "nas:Attach Reject" });
                return s; }, { "fail:Attach Reject" });
    l << tc("lte.s1release", L, "ECM connection management", "S1 Release (UE Context Release)",
            "eNB requests the release of the UE context because of user inactivity (TS 23.401 5.3.5).",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x);
                s << step("UE Context Release Request", [x] { x.lte->releaseUeContext(x.ue); }, { "sim:Idle" });
                return s; });
    l << tc("lte.service", L, "ECM connection management", "Service Request (UE triggered)",
            "The UE goes to ECM-IDLE and sends the short SERVICE REQUEST; the MME re-establishes the bearers "
            "with Initial Context Setup (TS 23.401 5.3.4.1).",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x); s << lteIdle(x) << settle();
                s << step("Service Request", [x] { x.lte->serviceRequest(x.ue); }, { "sim:ServiceAccepted" });
                return s; });
    l << tc("lte.paging", L, "ECM connection management", "Paging + network triggered Service Request",
            "Puts the UE in ECM-IDLE and waits up to 60 s for S1AP Paging. Trigger it by sending downlink data "
            "to the UE address from the core side.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x); s << lteIdle(x);
                s << step("Waiting for Paging (send downlink data to the UE now)", nullptr, { "sim:Paged" }, 60000);
                s << step("Service Request after paging", nullptr, { "sim:ServiceAccepted" });
                return s; });
    l << tc("lte.tau", L, "EMM mobility", "Tracking Area Update (normal, from ECM-IDLE)",
            "TAU Request integrity protected with the current context in an Initial UE Message.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x); s << lteIdle(x) << settle();
                s << step("Tracking Area Update Request", [x] { x.lte->trackingAreaUpdate(x.ue, false); }, { "sim:TauAccepted" });
                return s; });
    l << tc("lte.tau.periodic", L, "EMM mobility", "Periodic Tracking Area Update",
            "TAU Request with update type 'periodic updating' from ECM-IDLE.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x); s << lteIdle(x) << settle();
                s << step("Tracking Area Update Request (periodic)", [x] { x.lte->trackingAreaUpdate(x.ue, true); }, { "sim:TauAccepted" });
                return s; });
    l << tc("lte.detach", L, "EMM attach / detach", "UE initiated Detach (normal)",
            "Detach Request / Accept followed by the S1 release.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x);
                s << step("Detach Request", [x] { x.lte->detach(x.ue, false); }, { "sim:Detached" });
                s << step("UE context release", nullptr, { "sim:Idle" });
                return s; });
    l << tc("lte.detach.off", L, "EMM attach / detach", "UE initiated Detach (switch-off)",
            "Detach Request with the switch-off flag; no Detach Accept is expected.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x);
                s << step("Detach Request (switch-off)", [x] { x.lte->detach(x.ue, true); }, { "sim:Detached" });
                return s; });
    l << tc("lte.status", L, "EMM common procedures", "EMM Status (UE originated)",
            "Sends EMM STATUS with cause #111. The network must not release the UE.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x);
                s << step("EMM Status", [x] { x.lte->sendStatus(x.ue, 111); }, {}, 1000);
                return s; });
    l << tc("lte.uecap", L, "S1AP UE context", "UE Capability Info Indication",
            "eNB reports the UE radio capability to the MME. No response is defined.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x);
                s << step("UE Capability Info Indication", [x] { x.lte->sendCapability(x.ue); }, {}, 1000);
                return s; });

    // ============================================================ LTE: ESM + user plane
    l << tc("lte.pdn.connect", L, "ESM sessions", "Additional PDN Connectivity",
            "UE requested PDN connectivity on a second APN ('ims'); the MME sets up a new default bearer with "
            "E-RAB Setup. The APN must exist in the subscriber profile.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x);
                s << step("PDN Connectivity Request (APN ims)", [x] { x.lte->pdnConnect(x.ue, "ims"); }, { "sim:PdnConnected" });
                return s; });
    l << tc("lte.pdn.disconnect", L, "ESM sessions", "PDN Disconnect",
            "Disconnects the most recently added PDN connection (requires at least two PDN connections).",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x);
                s << step("PDN Connectivity Request (APN ims)", [x] { x.lte->pdnConnect(x.ue, "ims"); }, { "sim:PdnConnected" }, 0,
                          [x] { return x.lte->ue(x.ue).bearers.size() > 1; });
                s << settle();
                s << step("PDN Disconnect Request", [x] { x.lte->pdnDisconnect(x.ue, x.lte->ue(x.ue).bearers.lastKey()); },
                          { "sim:BearerDeactivated" });
                return s; });
    l << tc("lte.bearer.alloc", L, "ESM sessions", "UE requested Bearer Resource Allocation",
            "Sends Bearer Resource Allocation Request (QCI 1). A dedicated bearer activation or a reject are both valid reactions.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x);
                s << step("Bearer Resource Allocation Request", [x] { x.lte->requestDedicatedBearer(x.ue); },
                          { "sim:DedicatedBearerActivated", "nas:Bearer Resource Allocation Reject" });
                return s; }, { "fail:Bearer Resource Allocation Reject" });
    l << tc("lte.bearer.dedicated", L, "ESM sessions", "Network initiated Dedicated Bearer Activation",
            "Waits up to 60 s for Activate Dedicated EPS Bearer Context Request (trigger it from PCRF/PCF, "
            "for example with a VoLTE call or an Rx/N5 request) and accepts it.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x);
                s << step("Waiting for dedicated bearer activation", nullptr, { "sim:DedicatedBearerActivated" }, 60000);
                return s; });
    l << tc("lte.ping", L, "User plane", "User plane: ICMP ping through GTP-U (S1-U)",
            "Sends an ICMP echo request from the UE address through the S1-U tunnel and waits for the reply.",
            [](TestContext &c) { TestContext x = c; Steps s = lteConnected(x);
                s << settle(500);
                s << step("ICMP echo through GTP-U", [x] { x.lte->ping(x.ue, 0, x.cfg->pingTarget); }, { "sim:PingReply" });
                return s; });
    l << tc("lte.e2e", L, "End-to-end call flows", "LTE end-to-end: attach, data, idle, service request, detach",
            "Complete life cycle of one UE on a fresh context.",
            [](TestContext &c) { TestContext x = c; Steps s = lteLink(x); s << lteFresh(x);
                s << step("Attach", [x] { x.lte->attach(x.ue); }, { "sim:Attached" });
                s << settle(500);
                s << step("Ping", [x] { x.lte->ping(x.ue, 0, x.cfg->pingTarget); }, { "sim:PingReply" });
                s << step("S1 release", [x] { x.lte->releaseUeContext(x.ue); }, { "sim:Idle" });
                s << settle();
                s << step("Service request", [x] { x.lte->serviceRequest(x.ue); }, { "sim:ServiceAccepted" });
                s << settle(500);
                s << step("Ping after service request", [x] { x.lte->ping(x.ue, 0, x.cfg->pingTarget); }, { "sim:PingReply" });
                s << step("Detach", [x] { x.lte->detach(x.ue, false); }, { "sim:Detached" });
                return s; });
    l << tc("lte.multi", L, "End-to-end call flows", "Attach all configured UEs",
            "Attaches every enabled subscriber one after another.",
            [](TestContext &c) { TestContext x = c; Steps s = lteLink(x);
                for (int i = 0; i < x.lte->ueCount(); ++i) {
                    Step st = step(QString("Attach UE %1").arg(i + 1), [x, i] { x.lte->attach(i); }, { "sim:Attached" }, 0,
                                   [x, i] { return x.lte->ue(i).emm == UeLte::Registered; });
                    st.anyUe = true;
                    s << st << settle(200);
                }
                return s; });
    return l;
}
