#include "Catalog.h"
#include <QFile>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>

namespace {
struct Rule { const char *group; const char *match; const char *tests; };

// Procedures on the access side (NAS, S1AP, NGAP, GTP-U) that have a ready-made test case.
const Rule kDirect[] = {
    { "emm", "EPS Attach", "lte.attach lte.attach.guti" },
    { "emm", "Detach (UE-initiated)", "lte.detach lte.detach.off" },
    { "emm", "Tracking Area Update", "lte.tau lte.tau.periodic" },
    { "emm", "Service Request", "lte.service" },
    { "emm", "Paging", "lte.paging" },
    { "emm", "Authentication", "lte.attach lte.auth.sync lte.auth.mac lte.auth.res" },
    { "emm", "Security Mode", "lte.attach lte.smc.reject" },
    { "emm", "EMM Information", "lte.attach" },
    { "emm", "EMM Status", "lte.status" },
    { "esm", "PDN Connectivity", "lte.attach lte.pdn.connect" },
    { "esm", "PDN Disconnect", "lte.pdn.disconnect" },
    { "esm", "Default EPS Bearer Context Activation", "lte.attach lte.pdn.connect" },
    { "esm", "Dedicated EPS Bearer Context Activation", "lte.bearer.dedicated" },
    { "esm", "EPS Bearer Context Deactivation", "lte.pdn.disconnect" },
    { "esm", "UE Requested Bearer Resource Allocation", "lte.bearer.alloc" },
    { "esm", "ESM Information", "lte.attach" },
    { "s1ap", "S1 Setup", "lte.s1setup" },
    { "s1ap", "Reset", "lte.reset" },
    { "s1ap", "Error Indication", "lte.errorind" },
    { "s1ap", "eNB Configuration Update", "lte.enbconfig" },
    { "s1ap", "Initial UE Message", "lte.attach" },
    { "s1ap", "Uplink / Downlink NAS Transport", "lte.attach" },
    { "s1ap", "Initial Context Setup", "lte.attach lte.service" },
    { "s1ap", "UE Context Release", "lte.s1release" },
    { "s1ap", "UE Capability Info Indication", "lte.uecap" },
    { "s1ap", "E-RAB Setup", "lte.pdn.connect lte.bearer.dedicated" },
    { "s1ap", "E-RAB Release", "lte.pdn.disconnect" },
    { "s1ap", "Paging", "lte.paging" },
    { "5gmm", "Registration (Initial)", "nr.register" },
    { "5gmm", "Registration (Mobility", "nr.register.mobility" },
    { "5gmm", "Registration (Periodic)", "nr.register.periodic" },
    { "5gmm", "Deregistration (UE-originating)", "nr.dereg nr.dereg.off" },
    { "5gmm", "Service Request", "nr.service" },
    { "5gmm", "Paging", "nr.paging" },
    { "5gmm", "Primary Authentication (5G-AKA)", "nr.register nr.auth.sync nr.auth.mac nr.auth.res" },
    { "5gmm", "Security Mode", "nr.register nr.smc.reject" },
    { "5gmm", "UL / DL NAS Transport", "nr.pdu.establish" },
    { "5gmm", "5GMM Status", "nr.status" },
    { "5gsm", "PDU Session Establishment", "nr.pdu.establish nr.pdu.second" },
    { "5gsm", "PDU Session Modification (UE-requested)", "nr.pdu.modify" },
    { "5gsm", "PDU Session Release (UE-requested)", "nr.pdu.release" },
    { "ngap", "NG Setup", "nr.ngsetup" },
    { "ngap", "RAN Configuration Update", "nr.ranconfig" },
    { "ngap", "NG Reset", "nr.ngreset" },
    { "ngap", "Error Indication", "nr.errorind" },
    { "ngap", "Initial UE Message", "nr.register" },
    { "ngap", "Uplink / Downlink NAS Transport", "nr.register" },
    { "ngap", "Initial Context Setup", "nr.register nr.service" },
    { "ngap", "UE Context Release", "nr.anrelease" },
    { "ngap", "UE Radio Capability Info Indication", "nr.radiocap" },
    { "ngap", "PDU Session Resource Setup", "nr.pdu.establish" },
    { "ngap", "PDU Session Resource Release", "nr.pdu.release" },
    { "ngap", "Paging", "nr.paging" },
    { "gtpu", "G-PDU", "nr.ping lte.ping" },
    { "gtpu", "PDU Session Container", "nr.ping" },
    { "flow-lte", "E-UTRAN Initial Attach", "lte.attach lte.e2e" },
    { "flow-lte", "UE-initiated Detach", "lte.detach lte.detach.off" },
    { "flow-lte", "Tracking Area Update (بدون", "lte.tau lte.tau.periodic" },
    { "flow-lte", "UE-triggered Service Request", "lte.service" },
    { "flow-lte", "Network-triggered Service Request", "lte.paging" },
    { "flow-lte", "S1 Release", "lte.s1release" },
    { "flow-lte", "Dedicated Bearer Activation", "lte.bearer.dedicated" },
    { "flow-lte", "UE-requested PDN Connectivity", "lte.pdn.connect" },
    { "flow-lte", "PDN Disconnection", "lte.pdn.disconnect" },
    { "flow-5g", "Initial Registration", "nr.register nr.e2e" },
    { "flow-5g", "Mobility / Periodic Registration", "nr.register.mobility nr.register.periodic" },
    { "flow-5g", "UE-initiated Deregistration", "nr.dereg nr.dereg.off" },
    { "flow-5g", "AN Release", "nr.anrelease" },
    { "flow-5g", "UE-triggered Service Request", "nr.service" },
    { "flow-5g", "Network-triggered Service Request", "nr.paging" },
    { "flow-5g", "PDU Session Establishment (Non-roaming)", "nr.pdu.establish" },
    { "flow-5g", "PDU Session Modification", "nr.pdu.modify" },
    { "flow-5g", "PDU Session Release", "nr.pdu.release" },
    { "flow-5g", "Network Slice Selection", "nr.register nr.pdu.establish" },
};

// Core-internal procedures that cannot be sent by a RAN simulator but are triggered by an access-side test.
const Rule kIndirect[] = {
    { "s11", "Create Session", "lte.attach lte.pdn.connect" },
    { "s11", "Modify Bearer", "lte.attach lte.service" },
    { "s11", "Delete Session", "lte.detach lte.pdn.disconnect" },
    { "s11", "Create Bearer", "lte.bearer.dedicated" },
    { "s11", "Bearer Resource Command", "lte.bearer.alloc" },
    { "s11", "Release Access Bearers", "lte.s1release" },
    { "s11", "Downlink Data Notification", "lte.paging" },
    { "s6a", "Authentication Information", "lte.attach lte.auth.sync" },
    { "s6a", "Update Location", "lte.attach" },
    { "s6a", "Purge UE", "lte.detach" },
    { "gx", "CC Initial", "lte.attach" },
    { "gx", "CC Termination", "lte.detach" },
    { "pfcp", "Session Establishment", "nr.pdu.establish lte.attach" },
    { "pfcp", "Session Modification", "nr.pdu.establish nr.anrelease nr.service lte.service" },
    { "pfcp", "Session Deletion", "nr.pdu.release lte.detach" },
    { "pfcp", "Session Report", "nr.paging lte.paging" },
    { "ausf-sbi", "Nausf_UEAuthentication_Authenticate", "nr.register" },
    { "ausf-sbi", "5G-AKA Confirmation", "nr.register nr.auth.res" },
    { "udm-sbi", "Nudm_UEAuthentication_Get", "nr.register nr.auth.sync" },
    { "udm-sbi", "Nudm_UEAuthentication_ResultConfirmation", "nr.register" },
    { "udm-sbi", "Nudm_UECM_Registration (AMF)", "nr.register" },
    { "udm-sbi", "Nudm_UECM_Registration (SMF)", "nr.pdu.establish" },
    { "udm-sbi", "Nudm_UECM_Deregistration", "nr.dereg" },
    { "udm-sbi", "Nudm_SDM_Get", "nr.register nr.pdu.establish" },
    { "udm-sbi", "Nudm_SDM_Subscribe", "nr.register" },
    { "udr-sbi", "Query Subscription Data", "nr.register nr.pdu.establish" },
    { "udr-sbi", "Update Authentication Subscription", "nr.register nr.auth.sync" },
    { "udr-sbi", "Query Policy Data", "nr.register nr.pdu.establish" },
    { "smf-sbi", "Nsmf_PDUSession_CreateSMContext", "nr.pdu.establish" },
    { "smf-sbi", "Nsmf_PDUSession_UpdateSMContext", "nr.pdu.establish nr.anrelease nr.service" },
    { "smf-sbi", "Nsmf_PDUSession_ReleaseSMContext", "nr.pdu.release nr.dereg" },
    { "amf-sbi", "Namf_Communication_N1N2MessageTransfer", "nr.pdu.establish nr.paging" },
    { "pcf-sbi", "Npcf_AMPolicyControl_Create", "nr.register" },
    { "pcf-sbi", "Npcf_SMPolicyControl_Create", "nr.pdu.establish" },
    { "pcf-sbi", "Npcf_SMPolicyControl_Update", "nr.pdu.release" },
    { "nssf-sbi", "Nnssf_NSSelection_Get (PDU Session)", "nr.pdu.establish" },
    { "nrf", "NFDiscover", "nr.register nr.pdu.establish" },
};

bool isAccessGroup(const QString &id)
{
    return id == "emm" || id == "esm" || id == "s1ap" || id == "5gmm" || id == "5gsm" || id == "ngap";
}
}

QString coverageText(CatalogItem::Coverage c)
{
    switch (c) {
    case CatalogItem::Automated: return "Automated test";
    case CatalogItem::Builder: return "Message builder";
    case CatalogItem::Indirect: return "Triggered indirectly";
    default: return "Not covered yet";
    }
}

QList<CatalogGroup> loadCatalog()
{
    QList<CatalogGroup> out;
    QFile f(":/procedures.json");
    if (!f.open(QIODevice::ReadOnly)) return out;
    const QJsonArray groups = QJsonDocument::fromJson(f.readAll()).array();
    for (const auto &gv : groups) {
        QJsonObject g = gv.toObject();
        CatalogGroup cg;
        cg.id = g["id"].toString(); cg.category = g["cat"].toString(); cg.title = g["title"].toString();
        cg.iface = g["iface"].toString(); cg.spec = g["spec"].toString(); cg.daemon = g["o5gs"].toString();
        for (const auto &iv : g["items"].toArray()) {
            QJsonArray a = iv.toArray();
            CatalogItem it;
            it.name = a.at(0).toString(); it.messages = a.at(1).toString(); it.description = a.at(2).toString();
            for (const Rule &r : kDirect)
                if (cg.id == r.group && it.name.startsWith(QString::fromUtf8(r.match))) {
                    it.coverage = CatalogItem::Automated;
                    it.tests = QString(r.tests).split(' ');
                    break;
                }
            if (it.coverage == CatalogItem::NotCovered)
                for (const Rule &r : kIndirect)
                    if (cg.id == r.group && it.name.startsWith(QString::fromUtf8(r.match))) {
                        it.coverage = CatalogItem::Indirect;
                        it.tests = QString(r.tests).split(' ');
                        break;
                    }
            if (it.coverage == CatalogItem::NotCovered && isAccessGroup(cg.id)) it.coverage = CatalogItem::Builder;
            cg.items.append(it);
        }
        out.append(cg);
    }
    return out;
}
