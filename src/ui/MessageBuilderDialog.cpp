#include "MessageBuilderDialog.h"
#include "proto/ApNames.h"
#include <QComboBox>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QTableWidget>
#include <QHeaderView>
#include <QCheckBox>
#include <QLabel>
#include <QTabWidget>
#include <QPushButton>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFormLayout>
#include <QFontDatabase>

namespace {
struct NasTemplate { const char *rat; const char *name; const char *hex; };
const NasTemplate kNasTemplates[] = {
    { "5G", "5GMM Status (cause #111)", "7e00646f" },
    { "5G", "Configuration Update Complete", "7e0055" },
    { "5G", "Notification Response", "7e0066" },
    { "5G", "Deregistration Accept (UE terminated)", "7e0048" },
    { "5G", "UL NAS Transport: PDU Session Modification Request (PSI 1)", "7e00670100042e0105c91201" },
    { "5G", "UL NAS Transport: PDU Session Release Request (PSI 1)", "7e00670100062e0106d159241201" },
    { "5G", "UL NAS Transport: 5GSM Status (PSI 1, cause #111)", "7e00670100052e0100d66f1201" },
    { "5G", "UL NAS Transport: SMS payload (empty CP-ACK)", "7e00670200020904" },
    { "5G", "Authentication Failure (ngKSI already in use, #71)", "7e005947" },
    { "LTE", "EMM Status (cause #111)", "07606f" },
    { "LTE", "GUTI Reallocation Complete", "0751" },
    { "LTE", "Tracking Area Update Complete", "074a" },
    { "LTE", "Detach Accept", "0746" },
    { "LTE", "ESM Status (EBI 5, cause #111)", "5200e86f" },
    { "LTE", "PDN Disconnect Request (linked EBI 6)", "0201d206" },
    { "LTE", "Extended Service Request (MO CS fallback)", "074c7005f400000000" },
    { "LTE", "Uplink NAS Transport (empty SMS CP-ACK)", "0763020904" },
};
QFont mono() { return QFontDatabase::systemFont(QFontDatabase::FixedFont); }
}

MessageBuilderDialog::MessageBuilderDialog(Sim5G *nr, SimLte *lte, QWidget *parent) : QDialog(parent), m_nr(nr), m_lte(lte)
{
    setWindowTitle("Message builder");
    resize(820, 640);
    auto *v = new QVBoxLayout(this);
    m_hint = new QLabel("Compose any NGAP / S1AP PDU or NAS message. The message is sent on the existing association and "
                        "every answer of the core appears in the message flow. Use this for procedures without a ready-made test case.");
    m_hint->setWordWrap(true); m_hint->setObjectName("hint");
    v->addWidget(m_hint);

    auto *top = new QHBoxLayout;
    top->addWidget(new QLabel("RAT"));
    m_rat = new QComboBox; m_rat->addItems({ "5G", "LTE" }); top->addWidget(m_rat);
    top->addWidget(new QLabel("UE"));
    m_ue = new QComboBox; top->addWidget(m_ue, 1);
    v->addLayout(top);

    m_tabs = new QTabWidget;
    // ---------------- AP PDU tab
    auto *ap = new QWidget; auto *av = new QVBoxLayout(ap);
    auto *row = new QHBoxLayout;
    m_proc = new QComboBox; m_proc->setEditable(false);
    m_type = new QComboBox; m_type->addItems({ "initiatingMessage", "successfulOutcome", "unsuccessfulOutcome" });
    m_crit = new QComboBox; m_crit->addItems({ "reject", "ignore", "notify" });
    row->addWidget(new QLabel("Procedure")); row->addWidget(m_proc, 2);
    row->addWidget(new QLabel("PDU type")); row->addWidget(m_type, 1);
    row->addWidget(new QLabel("Criticality")); row->addWidget(m_crit);
    av->addLayout(row);
    m_ies = new QTableWidget(0, 3);
    m_ies->setHorizontalHeaderLabels({ "Protocol IE", "Criticality", "Value (APER encoded, hex)" });
    m_ies->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_ies->setColumnWidth(0, 290); m_ies->setColumnWidth(1, 90);
    m_ies->verticalHeader()->hide();
    av->addWidget(m_ies, 2);
    auto *btns = new QHBoxLayout;
    auto *addIe = new QPushButton("Add IE"), *delIe = new QPushButton("Remove IE"), *addIds = new QPushButton("Insert UE IDs of selected UE");
    btns->addWidget(addIe); btns->addWidget(delIe); btns->addWidget(addIds); btns->addStretch();
    av->addLayout(btns);
    m_useRaw = new QCheckBox("Send raw PDU bytes instead (hex)");
    av->addWidget(m_useRaw);
    m_rawPdu = new QPlainTextEdit; m_rawPdu->setFont(mono()); m_rawPdu->setMaximumHeight(70); m_rawPdu->setEnabled(false);
    m_rawPdu->setPlaceholderText("Complete APER encoded PDU, for example captured with Wireshark");
    av->addWidget(m_rawPdu);
    av->addWidget(new QLabel("Encoded PDU"));
    m_preview = new QPlainTextEdit; m_preview->setFont(mono()); m_preview->setReadOnly(true); m_preview->setMaximumHeight(80);
    av->addWidget(m_preview);
    auto *sendPduBtn = new QPushButton("Send PDU"); sendPduBtn->setObjectName("primary");
    av->addWidget(sendPduBtn, 0, Qt::AlignRight);
    m_tabs->addTab(ap, "NGAP / S1AP PDU");

    // ---------------- NAS tab
    auto *nas = new QWidget; auto *nv = new QVBoxLayout(nas);
    auto *nf = new QFormLayout;
    m_nasTemplate = new QComboBox;
    nf->addRow("Template", m_nasTemplate);
    nv->addLayout(nf);
    nv->addWidget(new QLabel("Plain NAS message (hex). It is wrapped in Uplink NAS Transport for the selected UE."));
    m_nasHex = new QPlainTextEdit; m_nasHex->setFont(mono());
    nv->addWidget(m_nasHex, 1);
    m_protect = new QCheckBox("Integrity protect and cipher with the UE's current NAS security context");
    m_protect->setChecked(true);
    nv->addWidget(m_protect);
    auto *sendNasBtn = new QPushButton("Send NAS message"); sendNasBtn->setObjectName("primary");
    nv->addWidget(sendNasBtn, 0, Qt::AlignRight);
    m_tabs->addTab(nas, "NAS message");
    v->addWidget(m_tabs, 1);

    m_status = new QLabel; m_status->setWordWrap(true);
    v->addWidget(m_status);

    connect(m_rat, &QComboBox::currentIndexChanged, this, [this] { rebuildLists(); });
    connect(addIe, &QPushButton::clicked, this, [this] { addIeRow(0, 0, QString()); });
    connect(delIe, &QPushButton::clicked, this, [this] { if (m_ies->currentRow() >= 0) m_ies->removeRow(m_ies->currentRow()); updatePreview(); });
    connect(addIds, &QPushButton::clicked, this, [this] {
        int ue = m_ue->currentIndex();
        if (ue < 0) return;
        if (is5g()) {
            addIeRow(ngap::AMF_UE_NGAP_ID, Reject, bytes::toHex(ngap::encAmfUeId(m_nr->ue(ue).amfUeId)));
            addIeRow(ngap::RAN_UE_NGAP_ID, Reject, bytes::toHex(ngap::encRanUeId(m_nr->ue(ue).ranUeId)));
        } else {
            addIeRow(s1ap::MME_UE_S1AP_ID, Reject, bytes::toHex(s1ap::encMmeUeId(m_lte->ue(ue).mmeUeId)));
            addIeRow(s1ap::eNB_UE_S1AP_ID, Reject, bytes::toHex(s1ap::encEnbUeId(m_lte->ue(ue).enbUeId)));
        }
    });
    connect(m_useRaw, &QCheckBox::toggled, this, [this](bool on) { m_rawPdu->setEnabled(on); m_ies->setEnabled(!on); updatePreview(); });
    connect(m_rawPdu, &QPlainTextEdit::textChanged, this, [this] { updatePreview(); });
    connect(m_ies, &QTableWidget::cellChanged, this, [this] { updatePreview(); });
    connect(m_proc, &QComboBox::currentIndexChanged, this, [this] { updatePreview(); });
    connect(m_type, &QComboBox::currentIndexChanged, this, [this] { updatePreview(); });
    connect(m_crit, &QComboBox::currentIndexChanged, this, [this] { updatePreview(); });
    connect(sendPduBtn, &QPushButton::clicked, this, [this] { sendPdu(); });
    connect(sendNasBtn, &QPushButton::clicked, this, [this] { sendNas(); });
    connect(m_nasTemplate, &QComboBox::activated, this, [this](int i) { loadNasTemplate(i); });
    rebuildLists();
}

bool MessageBuilderDialog::is5g() const { return m_rat->currentText() == "5G"; }

void MessageBuilderDialog::preset(const QString &rat, const QString &hint)
{
    m_rat->setCurrentText(rat == "LTE" ? "LTE" : "5G");
    if (!hint.isEmpty()) m_status->setText("Procedure to exercise: <b>" + hint.toHtmlEscaped() + "</b>");
}

void MessageBuilderDialog::rebuildLists()
{
    m_ue->clear();
    int n = is5g() ? m_nr->ueCount() : m_lte->ueCount();
    for (int i = 0; i < n; ++i)
        m_ue->addItem(QString("UE %1 - IMSI %2").arg(i + 1).arg(is5g() ? m_nr->ue(i).sub.imsi : m_lte->ue(i).sub.imsi));
    m_proc->blockSignals(true);
    m_proc->clear();
    if (is5g()) for (const auto &p : ngapProcNames) m_proc->addItem(QString("%1 (%2)").arg(p.second).arg(p.first), p.first);
    else for (const auto &p : s1apProcNames) m_proc->addItem(QString("%1 (%2)").arg(p.second).arg(p.first), p.first);
    m_proc->blockSignals(false);
    m_ies->setRowCount(0);
    m_nasTemplate->clear();
    m_nasTemplate->addItem("(choose a template or type the message below)", QString());
    for (const NasTemplate &t : kNasTemplates)
        if (m_rat->currentText() == t.rat) m_nasTemplate->addItem(t.name, QString(t.hex));
    m_tabs->setTabText(0, is5g() ? "NGAP PDU" : "S1AP PDU");
    updatePreview();
}

void MessageBuilderDialog::addIeRow(int id, int crit, const QString &hex)
{
    m_ies->blockSignals(true);
    int r = m_ies->rowCount();
    m_ies->insertRow(r);
    auto *ie = new QComboBox;
    if (is5g()) for (const auto &p : ngapIeNames) ie->addItem(QString("%1 (%2)").arg(p.second).arg(p.first), p.first);
    else for (const auto &p : s1apIeNames) ie->addItem(QString("%1 (%2)").arg(p.second).arg(p.first), p.first);
    ie->setCurrentIndex(qMax(0, ie->findData(id)));
    auto *c = new QComboBox; c->addItems({ "reject", "ignore", "notify" }); c->setCurrentIndex(crit);
    m_ies->setCellWidget(r, 0, ie);
    m_ies->setCellWidget(r, 1, c);
    m_ies->setItem(r, 2, new QTableWidgetItem(hex));
    connect(ie, &QComboBox::currentIndexChanged, this, [this] { updatePreview(); });
    connect(c, &QComboBox::currentIndexChanged, this, [this] { updatePreview(); });
    m_ies->blockSignals(false);
    updatePreview();
}

QByteArray MessageBuilderDialog::buildPdu(QString *error) const
{
    if (m_useRaw->isChecked()) {
        QByteArray raw = bytes::fromHex(m_rawPdu->toPlainText());
        if (raw.isEmpty() && error) *error = "raw PDU is empty";
        return raw;
    }
    ApPdu p;
    p.type = m_type->currentIndex();
    p.proc = m_proc->currentData().toInt();
    p.crit = m_crit->currentIndex();
    for (int r = 0; r < m_ies->rowCount(); ++r) {
        auto *ie = qobject_cast<QComboBox *>(m_ies->cellWidget(r, 0));
        auto *c = qobject_cast<QComboBox *>(m_ies->cellWidget(r, 1));
        p.add(ie->currentData().toInt(), c->currentIndex(), bytes::fromHex(m_ies->item(r, 2) ? m_ies->item(r, 2)->text() : QString()));
    }
    return apEncode(p);
}

void MessageBuilderDialog::updatePreview()
{
    QString err;
    QByteArray pdu = buildPdu(&err);
    m_preview->setPlainText(err.isEmpty() ? bytes::toHex(pdu, ' ') : err);
}

void MessageBuilderDialog::sendPdu()
{
    QString err;
    QByteArray pdu = buildPdu(&err);
    if (!err.isEmpty()) { m_status->setText("<span style='color:#ef5350'>" + err + "</span>"); return; }
    bool up = is5g() ? m_nr->isConnected() : m_lte->isConnected();
    if (!up) { m_status->setText("<span style='color:#ef5350'>Not connected. Run a setup test (NG Setup / S1 Setup) first.</span>"); return; }
    if (is5g()) m_nr->sendRawNgap(pdu, QString()); else m_lte->sendRawS1ap(pdu);
    m_status->setText(QString("Sent %1 bytes. Watch the message flow for the reaction of the core.").arg(pdu.size()));
}

void MessageBuilderDialog::sendNas()
{
    QByteArray nas = bytes::fromHex(m_nasHex->toPlainText());
    int ue = m_ue->currentIndex();
    if (nas.size() < 2 || ue < 0) { m_status->setText("<span style='color:#ef5350'>Enter a NAS message and choose a UE.</span>"); return; }
    bool connected = is5g() ? m_nr->ue(ue).connected : m_lte->ue(ue).connected;
    if (!connected) {
        m_status->setText("<span style='color:#ef5350'>The UE has no NAS signalling connection. Run Registration / Attach (or Service Request) first.</span>");
        return;
    }
    if (is5g()) m_nr->sendNas(ue, nas, m_protect->isChecked()); else m_lte->sendNas(ue, nas, m_protect->isChecked());
    m_status->setText(QString("Sent NAS message (%1 bytes). Watch the message flow for the reaction of the core.").arg(nas.size()));
}

void MessageBuilderDialog::loadNasTemplate(int idx)
{
    QString hex = m_nasTemplate->itemData(idx).toString();
    if (!hex.isEmpty()) m_nasHex->setPlainText(hex);
}
