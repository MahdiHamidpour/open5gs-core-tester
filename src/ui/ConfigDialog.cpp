#include "ConfigDialog.h"
#include <QTabWidget>
#include <QFormLayout>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QSpinBox>
#include <QComboBox>
#include <QTableWidget>
#include <QHeaderView>
#include <QPushButton>
#include <QDialogButtonBox>
#include <QLabel>
#include <QFileDialog>
#include <QMessageBox>
#include <QRegularExpression>

static QSpinBox *spin(int min, int max)
{
    auto *s = new QSpinBox; s->setRange(min, max); return s;
}
static QLabel *hint(const QString &t)
{
    auto *l = new QLabel(t); l->setWordWrap(true); l->setObjectName("hint"); return l;
}

ConfigDialog::ConfigDialog(const CoreConfig &cfg, QWidget *parent) : QDialog(parent)
{
    setWindowTitle("Settings");
    resize(760, 520);
    auto *tabs = new QTabWidget;

    // ---- network identity
    auto *net = new QWidget; auto *nf = new QFormLayout(net);
    nf->addRow(hint("These values must match the PLMN, TAC and slice configured in amf.yaml / mme.yaml of your Open5GS installation."));
    nf->addRow("MCC", m_mcc = new QLineEdit);
    nf->addRow("MNC", m_mnc = new QLineEdit);
    nf->addRow("TAC", m_tac = spin(0, 0xffffff));
    nf->addRow("gNB ID (24 bit)", m_gnbId = spin(0, 0xffffff));
    nf->addRow("eNB ID (20 bit)", m_enbId = spin(0, 0xfffff));
    nf->addRow("Cell ID", m_cellId = spin(0, 255));
    nf->addRow("RAN node name", m_nodeName = new QLineEdit);
    tabs->addTab(net, "Radio identity");

    // ---- cores
    auto *core = new QWidget; auto *cf = new QFormLayout(core);
    cf->addRow(new QLabel("<b>5G core (N2)</b>"));
    cf->addRow("AMF address", m_amfAddr = new QLineEdit);
    cf->addRow("AMF port", m_amfPort = spin(1, 65535));
    cf->addRow("Slice SST", m_sst = spin(0, 255));
    cf->addRow("Slice SD (hex, optional)", m_sd = new QLineEdit);
    cf->addRow("DNN", m_dnn = new QLineEdit);
    cf->addRow(new QLabel("<b>EPC (S1-MME)</b>"));
    cf->addRow("MME address", m_mmeAddr = new QLineEdit);
    cf->addRow("MME port", m_mmePort = spin(1, 65535));
    cf->addRow("APN", m_apn = new QLineEdit);
    tabs->addTab(core, "Core network");

    // ---- local side
    auto *loc = new QWidget; auto *lf = new QFormLayout(loc);
    lf->addRow("Transport", m_transport = new QComboBox);
    m_transport->addItem("SCTP (real Open5GS)", "sctp");
    m_transport->addItem("TCP (bundled mock core)", "tcp");
    lf->addRow("Local address", m_localAddr = new QLineEdit);
    lf->addRow(hint("Source address of the SCTP association and GTP-U endpoint announced to the UPF / SGW-U. "
                    "It must be reachable from the user plane function. When the core runs on the same host, "
                    "use an address different from the UPF address (for example 127.0.0.1)."));
    lf->addRow("GTP-U port", m_gtpPort = spin(1, 65535));
    lf->addRow("Ping target", m_pingTarget = new QLineEdit);
    lf->addRow("Step timeout (ms)", m_timeout = spin(500, 120000));
    tabs->addTab(loc, "Local endpoint");

    // ---- subscribers
    auto *sub = new QWidget; auto *sv = new QVBoxLayout(sub);
    sv->addWidget(hint("Every enabled row becomes one simulated UE. The same subscriber must be provisioned in the Open5GS database (WebUI or open5gs-dbctl)."));
    m_subs = new QTableWidget(0, 6);
    m_subs->setHorizontalHeaderLabels({ "On", "IMSI", "K", "OPc / OP", "Type", "AMF" });
    m_subs->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_subs->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    m_subs->setColumnWidth(0, 40); m_subs->setColumnWidth(1, 150); m_subs->setColumnWidth(4, 70); m_subs->setColumnWidth(5, 60);
    m_subs->verticalHeader()->hide();
    sv->addWidget(m_subs);
    auto *sb = new QHBoxLayout;
    auto *add = new QPushButton("Add subscriber"), *del = new QPushButton("Remove selected"), *gen = new QPushButton("Add next IMSI");
    sb->addWidget(add); sb->addWidget(gen); sb->addWidget(del); sb->addStretch();
    sv->addLayout(sb);
    connect(add, &QPushButton::clicked, this, [this] { addSubscriberRow(Subscriber()); });
    connect(gen, &QPushButton::clicked, this, [this] {
        Subscriber s;
        if (m_subs->rowCount() > 0) {
            int r = m_subs->rowCount() - 1;
            s.imsi = QString::number(m_subs->item(r, 1)->text().toULongLong() + 1).rightJustified(15, '0');
            s.k = m_subs->item(r, 2)->text(); s.opc = m_subs->item(r, 3)->text(); s.amf = m_subs->item(r, 5)->text();
            s.opIsOp = qobject_cast<QComboBox *>(m_subs->cellWidget(r, 4))->currentIndex() == 1;
        }
        addSubscriberRow(s);
    });
    connect(del, &QPushButton::clicked, this, [this] { if (m_subs->currentRow() >= 0) m_subs->removeRow(m_subs->currentRow()); });
    tabs->addTab(sub, "Subscribers");

    auto *box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto *imp = box->addButton("Import…", QDialogButtonBox::ActionRole);
    auto *exp = box->addButton("Export…", QDialogButtonBox::ActionRole);
    connect(imp, &QPushButton::clicked, this, [this] {
        QString f = QFileDialog::getOpenFileName(this, "Import configuration", QString(), "JSON (*.json)");
        CoreConfig c;
        if (!f.isEmpty() && c.load(f)) load(c);
    });
    connect(exp, &QPushButton::clicked, this, [this] {
        QString f = QFileDialog::getSaveFileName(this, "Export configuration", "coretester.json", "JSON (*.json)");
        if (!f.isEmpty()) config().save(f);
    });
    connect(box, &QDialogButtonBox::accepted, this, [this] {
        static const QRegularExpression hex32("^[0-9a-fA-F]{32}$"), digits("^[0-9]{14,15}$");
        for (int r = 0; r < m_subs->rowCount(); ++r) {
            if (!digits.match(m_subs->item(r, 1)->text()).hasMatch() || !hex32.match(m_subs->item(r, 2)->text().remove(' ')).hasMatch()
                || !hex32.match(m_subs->item(r, 3)->text().remove(' ')).hasMatch()) {
                QMessageBox::warning(this, "Settings", QString("Subscriber row %1 is invalid: IMSI needs 14-15 digits, K and OPc/OP need 32 hex digits.").arg(r + 1));
                return;
            }
        }
        accept();
    });
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    auto *v = new QVBoxLayout(this);
    v->addWidget(tabs);
    v->addWidget(box);
    load(cfg);
}

void ConfigDialog::addSubscriberRow(const Subscriber &s)
{
    int r = m_subs->rowCount();
    m_subs->insertRow(r);
    auto *on = new QTableWidgetItem;
    on->setFlags(Qt::ItemIsUserCheckable | Qt::ItemIsEnabled);
    on->setCheckState(s.enabled ? Qt::Checked : Qt::Unchecked);
    m_subs->setItem(r, 0, on);
    m_subs->setItem(r, 1, new QTableWidgetItem(s.imsi));
    m_subs->setItem(r, 2, new QTableWidgetItem(s.k));
    m_subs->setItem(r, 3, new QTableWidgetItem(s.opc));
    auto *type = new QComboBox; type->addItems({ "OPc", "OP" }); type->setCurrentIndex(s.opIsOp ? 1 : 0);
    m_subs->setCellWidget(r, 4, type);
    m_subs->setItem(r, 5, new QTableWidgetItem(s.amf));
}

void ConfigDialog::load(const CoreConfig &c)
{
    m_mcc->setText(c.mcc); m_mnc->setText(c.mnc); m_tac->setValue(int(c.tac));
    m_gnbId->setValue(int(c.gnbId)); m_enbId->setValue(int(c.enbId)); m_cellId->setValue(int(c.cellId)); m_nodeName->setText(c.nodeName);
    m_amfAddr->setText(c.amfAddr); m_amfPort->setValue(c.amfPort); m_sst->setValue(c.sst); m_sd->setText(c.sd); m_dnn->setText(c.dnn);
    m_mmeAddr->setText(c.mmeAddr); m_mmePort->setValue(c.mmePort); m_apn->setText(c.apn);
    m_transport->setCurrentIndex(c.transport == "tcp" ? 1 : 0);
    m_localAddr->setText(c.localAddr); m_gtpPort->setValue(c.gtpPort); m_pingTarget->setText(c.pingTarget); m_timeout->setValue(c.timeoutMs);
    m_subs->setRowCount(0);
    for (const Subscriber &s : c.subscribers) addSubscriberRow(s);
}

CoreConfig ConfigDialog::config() const
{
    CoreConfig c;
    c.mcc = m_mcc->text().trimmed(); c.mnc = m_mnc->text().trimmed(); c.tac = quint32(m_tac->value());
    c.gnbId = quint32(m_gnbId->value()); c.enbId = quint32(m_enbId->value()); c.cellId = quint32(m_cellId->value());
    c.nodeName = m_nodeName->text().trimmed();
    c.amfAddr = m_amfAddr->text().trimmed(); c.amfPort = quint16(m_amfPort->value()); c.sst = m_sst->value();
    c.sd = m_sd->text().trimmed(); c.dnn = m_dnn->text().trimmed();
    c.mmeAddr = m_mmeAddr->text().trimmed(); c.mmePort = quint16(m_mmePort->value()); c.apn = m_apn->text().trimmed();
    c.transport = m_transport->currentData().toString();
    c.localAddr = m_localAddr->text().trimmed(); c.gtpPort = quint16(m_gtpPort->value());
    c.pingTarget = m_pingTarget->text().trimmed(); c.timeoutMs = m_timeout->value();
    c.subscribers.clear();
    for (int r = 0; r < m_subs->rowCount(); ++r) {
        Subscriber s;
        s.enabled = m_subs->item(r, 0)->checkState() == Qt::Checked;
        s.imsi = m_subs->item(r, 1)->text().trimmed();
        s.k = m_subs->item(r, 2)->text().remove(' ');
        s.opc = m_subs->item(r, 3)->text().remove(' ');
        s.opIsOp = qobject_cast<QComboBox *>(m_subs->cellWidget(r, 4))->currentIndex() == 1;
        s.amf = m_subs->item(r, 5)->text().trimmed();
        s.imeisv = QString("43708161258161%1").arg(r + 51, 2, 10, QChar('0'));
        c.subscribers.append(s);
    }
    if (c.subscribers.isEmpty()) c.subscribers.append(Subscriber());
    return c;
}
