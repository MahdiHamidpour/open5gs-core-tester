// Free-form message builder: lets the user send any NGAP / S1AP PDU or NAS message,
// so that procedures without a ready-made test case can still be exercised.
#pragma once
#include <QDialog>
#include "sim/Sim5G.h"
#include "sim/SimLte.h"

class QComboBox; class QLineEdit; class QPlainTextEdit; class QTableWidget; class QCheckBox; class QLabel; class QTabWidget; class QSpinBox;

class MessageBuilderDialog : public QDialog {
    Q_OBJECT
public:
    MessageBuilderDialog(Sim5G *nr, SimLte *lte, QWidget *parent = nullptr);
    void preset(const QString &rat, const QString &hint);
private:
    bool is5g() const;
    void rebuildLists();
    void addIeRow(int id, int crit, const QString &hex);
    QByteArray buildPdu(QString *error) const;
    void updatePreview();
    void sendPdu();
    void sendNas();
    void loadNasTemplate(int idx);

    Sim5G *m_nr; SimLte *m_lte;
    QComboBox *m_rat, *m_ue, *m_proc, *m_type, *m_crit, *m_nasTemplate;
    QTableWidget *m_ies;
    QPlainTextEdit *m_preview, *m_rawPdu, *m_nasHex;
    QCheckBox *m_useRaw, *m_protect;
    QLabel *m_status, *m_hint;
    QTabWidget *m_tabs;
};
