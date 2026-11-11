#pragma once
#include <QDialog>
#include "sim/Config.h"

class QLineEdit; class QSpinBox; class QComboBox; class QTableWidget;

class ConfigDialog : public QDialog {
    Q_OBJECT
public:
    explicit ConfigDialog(const CoreConfig &cfg, QWidget *parent = nullptr);
    CoreConfig config() const;
private:
    void load(const CoreConfig &c);
    void addSubscriberRow(const Subscriber &s);
    QLineEdit *m_mcc, *m_mnc, *m_nodeName, *m_amfAddr, *m_sd, *m_dnn, *m_mmeAddr, *m_apn, *m_localAddr, *m_pingTarget;
    QSpinBox *m_tac, *m_gnbId, *m_enbId, *m_cellId, *m_amfPort, *m_sst, *m_mmePort, *m_gtpPort, *m_timeout;
    QComboBox *m_transport;
    QTableWidget *m_subs;
};
