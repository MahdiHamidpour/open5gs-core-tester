// Shared base of the 5G (gNB + UE) and LTE (eNB + UE) simulators.
#pragma once
#include <QObject>
#include <QDateTime>
#include "core/Bytes.h"
#include "core/Transport.h"
#include "core/GtpU.h"
#include "Config.h"

struct TraceEntry {
    QDateTime time;
    QString from, to;          // lane names: UE, gNB, eNB, AMF, MME, UPF, SGW-U
    QString protocol;          // NGAP, S1AP, NAS, GTP-U, SCTP
    QString title;             // main label (innermost message)
    QString subtitle;          // carrier message
    QByteArray raw;
    Field detail;
    int ue = -1;
    bool error = false;
};
Q_DECLARE_METATYPE(TraceEntry)

class SimBase : public QObject {
    Q_OBJECT
public:
    explicit SimBase(CoreConfig *cfg, QObject *parent = nullptr) : QObject(parent), m_cfg(cfg) {}
    virtual QString rat() const = 0;
    virtual void connectCore() = 0;
    virtual void disconnectCore() = 0;
    virtual bool isConnected() const = 0;
    virtual void resetState() = 0;
    const CoreConfig &config() const { return *m_cfg; }
signals:
    void trace(const TraceEntry &e);
    // Named simulator event, consumed by the scenario runner. ue = -1 for node level events.
    void event(const QString &name, int ue, const QString &info);
    void log(const QString &level, const QString &text);
    void connectionChanged(bool up);
protected:
    void info(const QString &t) { emit log("info", t); }
    void warn(const QString &t) { emit log("warn", t); }
    void fail(const QString &t) { emit log("error", t); }
    CoreConfig *m_cfg;
};
