// Persistent test-bed configuration (core addresses, radio identity, subscribers).
#pragma once
#include <QString>
#include <QList>
#include <QJsonObject>

struct Subscriber {
    QString imsi = "999700000000001";
    QString k = "465B5CE8B199B49FAA5F0A2EE238A6BC";
    QString opc = "E8ED289DEBA952E4283B54E88E6183CA";
    bool opIsOp = false;                 // true: the value above is OP, not OPc
    QString amf = "8000";
    QString imeisv = "4370816125816151";
    bool enabled = true;
};

struct CoreConfig {
    // PLMN / radio identity
    QString mcc = "999";
    QString mnc = "70";
    quint32 tac = 1;
    quint32 gnbId = 1;                   // 24 bit gNB ID
    quint32 enbId = 1;                   // 20 bit macro eNB ID
    quint32 cellId = 1;
    QString nodeName = "coretester";
    // 5GC
    QString amfAddr = "127.0.0.5";
    quint16 amfPort = 38412;
    int sst = 1;
    QString sd;                          // hex, empty = no SD
    QString dnn = "internet";
    // EPC
    QString mmeAddr = "127.0.0.2";
    quint16 mmePort = 36412;
    QString apn = "internet";
    // local side
    QString localAddr = "127.0.0.1";     // SCTP source address and GTP-U endpoint
    quint16 gtpPort = 2152;
    QString transport = "sctp";          // "sctp" or "tcp" (length framed, for the mock core)
    QString pingTarget = "10.45.0.1";
    int timeoutMs = 5000;
    QList<Subscriber> subscribers = { Subscriber() };

    QJsonObject toJson() const;
    static CoreConfig fromJson(const QJsonObject &o);
    bool load(const QString &path);
    bool save(const QString &path) const;
    static QString defaultPath();
};
