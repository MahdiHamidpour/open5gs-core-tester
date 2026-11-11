#include "Config.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QFile>
#include <QDir>
#include <QStandardPaths>

QJsonObject CoreConfig::toJson() const
{
    QJsonObject o;
    o["mcc"] = mcc; o["mnc"] = mnc; o["tac"] = int(tac);
    o["gnbId"] = int(gnbId); o["enbId"] = int(enbId); o["cellId"] = int(cellId); o["nodeName"] = nodeName;
    o["amfAddr"] = amfAddr; o["amfPort"] = amfPort; o["sst"] = sst; o["sd"] = sd; o["dnn"] = dnn;
    o["mmeAddr"] = mmeAddr; o["mmePort"] = mmePort; o["apn"] = apn;
    o["localAddr"] = localAddr; o["gtpPort"] = gtpPort; o["transport"] = transport;
    o["pingTarget"] = pingTarget; o["timeoutMs"] = timeoutMs;
    QJsonArray subs;
    for (const Subscriber &s : subscribers) {
        QJsonObject j;
        j["imsi"] = s.imsi; j["k"] = s.k; j["opc"] = s.opc; j["opIsOp"] = s.opIsOp;
        j["amf"] = s.amf; j["imeisv"] = s.imeisv; j["enabled"] = s.enabled;
        subs.append(j);
    }
    o["subscribers"] = subs;
    return o;
}

CoreConfig CoreConfig::fromJson(const QJsonObject &o)
{
    CoreConfig c;
    auto str = [&](const char *k, QString &v) { if (o.contains(k)) v = o[k].toString(); };
    auto num = [&](const char *k, auto &v) { if (o.contains(k)) v = static_cast<std::decay_t<decltype(v)>>(o[k].toInt()); };
    str("mcc", c.mcc); str("mnc", c.mnc); num("tac", c.tac);
    num("gnbId", c.gnbId); num("enbId", c.enbId); num("cellId", c.cellId); str("nodeName", c.nodeName);
    str("amfAddr", c.amfAddr); num("amfPort", c.amfPort); num("sst", c.sst); str("sd", c.sd); str("dnn", c.dnn);
    str("mmeAddr", c.mmeAddr); num("mmePort", c.mmePort); str("apn", c.apn);
    str("localAddr", c.localAddr); num("gtpPort", c.gtpPort); str("transport", c.transport);
    str("pingTarget", c.pingTarget); num("timeoutMs", c.timeoutMs);
    if (o.contains("subscribers")) {
        c.subscribers.clear();
        for (const auto &v : o["subscribers"].toArray()) {
            QJsonObject j = v.toObject();
            Subscriber s;
            s.imsi = j["imsi"].toString(); s.k = j["k"].toString(); s.opc = j["opc"].toString();
            s.opIsOp = j["opIsOp"].toBool(); s.amf = j["amf"].toString("8000");
            s.imeisv = j["imeisv"].toString(); s.enabled = j["enabled"].toBool(true);
            c.subscribers.append(s);
        }
        if (c.subscribers.isEmpty()) c.subscribers.append(Subscriber());
    }
    return c;
}

bool CoreConfig::load(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return false;
    QJsonParseError err;
    QJsonDocument d = QJsonDocument::fromJson(f.readAll(), &err);
    if (err.error != QJsonParseError::NoError) return false;
    *this = fromJson(d.object());
    return true;
}

bool CoreConfig::save(const QString &path) const
{
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly)) return false;
    f.write(QJsonDocument(toJson()).toJson());
    return true;
}

QString CoreConfig::defaultPath()
{
    return QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation) + "/config.json";
}
