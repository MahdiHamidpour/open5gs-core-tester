// Common framing of the "application protocols" NGAP and S1AP:
// PDU ::= CHOICE { initiatingMessage, successfulOutcome, unsuccessfulOutcome }
// each carrying procedureCode, criticality and a ProtocolIE-Container.
#pragma once
#include <QByteArray>
#include <QList>
#include <QString>

struct ApIe {
    int id = 0;
    int crit = 0;          // 0 reject, 1 ignore, 2 notify
    QByteArray value;      // APER encoded IE value
};

struct ApPdu {
    enum Type { Initiating = 0, Successful = 1, Unsuccessful = 2 };
    int type = Initiating;
    int proc = 0;
    int crit = 0;
    QList<ApIe> ies;
    bool valid = false;

    const ApIe *find(int id) const
    {
        for (const ApIe &ie : ies) if (ie.id == id) return &ie;
        return nullptr;
    }
    void add(int id, int crit_, const QByteArray &v) { ApIe ie; ie.id = id; ie.crit = crit_; ie.value = v; ies.append(ie); }
};

enum { Reject = 0, Ignore = 1, Notify = 2 };

QByteArray apEncodeContainer(const QList<ApIe> &ies);      // SEQUENCE { protocolIEs, ... }
QList<ApIe> apDecodeContainer(const QByteArray &b, bool *ok = nullptr);
QByteArray apEncode(const ApPdu &pdu);
ApPdu apDecode(const QByteArray &b);
QString apTypeName(int type);
QString apCritName(int crit);
