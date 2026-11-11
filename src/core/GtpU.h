// GTP-U (TS 29.281) user plane endpoint with a tiny ICMP echo generator.
#pragma once
#include <QObject>
#include <QByteArray>
#include <QHostAddress>

class QUdpSocket;

class GtpU : public QObject {
    Q_OBJECT
public:
    explicit GtpU(QObject *parent = nullptr);
    bool bind(const QString &localAddr, quint16 port, QString *error = nullptr);
    void close();
    bool isBound() const;
    // qfi < 0: plain G-PDU (S1-U); otherwise adds the PDU Session Container extension header (N3).
    bool sendGpdu(const QByteArray &peerAddr, quint32 teid, int qfi, const QByteArray &inner);

    static QByteArray icmpEchoRequest(const QByteArray &src, const QByteArray &dst, quint16 id, quint16 seq);
    static bool parseIcmpEchoReply(const QByteArray &ip, quint16 *id, quint16 *seq, QByteArray *src);
signals:
    void gpdu(quint32 teid, const QByteArray &inner);
private:
    void onReadyRead();
    QUdpSocket *m_sock = nullptr;
};
