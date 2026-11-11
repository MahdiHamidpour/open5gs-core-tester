// Signalling transport towards the core: SCTP (real Open5GS) or length-framed TCP (bundled mock core).
#pragma once
#include <QObject>
#include <QByteArray>
#include <QString>

class QSocketNotifier;
class QTcpSocket;

class Transport : public QObject {
    Q_OBJECT
public:
    explicit Transport(QObject *parent = nullptr) : QObject(parent) {}
    virtual void open(const QString &remote, quint16 port, const QString &local, quint32 ppid) = 0;
    virtual void close() = 0;
    virtual bool isOpen() const = 0;
    virtual bool send(const QByteArray &data, quint16 stream = 0) = 0;
    static Transport *create(const QString &kind, QObject *parent);
signals:
    void connected();
    void disconnected();
    void failed(const QString &reason);
    void received(const QByteArray &data);
};

class SctpTransport : public Transport {
    Q_OBJECT
public:
    using Transport::Transport;
    ~SctpTransport() override { close(); }
    void open(const QString &remote, quint16 port, const QString &local, quint32 ppid) override;
    void close() override;
    bool isOpen() const override { return m_fd >= 0 && m_up; }
    bool send(const QByteArray &data, quint16 stream) override;
private:
    void onWritable();
    void onReadable();
    int m_fd = -1;
    bool m_up = false;
    quint32 m_ppid = 0;
    QByteArray m_partial;
    QSocketNotifier *m_rd = nullptr, *m_wr = nullptr;
};

class TcpTransport : public Transport {
    Q_OBJECT
public:
    using Transport::Transport;
    void open(const QString &remote, quint16 port, const QString &local, quint32 ppid) override;
    void close() override;
    bool isOpen() const override;
    bool send(const QByteArray &data, quint16 stream) override;
private:
    QTcpSocket *m_sock = nullptr;
    QByteArray m_buf;
};
