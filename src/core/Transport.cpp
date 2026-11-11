#include "Transport.h"
#include <QSocketNotifier>
#include <QTcpSocket>
#include <QHostAddress>
#include <QtEndian>

#ifdef Q_OS_LINUX
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/sctp.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#endif

Transport *Transport::create(const QString &kind, QObject *parent)
{
    if (kind == "tcp") return new TcpTransport(parent);
    return new SctpTransport(parent);
}

// ------------------------------------------------------------------ SCTP
#ifdef Q_OS_LINUX
void SctpTransport::open(const QString &remote, quint16 port, const QString &local, quint32 ppid)
{
    close();
    m_ppid = ppid;
    m_fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
    if (m_fd < 0) {
        emit failed(QString("cannot create SCTP socket: %1 (is the kernel sctp module loaded?)").arg(strerror(errno)));
        return;
    }
    if (!local.isEmpty()) {
        sockaddr_in la{};
        la.sin_family = AF_INET;
        inet_pton(AF_INET, local.toLatin1().constData(), &la.sin_addr);
        if (::bind(m_fd, reinterpret_cast<sockaddr *>(&la), sizeof(la)) < 0) {
            emit failed(QString("cannot bind SCTP socket to %1: %2").arg(local, strerror(errno)));
            close();
            return;
        }
    }
    sctp_initmsg init{};
    init.sinit_num_ostreams = 10;
    init.sinit_max_instreams = 10;
    init.sinit_max_attempts = 3;
    ::setsockopt(m_fd, IPPROTO_SCTP, SCTP_INITMSG, &init, sizeof(init));
    int on = 1;
    ::setsockopt(m_fd, IPPROTO_SCTP, SCTP_NODELAY, &on, sizeof(on));
    ::fcntl(m_fd, F_SETFL, ::fcntl(m_fd, F_GETFL) | O_NONBLOCK);

    sockaddr_in ra{};
    ra.sin_family = AF_INET;
    ra.sin_port = htons(port);
    if (inet_pton(AF_INET, remote.toLatin1().constData(), &ra.sin_addr) != 1) {
        emit failed(QString("invalid address %1").arg(remote));
        close();
        return;
    }
    int rc = ::connect(m_fd, reinterpret_cast<sockaddr *>(&ra), sizeof(ra));
    if (rc < 0 && errno != EINPROGRESS) {
        emit failed(QString("SCTP connect to %1:%2 failed: %3").arg(remote).arg(port).arg(strerror(errno)));
        close();
        return;
    }
    m_wr = new QSocketNotifier(m_fd, QSocketNotifier::Write, this);
    connect(m_wr, &QSocketNotifier::activated, this, [this] { onWritable(); });
}

void SctpTransport::onWritable()
{
    m_wr->setEnabled(false);
    int err = 0;
    socklen_t len = sizeof(err);
    ::getsockopt(m_fd, SOL_SOCKET, SO_ERROR, &err, &len);
    if (err) {
        emit failed(QString("SCTP association failed: %1").arg(strerror(err)));
        close();
        return;
    }
    m_up = true;
    m_rd = new QSocketNotifier(m_fd, QSocketNotifier::Read, this);
    connect(m_rd, &QSocketNotifier::activated, this, [this] { onReadable(); });
    emit connected();
}

void SctpTransport::onReadable()
{
    char buf[65536];
    for (;;) {
        iovec iov{ buf, sizeof(buf) };
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        ssize_t n = ::recvmsg(m_fd, &msg, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
            emit failed(QString("SCTP receive error: %1").arg(strerror(errno)));
            close();
            emit disconnected();
            return;
        }
        if (n == 0) { close(); emit disconnected(); return; }
        if (msg.msg_flags & MSG_NOTIFICATION) continue;
        m_partial.append(buf, int(n));
        if (msg.msg_flags & MSG_EOR) {
            QByteArray pdu = m_partial;
            m_partial.clear();
            emit received(pdu);
            if (m_fd < 0) return;
        }
    }
}

bool SctpTransport::send(const QByteArray &data, quint16 stream)
{
    if (!isOpen()) return false;
    iovec iov{ const_cast<char *>(data.constData()), size_t(data.size()) };
    char cbuf[CMSG_SPACE(sizeof(sctp_sndrcvinfo))];
    memset(cbuf, 0, sizeof(cbuf));
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = IPPROTO_SCTP;
    cmsg->cmsg_type = SCTP_SNDRCV;
    cmsg->cmsg_len = CMSG_LEN(sizeof(sctp_sndrcvinfo));
    auto *info = reinterpret_cast<sctp_sndrcvinfo *>(CMSG_DATA(cmsg));
    info->sinfo_stream = stream;
    info->sinfo_ppid = htonl(m_ppid);
    return ::sendmsg(m_fd, &msg, MSG_NOSIGNAL) == data.size();
}

void SctpTransport::close()
{
    delete m_rd; m_rd = nullptr;
    delete m_wr; m_wr = nullptr;
    if (m_fd >= 0) ::close(m_fd);
    m_fd = -1;
    m_up = false;
    m_partial.clear();
}
#else
void SctpTransport::open(const QString &, quint16, const QString &, quint32)
{
    emit failed("SCTP is only supported on Linux in this build");
}
void SctpTransport::onWritable() {}
void SctpTransport::onReadable() {}
bool SctpTransport::send(const QByteArray &, quint16) { return false; }
void SctpTransport::close() {}
#endif

// ------------------------------------------------------------------ TCP (length framed)
void TcpTransport::open(const QString &remote, quint16 port, const QString &, quint32)
{
    close();
    m_sock = new QTcpSocket(this);
    connect(m_sock, &QTcpSocket::connected, this, &Transport::connected);
    connect(m_sock, &QTcpSocket::disconnected, this, &Transport::disconnected);
    connect(m_sock, &QTcpSocket::errorOccurred, this, [this](QAbstractSocket::SocketError) {
        emit failed(m_sock->errorString());
    });
    connect(m_sock, &QTcpSocket::readyRead, this, [this] {
        m_buf.append(m_sock->readAll());
        while (m_buf.size() >= 4) {
            quint32 len = qFromBigEndian<quint32>(m_buf.constData());
            if (quint32(m_buf.size()) < 4 + len) break;
            QByteArray pdu = m_buf.mid(4, int(len));
            m_buf.remove(0, 4 + int(len));
            emit received(pdu);
        }
    });
    m_sock->connectToHost(QHostAddress(remote), port);
}
void TcpTransport::close()
{
    if (m_sock) { m_sock->disconnect(this); m_sock->abort(); m_sock->deleteLater(); m_sock = nullptr; }
    m_buf.clear();
}
bool TcpTransport::isOpen() const { return m_sock && m_sock->state() == QAbstractSocket::ConnectedState; }
bool TcpTransport::send(const QByteArray &data, quint16)
{
    if (!isOpen()) return false;
    QByteArray f(4, 0);
    qToBigEndian<quint32>(quint32(data.size()), f.data());
    m_sock->write(f + data);
    return true;
}
