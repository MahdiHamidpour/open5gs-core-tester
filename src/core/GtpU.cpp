#include "GtpU.h"
#include "Bytes.h"
#include <QUdpSocket>
#include <QNetworkDatagram>

using namespace bytes;

GtpU::GtpU(QObject *parent) : QObject(parent) {}

bool GtpU::bind(const QString &localAddr, quint16 port, QString *error)
{
    close();
    m_sock = new QUdpSocket(this);
    if (!m_sock->bind(QHostAddress(localAddr), port, QUdpSocket::ShareAddress | QUdpSocket::ReuseAddressHint)) {
        if (error) *error = m_sock->errorString();
        close();
        return false;
    }
    connect(m_sock, &QUdpSocket::readyRead, this, [this] { onReadyRead(); });
    return true;
}
void GtpU::close() { delete m_sock; m_sock = nullptr; }
bool GtpU::isBound() const { return m_sock != nullptr; }

bool GtpU::sendGpdu(const QByteArray &peerAddr, quint32 teid, int qfi, const QByteArray &inner)
{
    if (!m_sock) return false;
    QByteArray ext;
    if (qfi >= 0) {
        put16(ext, 0); put8(ext, 0);          // sequence number, N-PDU number
        put8(ext, 0x85);                      // next extension: PDU Session Container
        put8(ext, 1);                         // length in 4-octet units
        put8(ext, 0x10);                      // PDU type 1: UL PDU SESSION INFORMATION
        put8(ext, quint8(qfi & 0x3f));
        put8(ext, 0);                         // no further extension header
    }
    QByteArray p;
    put8(p, qfi >= 0 ? 0x34 : 0x30);
    put8(p, 0xff);
    put16(p, quint16(ext.size() + inner.size()));
    put32(p, teid);
    p.append(ext);
    p.append(inner);
    return m_sock->writeDatagram(p, QHostAddress(ipv4ToString(peerAddr)), 2152) == p.size();
}

void GtpU::onReadyRead()
{
    while (m_sock && m_sock->hasPendingDatagrams()) {
        QByteArray d = m_sock->receiveDatagram().data();
        if (d.size() < 8) continue;
        quint8 flags = u8(d, 0), type = u8(d, 1);
        if (type == 1) {                      // Echo Request -> Echo Response
            continue;
        }
        if (type != 0xff) continue;
        quint32 teid = get32(d, 4);
        int off = 8;
        if (flags & 0x07) {
            off = 12;
            int next = u8(d, 11);
            while (next && off < d.size()) {
                int len = u8(d, off) * 4;
                if (len == 0) break;
                next = u8(d, off + len - 1);
                off += len;
            }
        }
        emit gpdu(teid, d.mid(off));
    }
}

static quint16 checksum(const QByteArray &b)
{
    quint32 sum = 0;
    for (int i = 0; i + 1 < b.size(); i += 2) sum += get16(b, i);
    if (b.size() & 1) sum += quint32(u8(b, b.size() - 1)) << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return quint16(~sum);
}

QByteArray GtpU::icmpEchoRequest(const QByteArray &src, const QByteArray &dst, quint16 id, quint16 seq)
{
    QByteArray icmp;
    put8(icmp, 8); put8(icmp, 0); put16(icmp, 0); put16(icmp, id); put16(icmp, seq);
    icmp.append("open5gs-core-tester ping payload");
    quint16 c = checksum(icmp);
    icmp[2] = char(c >> 8); icmp[3] = char(c);
    QByteArray ip;
    put8(ip, 0x45); put8(ip, 0); put16(ip, quint16(20 + icmp.size()));
    put16(ip, seq); put16(ip, 0x4000);
    put8(ip, 64); put8(ip, 1); put16(ip, 0);
    ip.append(src.left(4)); ip.append(dst.left(4));
    c = checksum(ip);
    ip[10] = char(c >> 8); ip[11] = char(c);
    return ip + icmp;
}

bool GtpU::parseIcmpEchoReply(const QByteArray &ip, quint16 *id, quint16 *seq, QByteArray *src)
{
    if (ip.size() < 28 || (u8(ip, 0) >> 4) != 4 || u8(ip, 9) != 1) return false;
    int ihl = (u8(ip, 0) & 0x0f) * 4;
    if (ip.size() < ihl + 8 || u8(ip, ihl) != 0) return false;
    if (id) *id = get16(ip, ihl + 4);
    if (seq) *seq = get16(ip, ihl + 6);
    if (src) *src = ip.mid(12, 4);
    return true;
}
