#include "Aper.h"

static int bitsFor(quint64 range) // bits needed to encode values 0..range-1
{
    int n = 0;
    quint64 v = range - 1;
    while (v) { ++n; v >>= 1; }
    return n;
}
static int octetsFor(quint64 v)
{
    int n = 1;
    while (v >>= 8) ++n;
    return n;
}

// ---------------------------------------------------------------- writer
void AperWriter::bits(quint64 v, int n)
{
    for (int i = n - 1; i >= 0; --i) {
        if (m_free == 0) { m_buf.append(char(0)); m_free = 8; }
        if ((v >> i) & 1) m_buf[m_buf.size() - 1] = char(quint8(m_buf[m_buf.size() - 1]) | (1 << (m_free - 1)));
        --m_free;
    }
}
void AperWriter::align() { m_free = 0; }
void AperWriter::raw(const QByteArray &b)
{
    if (m_free == 0) { m_buf.append(b); return; }
    for (char c : b) bits(quint8(c), 8);
}
void AperWriter::constrainedInt(qint64 v, qint64 lb, qint64 ub)
{
    quint64 range = quint64(ub - lb) + 1;
    quint64 off = quint64(v - lb);
    if (range == 1) return;
    if (range <= 255) { bits(off, bitsFor(range)); return; }
    if (range == 256) { align(); bits(off, 8); return; }
    if (range <= 65536) { align(); bits(off, 16); return; }
    int maxOct = octetsFor(quint64(ub - lb));
    int n = octetsFor(off);
    bits(quint64(n - 1), bitsFor(quint64(maxOct)));
    align();
    bits(off, n * 8);
}
void AperWriter::length(int n)
{
    align();
    if (n < 128) bits(quint64(n), 8);
    else bits(0x8000u | quint64(n & 0x3fff), 16); // fragmentation (>16383) not supported
}
void AperWriter::octetStringFixed(const QByteArray &b)
{
    if (b.size() > 2) align();
    raw(b);
}
void AperWriter::octetString(const QByteArray &b, int lb, int ub)
{
    if (lb == ub) { octetStringFixed(b); return; }
    constrainedInt(b.size(), lb, ub);
    align();
    raw(b);
}
void AperWriter::octetStringUnc(const QByteArray &b)
{
    length(b.size());
    raw(b);
}
void AperWriter::bitStringFixed(const QByteArray &b, int nbits)
{
    if (nbits > 16) align();
    int full = nbits / 8, rem = nbits % 8;
    for (int i = 0; i < full; ++i) bits(quint8(b[i]), 8);
    if (rem) bits(quint8(b[full]) >> (8 - rem), rem);
}
void AperWriter::bitString(const QByteArray &b, int nbits, int lb, int ub, bool ext)
{
    if (ext) bit(false);
    if (lb == ub) { bitStringFixed(b, nbits); return; }
    constrainedInt(nbits, lb, ub);
    align();
    int full = nbits / 8, rem = nbits % 8;
    for (int i = 0; i < full; ++i) bits(quint8(b[i]), 8);
    if (rem) bits(quint8(b[full]) >> (8 - rem), rem);
}
void AperWriter::enumerated(int idx, int nRoot, bool ext)
{
    if (ext) bit(false);
    constrainedInt(idx, 0, nRoot - 1);
}
void AperWriter::printableString(const QByteArray &s, int lb, int ub, bool ext)
{
    if (ext) bit(false);
    constrainedInt(s.size(), lb, ub);
    if (ub * 8 > 16) align();
    raw(s);
}
void AperWriter::openType(const QByteArray &inner)
{
    QByteArray v = inner.isEmpty() ? QByteArray(1, 0) : inner;
    length(v.size());
    raw(v);
}

// ---------------------------------------------------------------- reader
quint64 AperReader::bits(int n)
{
    quint64 v = 0;
    for (int i = 0; i < n; ++i) {
        qint64 byte = m_pos >> 3;
        if (byte >= m_buf.size()) { m_err = true; return 0; }
        v = (v << 1) | ((quint8(m_buf[int(byte)]) >> (7 - (m_pos & 7))) & 1);
        ++m_pos;
    }
    return v;
}
void AperReader::align() { m_pos = (m_pos + 7) & ~qint64(7); }
QByteArray AperReader::raw(int n)
{
    QByteArray r;
    if (n < 0 || m_pos + qint64(n) * 8 > qint64(m_buf.size()) * 8) { m_err = true; return r; }
    if ((m_pos & 7) == 0) { r = m_buf.mid(int(m_pos >> 3), n); m_pos += qint64(n) * 8; return r; }
    for (int i = 0; i < n; ++i) r.append(char(bits(8)));
    return r;
}
qint64 AperReader::constrainedInt(qint64 lb, qint64 ub)
{
    quint64 range = quint64(ub - lb) + 1;
    if (range == 1) return lb;
    if (range <= 255) return lb + qint64(bits(bitsFor(range)));
    if (range == 256) { align(); return lb + qint64(bits(8)); }
    if (range <= 65536) { align(); return lb + qint64(bits(16)); }
    int maxOct = octetsFor(quint64(ub - lb));
    int n = int(bits(bitsFor(quint64(maxOct)))) + 1;
    align();
    return lb + qint64(bits(n * 8));
}
int AperReader::length()
{
    align();
    int b = int(bits(8));
    if (b < 128) return b;
    if ((b & 0xc0) == 0x80) return ((b & 0x3f) << 8) | int(bits(8));
    m_err = true; // fragmented encodings are not supported
    return 0;
}
QByteArray AperReader::octetStringFixed(int n)
{
    if (n > 2) align();
    return raw(n);
}
QByteArray AperReader::octetString(int lb, int ub)
{
    if (lb == ub) return octetStringFixed(lb);
    int n = int(constrainedInt(lb, ub));
    align();
    return raw(n);
}
QByteArray AperReader::octetStringUnc()
{
    int n = length();
    return raw(n);
}
QByteArray AperReader::bitStringFixed(int nbits)
{
    if (nbits > 16) align();
    QByteArray r;
    int full = nbits / 8, rem = nbits % 8;
    for (int i = 0; i < full; ++i) r.append(char(bits(8)));
    if (rem) r.append(char(bits(rem) << (8 - rem)));
    return r;
}
QByteArray AperReader::bitString(int lb, int ub, bool ext, int *nbits)
{
    bool extended = ext ? bit() : false;
    int n;
    if (extended) { n = length(); }
    else if (lb == ub) { if (nbits) *nbits = lb; return bitStringFixed(lb); }
    else { n = int(constrainedInt(lb, ub)); align(); }
    if (nbits) *nbits = n;
    QByteArray r;
    int full = n / 8, rem = n % 8;
    for (int i = 0; i < full; ++i) r.append(char(bits(8)));
    if (rem) r.append(char(bits(rem) << (8 - rem)));
    return r;
}
int AperReader::enumerated(int nRoot, bool ext)
{
    if (ext && bit()) { // extension value: normally small non-negative whole number
        if (!bit()) return nRoot + int(bits(6));
        int n = length();
        return nRoot + int(bits(n * 8));
    }
    return int(constrainedInt(0, nRoot - 1));
}
QByteArray AperReader::openType()
{
    int n = length();
    return raw(n);
}
