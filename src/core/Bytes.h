// Small byte-manipulation helpers shared by all codecs.
#pragma once
#include <QByteArray>
#include <QString>
#include <QList>

namespace bytes {

inline QByteArray fromHex(const QString &s)
{
    QString t = s;
    t.remove(' ').remove('\n').remove('\t').remove(':').remove("0x");
    return QByteArray::fromHex(t.toLatin1());
}
inline QString toHex(const QByteArray &b, char sep = 0)
{
    return sep ? QString::fromLatin1(b.toHex(sep)) : QString::fromLatin1(b.toHex());
}
inline void put8(QByteArray &b, quint8 v) { b.append(char(v)); }
inline void put16(QByteArray &b, quint16 v) { b.append(char(v >> 8)); b.append(char(v)); }
inline void put24(QByteArray &b, quint32 v) { b.append(char(v >> 16)); b.append(char(v >> 8)); b.append(char(v)); }
inline void put32(QByteArray &b, quint32 v) { put16(b, quint16(v >> 16)); put16(b, quint16(v)); }
inline quint8 u8(const QByteArray &b, int i) { return i < b.size() ? quint8(b[i]) : 0; }
inline quint16 get16(const QByteArray &b, int i) { return quint16((u8(b, i) << 8) | u8(b, i + 1)); }
inline quint32 get32(const QByteArray &b, int i) { return (quint32(get16(b, i)) << 16) | get16(b, i + 2); }
inline QByteArray xored(const QByteArray &a, const QByteArray &b)
{
    QByteArray r(qMin(a.size(), b.size()), 0);
    for (int i = 0; i < r.size(); ++i) r[i] = char(a[i] ^ b[i]);
    return r;
}

// 3GPP PLMN identity coding (TS 24.008 10.5.1.3): MCC2|MCC1, MNC3|MCC3, MNC2|MNC1
inline QByteArray plmn(const QString &mcc, const QString &mnc)
{
    auto d = [](const QString &s, int i) { return i < s.size() ? quint8(s[i].digitValue() & 0xf) : quint8(0xf); };
    QByteArray r;
    r.append(char((d(mcc, 1) << 4) | d(mcc, 0)));
    if (mnc.size() == 2) {
        r.append(char(0xf0 | d(mcc, 2)));
        r.append(char((d(mnc, 1) << 4) | d(mnc, 0)));
    } else {
        r.append(char((d(mnc, 2) << 4) | d(mcc, 2)));
        r.append(char((d(mnc, 1) << 4) | d(mnc, 0)));
    }
    return r;
}
inline QString plmnToString(const QByteArray &p)
{
    if (p.size() < 3) return QString();
    QString s;
    s += QChar('0' + (u8(p, 0) & 0xf)); s += QChar('0' + (u8(p, 0) >> 4)); s += QChar('0' + (u8(p, 1) & 0xf));
    s += '/';
    s += QChar('0' + (u8(p, 2) & 0xf)); s += QChar('0' + (u8(p, 2) >> 4));
    if ((u8(p, 1) >> 4) != 0xf) s += QChar('0' + (u8(p, 1) >> 4));
    return s;
}
// Packed BCD digits, low nibble first, padded with 0xF.
inline QByteArray bcd(const QString &digits)
{
    QByteArray r;
    for (int i = 0; i < digits.size(); i += 2) {
        quint8 lo = quint8(digits[i].digitValue() & 0xf);
        quint8 hi = i + 1 < digits.size() ? quint8(digits[i + 1].digitValue() & 0xf) : 0xf;
        r.append(char((hi << 4) | lo));
    }
    return r;
}
inline QString ipv4ToString(const QByteArray &a)
{
    if (a.size() < 4) return QString();
    return QString("%1.%2.%3.%4").arg(u8(a, 0)).arg(u8(a, 1)).arg(u8(a, 2)).arg(u8(a, 3));
}
inline QByteArray ipv4FromString(const QString &s)
{
    QByteArray r;
    const auto parts = s.split('.');
    for (const auto &p : parts) r.append(char(p.toUInt()));
    while (r.size() < 4) r.append(char(0));
    return r.left(4);
}

} // namespace bytes

// Generic decoded-field tree used by the message inspector.
struct Field {
    QString name;
    QString value;
    QList<Field> children;
    Field() {}
    Field(const QString &n, const QString &v = QString()) : name(n), value(v) {}
    Field &add(const QString &n, const QString &v = QString()) { children.append(Field(n, v)); return children.last(); }
};
