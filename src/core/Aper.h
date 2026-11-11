// Minimal ASN.1 Aligned PER (X.691) bit writer / reader.
// Covers the constructs used by NGAP (TS 38.413) and S1AP (TS 36.413).
#pragma once
#include <QByteArray>

class AperWriter {
public:
    void bits(quint64 v, int n);
    void bit(bool b) { bits(b ? 1 : 0, 1); }
    void align();
    void raw(const QByteArray &b);                      // append octets (caller handles alignment)
    void constrainedInt(qint64 v, qint64 lb, qint64 ub);
    void length(int n);                                 // unconstrained length determinant
    void octetStringFixed(const QByteArray &b);
    void octetString(const QByteArray &b, int lb, int ub);
    void octetStringUnc(const QByteArray &b);           // no size constraint
    void bitStringFixed(const QByteArray &b, int nbits);
    void bitString(const QByteArray &b, int nbits, int lb, int ub, bool ext);
    void enumerated(int idx, int nRoot, bool ext);
    void printableString(const QByteArray &s, int lb, int ub, bool ext);
    void openType(const QByteArray &inner);
    QByteArray finish() const { return m_buf; }
private:
    QByteArray m_buf;
    int m_free = 0; // free bits in last byte
};

class AperReader {
public:
    explicit AperReader(const QByteArray &b) : m_buf(b) {}
    quint64 bits(int n);
    bool bit() { return bits(1) != 0; }
    void align();
    QByteArray raw(int n);
    qint64 constrainedInt(qint64 lb, qint64 ub);
    int length();
    QByteArray octetStringFixed(int n);
    QByteArray octetString(int lb, int ub);
    QByteArray octetStringUnc();
    QByteArray bitStringFixed(int nbits);
    QByteArray bitString(int lb, int ub, bool ext, int *nbits = nullptr);
    int enumerated(int nRoot, bool ext);
    QByteArray openType();
    bool ok() const { return !m_err; }
    bool atEnd() const { return m_pos >= qint64(m_buf.size()) * 8; }
private:
    QByteArray m_buf;
    qint64 m_pos = 0; // bit position
    bool m_err = false;
};
