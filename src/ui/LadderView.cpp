#include "LadderView.h"
#include <QPainter>
#include <QScrollBar>
#include <QMouseEvent>
#include <QPainterPath>

static const char *kLanes[] = { "UE", "gNB / eNB", "AMF / MME", "UPF / SGW-U" };

LadderView::LadderView(QWidget *parent) : QAbstractScrollArea(parent)
{
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    viewport()->setAutoFillBackground(false);
    setFocusPolicy(Qt::StrongFocus);
    setMinimumWidth(420);
}

int LadderView::laneOf(const QString &n) const
{
    if (n == "UE") return 0;
    if (n == "gNB" || n == "eNB") return 1;
    if (n == "AMF" || n == "MME") return 2;
    return 3;
}
int LadderView::laneX(int lane) const
{
    int w = viewport()->width() - kTimeCol - 20;
    return kTimeCol + w / 8 + lane * (w / 4);
}

void LadderView::updateScroll(bool follow)
{
    int total = kHeader + m_rows.size() * kRow + 12;
    bool atEnd = verticalScrollBar()->value() >= verticalScrollBar()->maximum() - 4;
    verticalScrollBar()->setRange(0, qMax(0, total - viewport()->height()));
    verticalScrollBar()->setPageStep(viewport()->height());
    verticalScrollBar()->setSingleStep(kRow);
    if (follow && atEnd) verticalScrollBar()->setValue(verticalScrollBar()->maximum());
    viewport()->update();
}

void LadderView::addMessage(const TraceEntry &e) { Row r; r.e = e; m_rows.append(r); updateScroll(true); }
void LadderView::addBanner(const QString &text, const QColor &color)
{
    Row r; r.banner = true; r.text = text; r.color = color; m_rows.append(r); updateScroll(true);
}
void LadderView::clear() { m_rows.clear(); m_selected = -1; updateScroll(false); emit selected(-1); }
int LadderView::messageCount() const { int n = 0; for (const Row &r : m_rows) if (!r.banner) ++n; return n; }
const TraceEntry *LadderView::entry(int row) const
{
    return row >= 0 && row < m_rows.size() && !m_rows[row].banner ? &m_rows[row].e : nullptr;
}
void LadderView::resizeEvent(QResizeEvent *) { updateScroll(false); }

void LadderView::mousePressEvent(QMouseEvent *ev)
{
    int y = int(ev->position().y()) + verticalScrollBar()->value() - kHeader;
    int row = y >= 0 ? y / kRow : -1;
    if (row >= 0 && row < m_rows.size() && !m_rows[row].banner) {
        m_selected = row;
        viewport()->update();
        emit selected(row);
    }
}

void LadderView::keyPressEvent(QKeyEvent *ev)
{
    int dir = ev->key() == Qt::Key_Down ? 1 : ev->key() == Qt::Key_Up ? -1 : 0;
    if (!dir) { QAbstractScrollArea::keyPressEvent(ev); return; }
    int row = m_selected;
    do { row += dir; } while (row >= 0 && row < m_rows.size() && m_rows[row].banner);
    if (row < 0 || row >= m_rows.size()) return;
    m_selected = row;
    int top = kHeader + row * kRow - verticalScrollBar()->value();
    if (top < kHeader) verticalScrollBar()->setValue(row * kRow);
    else if (top + kRow > viewport()->height()) verticalScrollBar()->setValue(kHeader + (row + 1) * kRow - viewport()->height());
    viewport()->update();
    emit selected(row);
}

static QColor protoColor(const TraceEntry &e)
{
    if (e.error) return QColor("#ef5350");
    if (e.protocol == "NAS") return QColor("#64b5f6");
    if (e.protocol == "GTP-U") return QColor("#ffb74d");
    return QColor("#4db6ac");
}

void LadderView::paintEvent(QPaintEvent *)
{
    QPainter p(viewport());
    p.setRenderHint(QPainter::Antialiasing);
    const QColor bg("#1b1f27"), lane("#39404d"), text("#dfe3ea"), dim("#8b93a3");
    p.fillRect(viewport()->rect(), bg);
    int off = verticalScrollBar()->value();
    int w = viewport()->width(), h = viewport()->height();

    for (int i = 0; i < 4; ++i) {
        p.setPen(QPen(lane, 1, Qt::DashLine));
        p.drawLine(laneX(i), kHeader, laneX(i), h);
    }
    QFont base = font();
    QFont bold = base; bold.setBold(true);
    QFont small = base;
    if (base.pointSizeF() > 0) small.setPointSizeF(base.pointSizeF() * 0.85);
    else small.setPixelSize(qMax(9, int(base.pixelSize() * 0.85)));

    int first = qMax(0, off / kRow - 1), last = qMin(m_rows.size() - 1, (off + h) / kRow + 1);
    for (int i = first; i <= last; ++i) {
        const Row &r = m_rows[i];
        int y = kHeader + i * kRow - off;
        if (r.banner) {
            QRect br(8, y + 10, w - 16, kRow - 18);
            QColor fill = r.color; fill.setAlpha(46);
            p.setPen(Qt::NoPen); p.setBrush(fill);
            p.drawRoundedRect(br, 5, 5);
            p.setPen(r.color.lighter(130)); p.setFont(bold);
            p.drawText(br.adjusted(10, 0, -10, 0), Qt::AlignVCenter | Qt::AlignLeft,
                       p.fontMetrics().elidedText(r.text, Qt::ElideRight, br.width() - 20));
            continue;
        }
        if (i == m_selected) { p.setPen(Qt::NoPen); p.setBrush(QColor("#2a3342")); p.drawRect(0, y, w, kRow); }
        const TraceEntry &e = r.e;
        QColor c = protoColor(e);
        p.setFont(small); p.setPen(dim);
        p.drawText(QRect(8, y, kTimeCol - 12, kRow), Qt::AlignVCenter | Qt::AlignLeft, e.time.toString("HH:mm:ss.zzz"));
        int x1 = laneX(laneOf(e.from)), x2 = laneX(laneOf(e.to));
        int ay = y + kRow - 9;
        p.setPen(QPen(c, 1.8)); p.setBrush(c);
        p.drawLine(x1, ay, x2, ay);
        int d = x2 > x1 ? -1 : 1;
        QPainterPath head; head.moveTo(x2, ay); head.lineTo(x2 + d * 9, ay - 4.5); head.lineTo(x2 + d * 9, ay + 4.5); head.closeSubpath();
        p.drawPath(head);
        p.setPen(Qt::NoPen); p.drawEllipse(QPoint(x1, ay), 3, 3);
        int lx = qMin(x1, x2), span = qAbs(x2 - x1);
        QRect tr(lx - 70, y + 4, span + 140, 18);
        p.setFont(bold); p.setPen(e.error ? c : text);
        QString label = e.title;
        if (e.ue >= 0) label = QString("[UE%1] ").arg(e.ue + 1) + label;
        p.drawText(tr, Qt::AlignCenter, QFontMetrics(bold).elidedText(label, Qt::ElideRight, tr.width()));
        if (!e.subtitle.isEmpty()) {
            p.setFont(small); p.setPen(dim);
            p.drawText(QRect(lx - 70, y + 22, span + 140, 15), Qt::AlignCenter,
                       QFontMetrics(small).elidedText(e.subtitle, Qt::ElideRight, span + 140));
        }
    }

    // sticky header
    p.fillRect(0, 0, w, kHeader, QColor("#232936"));
    p.setPen(QColor("#39404d")); p.drawLine(0, kHeader - 1, w, kHeader - 1);
    p.setFont(small); p.setPen(dim);
    p.drawText(QRect(8, 0, kTimeCol, kHeader), Qt::AlignVCenter | Qt::AlignLeft, "Time");
    p.setFont(bold);
    for (int i = 0; i < 4; ++i) {
        QRect box(laneX(i) - 62, 9, 124, kHeader - 18);
        p.setPen(QColor("#4c566a")); p.setBrush(QColor("#2e3644"));
        p.drawRoundedRect(box, 6, 6);
        p.setPen(text);
        p.drawText(box, Qt::AlignCenter, kLanes[i]);
    }
    if (m_rows.isEmpty()) {
        p.setFont(base); p.setPen(dim);
        p.drawText(viewport()->rect().adjusted(0, kHeader, 0, 0), Qt::AlignCenter,
                   "No messages yet.\nSelect test cases on the left and press Run.");
    }
}
