// Sequence ("ladder") diagram of the exchanged messages.
#pragma once
#include <QAbstractScrollArea>
#include "sim/SimBase.h"

class LadderView : public QAbstractScrollArea {
    Q_OBJECT
public:
    explicit LadderView(QWidget *parent = nullptr);
    void addMessage(const TraceEntry &e);
    void addBanner(const QString &text, const QColor &color);
    void clear();
    int messageCount() const;
    const TraceEntry *entry(int row) const;
    int selectedRow() const { return m_selected; }
    void selectRow(int row) { if (entry(row)) { m_selected = row; viewport()->update(); emit selected(row); } }
    int rowCount() const { return m_rows.size(); }
signals:
    void selected(int row);
protected:
    void paintEvent(QPaintEvent *) override;
    void resizeEvent(QResizeEvent *) override;
    void mousePressEvent(QMouseEvent *) override;
    void keyPressEvent(QKeyEvent *) override;
private:
    struct Row { bool banner = false; QString text; QColor color; TraceEntry e; };
    int laneOf(const QString &name) const;
    int laneX(int lane) const;
    void updateScroll(bool follow);
    QList<Row> m_rows;
    int m_selected = -1;
    static constexpr int kHeader = 46, kRow = 56, kTimeCol = 92;
};
