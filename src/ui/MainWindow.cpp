#include "MainWindow.h"
#include "LadderView.h"
#include "ConfigDialog.h"
#include "MessageBuilderDialog.h"
#include <QTreeWidget>
#include <QHeaderView>
#include <QPlainTextEdit>
#include <QTableWidget>
#include <QTextBrowser>
#include <QLabel>
#include <QComboBox>
#include <QLineEdit>
#include <QTabWidget>
#include <QToolBar>
#include <QStatusBar>
#include <QDockWidget>
#include <QSplitter>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QAction>
#include <QMenuBar>
#include <QMenu>
#include <QFileDialog>
#include <QMessageBox>
#include <QTimer>
#include <QFontDatabase>
#include <QCloseEvent>
#include <QTextStream>
#include <QApplication>
#include <QStyle>
#include <QPainter>
#include <QFile>

namespace {
const QColor kPass("#66bb6a"), kFail("#ef5350"), kRun("#ffca28"), kIdle("#8b93a3");
enum { RoleTestId = Qt::UserRole + 1, RoleCoverage, RoleRat, RoleTests };

QIcon dot(const QColor &c)
{
    QPixmap pm(14, 14);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.setBrush(c); p.setPen(Qt::NoPen);
    p.drawEllipse(2, 2, 10, 10);
    return QIcon(pm);
}
void addFields(QTreeWidgetItem *parent, const Field &f)
{
    auto *it = new QTreeWidgetItem(parent, { f.name, f.value });
    it->setToolTip(1, f.value);
    for (const Field &c : f.children) addFields(it, c);
}
QString hexDump(const QByteArray &b)
{
    QString out;
    for (int off = 0; off < b.size(); off += 16) {
        QString hex, asc;
        for (int i = 0; i < 16; ++i) {
            if (off + i < b.size()) {
                quint8 c = quint8(b[off + i]);
                hex += QString("%1 ").arg(c, 2, 16, QChar('0'));
                asc += (c >= 32 && c < 127) ? QChar(c) : QChar('.');
            } else hex += "   ";
            if (i == 7) hex += ' ';
        }
        out += QString("%1  %2 %3\n").arg(off, 4, 16, QChar('0')).arg(hex, asc);
    }
    return out;
}
}

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent)
{
    m_cfg.load(CoreConfig::defaultPath());
    m_nr = new Sim5G(&m_cfg, this);
    m_lte = new SimLte(&m_cfg, this);
    m_runner = new TestRunner(m_nr, m_lte, &m_cfg, this);
    m_tests = allTestCases();
    m_catalog = loadCatalog();
    buildUi();

    for (SimBase *s : { static_cast<SimBase *>(m_nr), static_cast<SimBase *>(m_lte) }) {
        connect(s, &SimBase::trace, this, &MainWindow::onTrace);
        connect(s, &SimBase::log, this, [this, s](const QString &l, const QString &t) { onLog(l, "[" + s->rat() + "] " + t); });
        connect(s, &SimBase::connectionChanged, this, [this] { updateStatus(); });
        connect(s, &SimBase::event, this, [this, s](const QString &n, int ue, const QString &info) {
            if (n.startsWith("sim:") || n.startsWith("fail:"))
                onLog(n.startsWith("fail:") ? "error" : "event",
                      QString("[%1] %2%3%4").arg(s->rat(), n, ue >= 0 ? QString(" (UE %1)").arg(ue + 1) : QString(),
                                                 info.isEmpty() ? QString() : ": " + info));
        });
    }
    connect(m_runner, &TestRunner::testStarted, this, &MainWindow::onTestStarted);
    connect(m_runner, &TestRunner::stepStarted, this, [this](const QString &, const QString &label) {
        m_progress->setText("Step: " + label);
        onLog("step", label);
    });
    connect(m_runner, &TestRunner::testFinished, this, &MainWindow::onTestFinished);
    connect(m_runner, &TestRunner::allFinished, this, [this](int pass, int fail) {
        setRunning(false);
        m_progress->setText(QString("Finished: %1 passed, %2 failed").arg(pass).arg(fail));
        onLog(fail ? "warn" : "event", QString("Run finished: %1 passed, %2 failed").arg(pass).arg(fail));
    });
    auto *t = new QTimer(this);
    connect(t, &QTimer::timeout, this, &MainWindow::refreshUeTable);
    t->start(700);
    applyConfig();
    updateStatus();
    onLog("info", "Ready. Open Settings to enter the address of your Open5GS core and the test subscribers.");
}

void MainWindow::buildUi()
{
    setWindowTitle("Open5GS Core Tester");
    resize(1500, 900);
    QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);

    // ---------------------------------------------------------------- toolbar
    auto *tb = addToolBar("Main");
    tb->setMovable(false);
    tb->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    tb->setIconSize(QSize(18, 18));
    m_runAct = tb->addAction(style()->standardIcon(QStyle::SP_MediaPlay), "Run selected", this, &MainWindow::runSelected);
    m_runAct->setShortcut(QKeySequence("F5"));
    m_run5gAct = tb->addAction(style()->standardIcon(QStyle::SP_MediaSkipForward), "Run all 5G", this, [this] { runAll("5G"); });
    m_runLteAct = tb->addAction(style()->standardIcon(QStyle::SP_MediaSkipForward), "Run all LTE", this, [this] { runAll("LTE"); });
    m_stopAct = tb->addAction(style()->standardIcon(QStyle::SP_MediaStop), "Stop", this, [this] { m_runner->stop(); });
    m_stopAct->setEnabled(false);
    tb->addSeparator();
    tb->addWidget(new QLabel("  UE: "));
    m_ueCombo = new QComboBox; m_ueCombo->setMinimumWidth(210);
    tb->addWidget(m_ueCombo);
    tb->addSeparator();
    tb->addAction(style()->standardIcon(QStyle::SP_FileDialogDetailedView), "Message builder", this, [this] { openBuilder(); });
    tb->addAction(style()->standardIcon(QStyle::SP_DialogResetButton), "Clear", this, &MainWindow::clearAll);
    tb->addAction(style()->standardIcon(QStyle::SP_DialogSaveButton), "Export report", this, &MainWindow::exportReport);
    tb->addAction(style()->standardIcon(QStyle::SP_BrowserStop), "Disconnect", this, [this] { m_nr->disconnectCore(); m_lte->disconnectCore(); m_nr->resetState(); m_lte->resetState(); updateStatus(); });
    auto *spacer = new QWidget; spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    tb->addWidget(spacer);
    tb->addAction(style()->standardIcon(QStyle::SP_FileDialogContentsView), "Settings", this, &MainWindow::openSettings);

    // ---------------------------------------------------------------- left: tests + catalogue
    auto *leftTabs = new QTabWidget;
    auto *testPage = new QWidget; auto *tv = new QVBoxLayout(testPage); tv->setContentsMargins(4, 4, 4, 4);
    m_testTree = new QTreeWidget;
    m_testTree->setHeaderLabels({ "Test case", "Result" });
    m_testTree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_testTree->header()->setStretchLastSection(false);
    m_testTree->setColumnWidth(1, 70);
    tv->addWidget(m_testTree, 3);
    m_testInfo = new QTextBrowser; m_testInfo->setObjectName("info");
    tv->addWidget(m_testInfo, 1);
    leftTabs->addTab(testPage, "Test cases");

    auto *catPage = new QWidget; auto *cv = new QVBoxLayout(catPage); cv->setContentsMargins(4, 4, 4, 4);
    auto *ch = new QHBoxLayout;
    m_catSearch = new QLineEdit; m_catSearch->setPlaceholderText("Search procedure or message…"); m_catSearch->setClearButtonEnabled(true);
    m_catFilter = new QComboBox;
    m_catFilter->addItems({ "All", "LTE / EPC", "5G / 5GC", "Common", "Call flows", "Automated only", "Not covered yet" });
    ch->addWidget(m_catSearch, 1); ch->addWidget(m_catFilter);
    cv->addLayout(ch);
    m_catalogTree = new QTreeWidget;
    m_catalogTree->setHeaderLabels({ "Procedure", "Coverage" });
    m_catalogTree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_catalogTree->header()->setStretchLastSection(false);
    m_catalogTree->setColumnWidth(1, 140);
    cv->addWidget(m_catalogTree, 1);
    m_summary = new QLabel; m_summary->setObjectName("hint"); m_summary->setWordWrap(true);
    cv->addWidget(m_summary);
    leftTabs->addTab(catPage, "Procedure catalogue");

    auto *leftDock = new QDockWidget("Tests", this);
    leftDock->setObjectName("leftDock");
    leftDock->setFeatures(QDockWidget::DockWidgetMovable);
    leftDock->setWidget(leftTabs);
    addDockWidget(Qt::LeftDockWidgetArea, leftDock);

    // ---------------------------------------------------------------- centre
    m_center = new QTabWidget;
    m_ladder = new LadderView;
    m_center->addTab(m_ladder, "Message flow");
    m_resultTable = new QTableWidget(0, 7);
    m_resultTable->setHorizontalHeaderLabels({ "Time", "RAT", "Test case", "UE", "Result", "Duration", "Details" });
    m_resultTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_resultTable->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Stretch);
    m_resultTable->verticalHeader()->hide();
    m_resultTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_resultTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_center->addTab(m_resultTable, "Results");
    m_ueTable = new QTableWidget(0, 7);
    m_ueTable->setHorizontalHeaderLabels({ "UE", "IMSI", "RAT", "State", "Connection", "Temporary identity", "Sessions / bearers" });
    m_ueTable->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Stretch);
    m_ueTable->setColumnWidth(1, 150); m_ueTable->setColumnWidth(5, 220);
    m_ueTable->verticalHeader()->hide();
    m_ueTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_center->addTab(m_ueTable, "UE state");
    setCentralWidget(m_center);

    // ---------------------------------------------------------------- right: details
    auto *split = new QSplitter(Qt::Vertical);
    m_detailTree = new QTreeWidget;
    m_detailTree->setHeaderLabels({ "Field", "Value" });
    m_detailTree->setColumnWidth(0, 250);
    split->addWidget(m_detailTree);
    m_hex = new QPlainTextEdit; m_hex->setReadOnly(true); m_hex->setFont(mono); m_hex->setLineWrapMode(QPlainTextEdit::NoWrap);
    split->addWidget(m_hex);
    split->setStretchFactor(0, 3); split->setStretchFactor(1, 1);
    auto *rightDock = new QDockWidget("Message details", this);
    rightDock->setObjectName("rightDock");
    rightDock->setFeatures(QDockWidget::DockWidgetMovable);
    rightDock->setWidget(split);
    addDockWidget(Qt::RightDockWidgetArea, rightDock);

    // ---------------------------------------------------------------- bottom: log
    m_log = new QPlainTextEdit; m_log->setReadOnly(true); m_log->setFont(mono); m_log->setMaximumBlockCount(5000);
    auto *logDock = new QDockWidget("Log", this);
    logDock->setObjectName("logDock");
    logDock->setFeatures(QDockWidget::DockWidgetMovable);
    logDock->setWidget(m_log);
    addDockWidget(Qt::BottomDockWidgetArea, logDock);
    resizeDocks({ leftDock, rightDock }, { 400, 430 }, Qt::Horizontal);
    resizeDocks({ logDock }, { 150 }, Qt::Vertical);

    // ---------------------------------------------------------------- status bar
    m_conn5g = new QLabel; m_connLte = new QLabel; m_progress = new QLabel("Idle");
    statusBar()->addWidget(m_conn5g);
    statusBar()->addWidget(m_connLte);
    statusBar()->addPermanentWidget(m_progress);

    // ---------------------------------------------------------------- menu
    auto *file = menuBar()->addMenu("&File");
    file->addAction("Settings…", this, &MainWindow::openSettings);
    file->addAction("Export report…", this, &MainWindow::exportReport);
    file->addSeparator();
    file->addAction("Quit", this, &QWidget::close);
    auto *run = menuBar()->addMenu("&Run");
    run->addAction(m_runAct); run->addAction(m_run5gAct); run->addAction(m_runLteAct); run->addAction(m_stopAct);
    auto *tools = menuBar()->addMenu("&Tools");
    tools->addAction("Message builder…", this, [this] { openBuilder(); });
    tools->addAction("Clear message flow and results", this, &MainWindow::clearAll);
    auto *help = menuBar()->addMenu("&Help");
    help->addAction("About", this, [this] {
        QMessageBox::about(this, "About", "<b>Open5GS Core Tester</b> 0.1<br>Graphical LTE / 5G procedure tester for Open5GS.<br>"
                                          "Simulates gNB, eNB and UEs over NGAP, S1AP, NAS and GTP-U.");
    });

    connect(m_ladder, &LadderView::selected, this, &MainWindow::showEntry);
    connect(m_testTree, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem *it) { showTestInfo(it); });
    connect(m_testTree, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem *it) {
        QString id = it->data(0, RoleTestId).toString();
        if (!id.isEmpty()) runTests({ id });
    });
    connect(m_catSearch, &QLineEdit::textChanged, this, [this] { filterCatalog(); });
    connect(m_catFilter, &QComboBox::currentIndexChanged, this, [this] { filterCatalog(); });
    connect(m_catalogTree, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem *it) {
        if (!it->parent()) return;
        int cov = it->data(0, RoleCoverage).toInt();
        QStringList tests = it->data(0, RoleTests).toStringList();
        if (cov == CatalogItem::Builder) openBuilder(it->data(0, RoleRat).toString(), it->text(0));
        else if (!tests.isEmpty()) runTests(tests);
    });
    buildTestTree();
    buildCatalogTree();
    showTestInfo(nullptr);
}

void MainWindow::buildTestTree()
{
    m_testTree->clear();
    m_testItems.clear();
    QMap<QString, QTreeWidgetItem *> rats, groups;
    for (const TestCase &t : m_tests) {
        if (!rats.contains(t.rat)) {
            auto *r = new QTreeWidgetItem(m_testTree, { t.rat == "5G" ? "5G (gNB + UE ↔ AMF / UPF)" : "LTE (eNB + UE ↔ MME / SGW-U)" });
            r->setFlags(r->flags() | Qt::ItemIsAutoTristate | Qt::ItemIsUserCheckable);
            r->setCheckState(0, Qt::Unchecked);
            QFont f = r->font(0); f.setBold(true); r->setFont(0, f);
            rats[t.rat] = r;
        }
        QString gk = t.rat + "/" + t.group;
        if (!groups.contains(gk)) {
            auto *g = new QTreeWidgetItem(rats[t.rat], { t.group });
            g->setFlags(g->flags() | Qt::ItemIsAutoTristate | Qt::ItemIsUserCheckable);
            g->setCheckState(0, Qt::Unchecked);
            groups[gk] = g;
        }
        auto *it = new QTreeWidgetItem(groups[gk], { t.title, QString() });
        it->setFlags(it->flags() | Qt::ItemIsUserCheckable);
        it->setCheckState(0, Qt::Unchecked);
        it->setData(0, RoleTestId, t.id);
        it->setIcon(0, dot(kIdle));
        it->setToolTip(0, t.description);
        m_testItems[t.id] = it;
    }
    m_testTree->expandAll();
}

void MainWindow::buildCatalogTree()
{
    m_catalogTree->clear();
    int total = 0, counts[4] = { 0, 0, 0, 0 };
    for (const CatalogGroup &g : m_catalog) {
        auto *gi = new QTreeWidgetItem(m_catalogTree, { QString("%1  (%2)").arg(g.title).arg(g.items.size()), g.spec });
        QFont f = gi->font(0); f.setBold(true); gi->setFont(0, f);
        gi->setData(0, RoleRat, g.category);
        gi->setToolTip(0, QString("%1\n%2\nOpen5GS: %3").arg(g.iface, g.spec, g.daemon));
        for (const CatalogItem &it : g.items) {
            auto *ii = new QTreeWidgetItem(gi, { it.name, coverageText(it.coverage) });
            static const QColor colors[] = { kPass, QColor("#64b5f6"), QColor("#ffb74d"), kIdle };
            ii->setIcon(0, dot(colors[it.coverage]));
            ii->setForeground(1, colors[it.coverage]);
            ii->setData(0, RoleCoverage, int(it.coverage));
            ii->setData(0, RoleTests, it.tests);
            ii->setData(0, RoleRat, g.category == "LTE" || g.id == "flow-lte" ? "LTE" : "5G");
            QString tip = QString("<b>%1</b><br>%2").arg(it.name.toHtmlEscaped(), it.messages.toHtmlEscaped());
            if (!it.description.isEmpty()) tip += "<br>" + it.description.toHtmlEscaped();
            if (!it.tests.isEmpty()) tip += "<br><i>Tests: " + it.tests.join(", ") + " (double-click to run)</i>";
            else if (it.coverage == CatalogItem::Builder) tip += "<br><i>Double-click to open the message builder</i>";
            ii->setToolTip(0, tip);
            ii->setToolTip(1, tip);
            ++total; ++counts[it.coverage];
        }
    }
    m_summary->setText(QString("%1 procedures: %2 automated, %3 through the message builder, %4 triggered indirectly, %5 not covered yet. "
                               "Double-click a procedure to run its tests or to open the builder.")
                           .arg(total).arg(counts[0]).arg(counts[1]).arg(counts[2]).arg(counts[3]));
}

void MainWindow::filterCatalog()
{
    QString q = m_catSearch->text().trimmed();
    int mode = m_catFilter->currentIndex();
    static const char *cats[] = { "", "LTE", "5G", "COMMON", "FLOW" };
    for (int g = 0; g < m_catalogTree->topLevelItemCount(); ++g) {
        QTreeWidgetItem *gi = m_catalogTree->topLevelItem(g);
        bool catOk = mode == 0 || mode > 4 || m_catalog[g].category == cats[mode];
        int visible = 0;
        for (int i = 0; i < gi->childCount(); ++i) {
            QTreeWidgetItem *ii = gi->child(i);
            const CatalogItem &it = m_catalog[g].items[i];
            bool ok = catOk && (q.isEmpty() || it.name.contains(q, Qt::CaseInsensitive) || it.messages.contains(q, Qt::CaseInsensitive));
            if (mode == 5) ok = ok && it.coverage == CatalogItem::Automated;
            if (mode == 6) ok = ok && it.coverage == CatalogItem::NotCovered;
            ii->setHidden(!ok);
            if (ok) ++visible;
        }
        gi->setHidden(visible == 0);
        gi->setExpanded(visible > 0 && (!q.isEmpty() || mode >= 5));
    }
}

void MainWindow::applyConfig()
{
    m_nr->disconnectCore();
    m_lte->disconnectCore();
    m_nr->resetState();
    m_lte->resetState();
    m_ueCombo->clear();
    int n = 0;
    for (const Subscriber &s : m_cfg.subscribers)
        if (s.enabled) m_ueCombo->addItem(QString("UE %1 - IMSI %2").arg(++n).arg(s.imsi));
    updateStatus();
}

void MainWindow::updateStatus()
{
    auto fmt = [](const QString &name, bool up, const QString &addr) {
        return QString("<span style='color:%1'>●</span> %2 %3 &nbsp;&nbsp;").arg(up ? "#66bb6a" : "#8b93a3", name, up ? "connected to " + addr : "not connected");
    };
    m_conn5g->setText(fmt("AMF", m_nr->isConnected(), QString("%1:%2").arg(m_cfg.amfAddr).arg(m_cfg.amfPort)));
    m_connLte->setText(fmt("MME", m_lte->isConnected(), QString("%1:%2").arg(m_cfg.mmeAddr).arg(m_cfg.mmePort)));
}

void MainWindow::setRunning(bool on)
{
    m_runAct->setEnabled(!on); m_run5gAct->setEnabled(!on); m_runLteAct->setEnabled(!on);
    m_stopAct->setEnabled(on);
    m_ueCombo->setEnabled(!on);
}

QStringList MainWindow::checkedTests() const
{
    QStringList ids;
    for (const TestCase &t : m_tests)
        if (m_testItems.value(t.id) && m_testItems[t.id]->checkState(0) == Qt::Checked) ids << t.id;
    return ids;
}

void MainWindow::runSelected()
{
    QStringList ids = checkedTests();
    if (ids.isEmpty() && m_testTree->currentItem()) {
        QString id = m_testTree->currentItem()->data(0, RoleTestId).toString();
        if (!id.isEmpty()) ids << id;
    }
    if (ids.isEmpty()) {
        statusBar()->showMessage("Tick one or more test cases first (or double-click a test).", 5000);
        return;
    }
    runTests(ids);
}

void MainWindow::runAll(const QString &rat)
{
    QStringList ids;
    for (const TestCase &t : m_tests)
        if (t.rat == rat && !t.id.endsWith(".paging") && t.id != "lte.bearer.dedicated") ids << t.id;
    runTests(ids);
}

void MainWindow::runTests(const QStringList &ids)
{
    if (m_runner->isRunning()) return;
    QList<TestCase> sel;
    for (const QString &id : ids)
        for (const TestCase &t : m_tests) if (t.id == id) sel << t;
    if (sel.isEmpty()) return;
    for (const TestCase &t : sel) { m_testItems[t.id]->setIcon(0, dot(kIdle)); m_testItems[t.id]->setText(1, "queued"); m_testItems[t.id]->setForeground(1, kIdle); }
    setRunning(true);
    m_center->setCurrentIndex(0);
    m_runner->run(sel, qMax(0, m_ueCombo->currentIndex()));
}

void MainWindow::onTestStarted(const QString &id)
{
    m_currentTest = id;
    m_testTraces[id].clear();
    QTreeWidgetItem *it = m_testItems.value(id);
    QString title = it ? it->text(0) : id;
    if (it) { it->setIcon(0, dot(kRun)); it->setText(1, "running"); it->setForeground(1, kRun); m_testTree->scrollToItem(it); }
    m_ladder->addBanner("▶  " + title, QColor("#5c6bc0"));
    onLog("test", "START " + title);
}

void MainWindow::onTestFinished(const TestResult &r)
{
    m_results.append(r);
    bool pass = r.status == TestResult::Pass;
    QString verdict = pass ? "PASS" : r.status == TestResult::Aborted ? "ABORTED" : "FAIL";
    QColor c = pass ? kPass : kFail;
    if (QTreeWidgetItem *it = m_testItems.value(r.id)) { it->setIcon(0, dot(c)); it->setText(1, verdict); it->setForeground(1, c); }
    QString detail = r.detail;
    if (!r.failedStep.isEmpty()) detail = QString("at step \"%1\": %2").arg(r.failedStep, r.detail);
    m_ladder->addBanner(QString("%1  %2  (%3 ms)%4").arg(pass ? "✔" : "✘", verdict).arg(r.durationMs).arg(detail.isEmpty() ? QString() : "  —  " + detail), c);
    int row = m_resultTable->rowCount();
    m_resultTable->insertRow(row);
    QStringList cols = { r.finished.toString("HH:mm:ss"), r.rat, r.title, QString::number(r.ue + 1), verdict, QString("%1 ms").arg(r.durationMs), detail };
    for (int i = 0; i < cols.size(); ++i) {
        auto *item = new QTableWidgetItem(cols[i]);
        if (i == 4) { item->setForeground(c); QFont f = item->font(); f.setBold(true); item->setFont(f); }
        item->setToolTip(cols[i]);
        m_resultTable->setItem(row, i, item);
    }
    m_resultTable->scrollToBottom();
    onLog(pass ? "pass" : "error", QString("%1 %2 (%3 ms) %4").arg(verdict, r.title).arg(r.durationMs).arg(detail));
    m_currentTest.clear();
    int p = 0, f = 0;
    for (const TestResult &x : m_results) (x.status == TestResult::Pass ? p : f)++;
    m_center->setTabText(1, QString("Results (%1 ✔ / %2 ✘)").arg(p).arg(f));
}

void MainWindow::onTrace(const TraceEntry &e)
{
    m_ladder->addMessage(e);
    if (!m_currentTest.isEmpty()) m_testTraces[m_currentTest].append(e);
    m_center->setTabText(0, QString("Message flow (%1)").arg(m_ladder->messageCount()));
}

void MainWindow::onLog(const QString &level, const QString &text)
{
    static const QMap<QString, QString> colors = { { "info", "#aab2c0" }, { "warn", "#ffb74d" }, { "error", "#ef5350" }, { "event", "#4db6ac" },
                                                   { "step", "#8b93a3" }, { "test", "#9fa8da" }, { "pass", "#66bb6a" } };
    m_log->appendHtml(QString("<span style='color:#6b7385'>%1</span> <span style='color:%2'>%3</span>")
                          .arg(QTime::currentTime().toString("HH:mm:ss.zzz"), colors.value(level, "#aab2c0"), text.toHtmlEscaped()));
}

void MainWindow::showEntry(int row)
{
    m_detailTree->clear();
    m_hex->clear();
    const TraceEntry *e = m_ladder->entry(row);
    if (!e) return;
    auto *head = new QTreeWidgetItem(m_detailTree, { "Summary", e->title });
    new QTreeWidgetItem(head, { "Time", e->time.toString("yyyy-MM-dd HH:mm:ss.zzz") });
    new QTreeWidgetItem(head, { "Direction", e->from + " → " + e->to });
    new QTreeWidgetItem(head, { "Protocol", e->protocol });
    if (!e->subtitle.isEmpty()) new QTreeWidgetItem(head, { "Carried in", e->subtitle });
    new QTreeWidgetItem(head, { "Length", QString("%1 bytes").arg(e->raw.size()) });
    if (e->detail.name == "Message") for (const Field &c : e->detail.children) addFields(m_detailTree->invisibleRootItem(), c);
    else addFields(m_detailTree->invisibleRootItem(), e->detail);
    m_detailTree->expandToDepth(1);
    m_hex->setPlainText(hexDump(e->raw));
}

void MainWindow::showTestInfo(QTreeWidgetItem *item)
{
    QString id = item ? item->data(0, RoleTestId).toString() : QString();
    for (const TestCase &t : m_tests)
        if (t.id == id) {
            TestContext ctx; ctx.nr = m_nr; ctx.lte = m_lte; ctx.cfg = &m_cfg; ctx.ue = 0;
            QString steps;
            int count = t.rat == "5G" ? m_nr->ueCount() : m_lte->ueCount();
            if (count > 0) for (const Step &s : t.build(ctx)) if (s.label != "Settle") steps += "<li>" + s.label.toHtmlEscaped() + "</li>";
            m_testInfo->setHtml(QString("<b>%1</b> <span style='color:#8b93a3'>(%2)</span><p>%3</p><b>Steps</b> "
                                        "<span style='color:#8b93a3'>(preconditions are skipped when already satisfied)</span><ol>%4</ol>")
                                    .arg(t.title.toHtmlEscaped(), t.id, t.description.toHtmlEscaped(), steps));
            return;
        }
    m_testInfo->setHtml("<span style='color:#8b93a3'>Select a test case to see its description. Double-click runs it; "
                        "tick several and press <b>Run selected</b> (F5) to run a campaign.</span>");
}

void MainWindow::refreshUeTable()
{
    if (m_center->currentIndex() != 2) return;
    QList<QStringList> rows;
    for (int i = 0; i < m_nr->ueCount(); ++i) {
        const Ue5g &u = m_nr->ue(i);
        QStringList s;
        for (const Session5g &x : u.sessions)
            s << QString("PSI %1: %2%3").arg(x.psi).arg(x.active ? bytes::ipv4ToString(x.ueIp) : "pending", x.n3Up ? QString(" (N3 TEID 0x%1)").arg(x.upfTeid, 0, 16) : " (no N3)");
        rows << QStringList{ QString::number(i + 1), u.sub.imsi, "5G",
                             u.mm == Ue5g::Registered ? "RM-REGISTERED" : u.mm == Ue5g::Registering ? "registering" : "RM-DEREGISTERED",
                             u.connected ? "CM-CONNECTED" : "CM-IDLE", u.guti.isEmpty() ? "-" : "5G-GUTI " + bytes::toHex(u.guti), s.join("; ") };
    }
    for (int i = 0; i < m_lte->ueCount(); ++i) {
        const UeLte &u = m_lte->ue(i);
        QStringList s;
        for (const BearerLte &x : u.bearers)
            s << QString("EBI %1 %2: %3%4").arg(x.ebi).arg(x.isDefault ? x.apn : "dedicated", bytes::ipv4ToString(x.ueIp), x.s1uUp ? QString(" (S1-U TEID 0x%1)").arg(x.sgwTeid, 0, 16) : " (no S1-U)");
        rows << QStringList{ QString::number(i + 1), u.sub.imsi, "LTE",
                             u.emm == UeLte::Registered ? "EMM-REGISTERED" : u.emm == UeLte::Attaching ? "attaching" : "EMM-DEREGISTERED",
                             u.connected ? "ECM-CONNECTED" : "ECM-IDLE", u.guti.isEmpty() ? "-" : "GUTI " + bytes::toHex(u.guti), s.join("; ") };
    }
    m_ueTable->setRowCount(rows.size());
    for (int r = 0; r < rows.size(); ++r)
        for (int c = 0; c < rows[r].size(); ++c) {
            QTableWidgetItem *it = m_ueTable->item(r, c);
            if (!it) { it = new QTableWidgetItem; m_ueTable->setItem(r, c, it); }
            if (it->text() != rows[r][c]) it->setText(rows[r][c]);
            if (c == 3) it->setForeground(rows[r][c].endsWith("-REGISTERED") && !rows[r][c].contains("DEREG") ? kPass : kIdle);
        }
}

void MainWindow::selectMessage(int fromEnd)
{
    for (int r = m_ladder->rowCount() - 1; r >= 0; --r)
        if (m_ladder->entry(r) && fromEnd-- <= 0) { m_ladder->selectRow(r); return; }
}

void MainWindow::selectTab(int index) { m_center->setCurrentIndex(index); refreshUeTable(); }

void MainWindow::openSettings()
{
    if (m_runner->isRunning()) { statusBar()->showMessage("Stop the running tests before changing the settings.", 5000); return; }
    ConfigDialog d(m_cfg, this);
    if (d.exec() != QDialog::Accepted) return;
    m_cfg = d.config();
    m_cfg.save(CoreConfig::defaultPath());
    applyConfig();
    onLog("info", "Settings saved to " + CoreConfig::defaultPath() + "; simulator state was reset.");
}

void MainWindow::openBuilder(const QString &rat, const QString &hint)
{
    if (!m_builder) m_builder = new MessageBuilderDialog(m_nr, m_lte, this);
    if (!rat.isEmpty()) m_builder->preset(rat, hint);
    m_builder->show();
    m_builder->raise();
}

void MainWindow::clearAll()
{
    m_ladder->clear();
    m_resultTable->setRowCount(0);
    m_results.clear();
    m_testTraces.clear();
    m_log->clear();
    m_center->setTabText(0, "Message flow");
    m_center->setTabText(1, "Results");
    for (QTreeWidgetItem *it : std::as_const(m_testItems)) { it->setIcon(0, dot(kIdle)); it->setText(1, QString()); }
}

void MainWindow::exportReport()
{
    if (m_results.isEmpty()) { statusBar()->showMessage("Nothing to export yet: run some tests first.", 5000); return; }
    QString path = QFileDialog::getSaveFileName(this, "Export report", QString("core-test-report-%1.html").arg(QDateTime::currentDateTime().toString("yyyyMMdd-HHmm")),
                                                "HTML report (*.html);;CSV (*.csv)");
    if (path.isEmpty()) return;
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly)) { QMessageBox::warning(this, "Export", "Cannot write " + path); return; }
    QTextStream o(&f);
    if (path.endsWith(".csv")) {
        o << "time,rat,test,ue,result,duration_ms,detail\n";
        for (const TestResult &r : m_results)
            o << r.finished.toString(Qt::ISODate) << ',' << r.rat << ",\"" << r.title << "\"," << r.ue + 1 << ','
              << (r.status == TestResult::Pass ? "PASS" : "FAIL") << ',' << r.durationMs << ",\"" << QString(r.detail).replace('"', '\'') << "\"\n";
        return;
    }
    int pass = 0;
    for (const TestResult &r : m_results) if (r.status == TestResult::Pass) ++pass;
    o << "<!doctype html><html><head><meta charset='utf-8'><title>Core test report</title><style>"
         "body{font-family:system-ui,sans-serif;margin:32px;color:#1c2330}table{border-collapse:collapse;width:100%;margin:12px 0 28px}"
         "th,td{border:1px solid #d5dae3;padding:6px 10px;text-align:left;font-size:14px}th{background:#eef1f6}"
         ".pass{color:#2e7d32;font-weight:600}.fail{color:#c62828;font-weight:600}h2{margin-top:32px}code{font-size:12px;color:#55607a}"
         "</style></head><body>";
    o << "<h1>Open5GS core test report</h1><p>" << QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm") << " &middot; PLMN " << m_cfg.mcc << "/" << m_cfg.mnc
      << " &middot; AMF " << m_cfg.amfAddr << " &middot; MME " << m_cfg.mmeAddr << "</p>";
    o << "<p><b>" << pass << "</b> passed, <b>" << m_results.size() - pass << "</b> failed, " << m_results.size() << " executed.</p>";
    o << "<table><tr><th>Time</th><th>RAT</th><th>Test case</th><th>UE</th><th>Result</th><th>Duration</th><th>Details</th></tr>";
    for (const TestResult &r : m_results) {
        bool ok = r.status == TestResult::Pass;
        o << "<tr><td>" << r.finished.toString("HH:mm:ss") << "</td><td>" << r.rat << "</td><td>" << r.title.toHtmlEscaped() << "</td><td>" << r.ue + 1
          << "</td><td class='" << (ok ? "pass'>PASS" : "fail'>FAIL") << "</td><td>" << r.durationMs << " ms</td><td>"
          << (r.failedStep.isEmpty() ? QString() : "Step \"" + r.failedStep.toHtmlEscaped() + "\": ") << r.detail.toHtmlEscaped() << "</td></tr>";
    }
    o << "</table>";
    for (const TestResult &r : m_results) {
        const QList<TraceEntry> tr = m_testTraces.value(r.id);
        if (tr.isEmpty()) continue;
        o << "<h2>" << r.title.toHtmlEscaped() << "</h2><table><tr><th>Time</th><th>From</th><th>To</th><th>Message</th><th>Carried in</th><th>Bytes</th></tr>";
        for (const TraceEntry &e : tr)
            o << "<tr><td>" << e.time.toString("HH:mm:ss.zzz") << "</td><td>" << e.from << "</td><td>" << e.to << "</td><td>" << e.title.toHtmlEscaped()
              << "</td><td>" << e.subtitle.toHtmlEscaped() << "</td><td><code>" << bytes::toHex(e.raw) << "</code></td></tr>";
        o << "</table>";
    }
    o << "</body></html>";
    statusBar()->showMessage("Report written to " + path, 6000);
}

void MainWindow::closeEvent(QCloseEvent *e)
{
    m_runner->stop();
    m_nr->disconnectCore();
    m_lte->disconnectCore();
    e->accept();
}
