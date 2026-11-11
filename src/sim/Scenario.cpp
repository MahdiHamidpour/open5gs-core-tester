#include "Scenario.h"

TestRunner::TestRunner(Sim5G *nr, SimLte *lte, CoreConfig *cfg, QObject *parent) : QObject(parent)
{
    m_ctx.nr = nr; m_ctx.lte = lte; m_ctx.cfg = cfg;
    m_timer.setSingleShot(true);
    connect(&m_timer, &QTimer::timeout, this, [this] {
        if (!m_inTest || m_step < 0 || m_step >= m_steps.size()) return;
        const Step &s = m_steps[m_step];
        if (s.waitFor.isEmpty()) advance();     // fixed delay elapsed
        else finish(TestResult::Fail, QString("timeout waiting for %1").arg(s.waitFor.join(" or ")));
    });
    connect(nr, &SimBase::event, this, [this](const QString &n, int ue, const QString &i) { if (m_current.rat == "5G") onEvent(n, ue, i); });
    connect(lte, &SimBase::event, this, [this](const QString &n, int ue, const QString &i) { if (m_current.rat == "LTE") onEvent(n, ue, i); });
}

void TestRunner::run(const QList<TestCase> &tests, int ue)
{
    if (m_running) return;
    m_queue = tests;
    m_ctx.ue = ue;
    m_running = true;
    m_passed = m_failed = 0;
    startNext();
}

void TestRunner::stop()
{
    if (!m_running) return;
    m_queue.clear();
    if (m_inTest) finish(TestResult::Aborted, "stopped by user");
    else { m_running = false; emit allFinished(m_passed, m_failed); }
}

void TestRunner::startNext()
{
    if (m_queue.isEmpty()) {
        m_running = false;
        emit allFinished(m_passed, m_failed);
        return;
    }
    m_current = m_queue.takeFirst();
    int count = m_current.rat == "5G" ? m_ctx.nr->ueCount() : m_ctx.lte->ueCount();
    m_inTest = true;
    m_step = -1;
    m_lastInfo.clear();
    m_clock.start();
    emit testStarted(m_current.id);
    if (m_ctx.ue >= count) {
        m_steps.clear();
        finish(TestResult::Fail, "no enabled subscriber configured for this UE index");
        return;
    }
    m_steps = m_current.build(m_ctx);
    advance();
}

void TestRunner::advance()
{
    m_timer.stop();
    for (;;) {
        ++m_step;
        if (m_step >= m_steps.size()) { finish(TestResult::Pass, m_lastInfo); return; }
        if (m_steps[m_step].skipIf && m_steps[m_step].skipIf()) continue;
        break;
    }
    enterStep();
}

void TestRunner::enterStep()
{
    const Step &s = m_steps[m_step];
    emit stepStarted(m_current.id, s.label);
    int timeout = s.timeoutMs > 0 ? s.timeoutMs : (s.waitFor.isEmpty() ? 1 : m_ctx.cfg->timeoutMs);
    m_timer.start(timeout);
    if (s.action) {
        quint64 gen = ++m_generation;
        int step = m_step;
        // Run the action from the event loop so that simulator handlers are never re-entered.
        QTimer::singleShot(0, this, [this, gen, step] {
            if (gen != m_generation || !m_inTest || step != m_step) return;
            m_steps[step].action();
        });
    }
}

void TestRunner::onEvent(const QString &name, int ue, const QString &info)
{
    if (!m_inTest || m_step < 0 || m_step >= m_steps.size()) return;
    const Step &s = m_steps[m_step];
    bool ueMatch = s.anyUe || ue < 0 || ue == m_ctx.ue;
    if (ueMatch && s.waitFor.contains(name)) {
        if (!info.isEmpty()) m_lastInfo = info;
        advance();
        return;
    }
    if (name.startsWith("fail:") && !m_current.tolerated.contains(name))
        finish(TestResult::Fail, QString("%1%2").arg(name.mid(5), info.isEmpty() ? QString() : " - " + info));
}

void TestRunner::finish(TestResult::Status st, const QString &detail)
{
    m_timer.stop();
    ++m_generation;
    TestResult r;
    r.id = m_current.id; r.title = m_current.title; r.rat = m_current.rat;
    r.status = st; r.detail = detail; r.ue = m_ctx.ue;
    r.durationMs = m_clock.elapsed();
    r.finished = QDateTime::currentDateTime();
    if (st != TestResult::Pass && m_step >= 0 && m_step < m_steps.size()) r.failedStep = m_steps[m_step].label;
    if (st == TestResult::Pass) ++m_passed; else ++m_failed;
    m_inTest = false;
    m_steps.clear();
    emit testFinished(r);
    QTimer::singleShot(150, this, [this] { if (m_running && !m_inTest) startNext(); });
}
