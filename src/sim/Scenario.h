// Test cases are sequences of steps: run an action, then wait for a simulator event.
#pragma once
#include <QObject>
#include <QTimer>
#include <QElapsedTimer>
#include <functional>
#include "Sim5G.h"
#include "SimLte.h"

struct Step {
    QString label;
    std::function<void()> action;          // may be empty
    QStringList waitFor;                   // any of these events completes the step; empty = fixed delay
    int timeoutMs = 0;                     // 0 = default timeout from the configuration
    std::function<bool()> skipIf;          // evaluated when the step is reached
    bool anyUe = false;                    // accept the event from any UE
};

struct TestContext {
    Sim5G *nr = nullptr;
    SimLte *lte = nullptr;
    CoreConfig *cfg = nullptr;
    int ue = 0;
};

struct TestCase {
    QString id;
    QString rat;                           // "5G" or "LTE"
    QString group;
    QString title;
    QString description;
    QStringList tolerated;                 // failure events that are expected by this test
    std::function<QList<Step>(TestContext &)> build;
};

struct TestResult {
    enum Status { Pass, Fail, Aborted };
    QString id, title, rat;
    Status status = Pass;
    QString detail;
    QString failedStep;
    qint64 durationMs = 0;
    int ue = 0;
    QDateTime finished;
};
Q_DECLARE_METATYPE(TestResult)

QList<TestCase> allTestCases();

class TestRunner : public QObject {
    Q_OBJECT
public:
    TestRunner(Sim5G *nr, SimLte *lte, CoreConfig *cfg, QObject *parent = nullptr);
    void run(const QList<TestCase> &tests, int ue);
    void stop();
    bool isRunning() const { return m_running; }
signals:
    void testStarted(const QString &id);
    void stepStarted(const QString &id, const QString &label);
    void testFinished(const TestResult &r);
    void allFinished(int passed, int failed);
private:
    void startNext();
    void enterStep();
    void advance();
    void finish(TestResult::Status st, const QString &detail);
    void onEvent(const QString &name, int ue, const QString &info);

    TestContext m_ctx;
    QList<TestCase> m_queue;
    TestCase m_current;
    QList<Step> m_steps;
    int m_step = -1;
    bool m_running = false;
    bool m_inTest = false;
    QString m_lastInfo;
    QTimer m_timer;
    QElapsedTimer m_clock;
    int m_passed = 0, m_failed = 0;
    quint64 m_generation = 0;
};
