// Headless runner: executes test cases from the command line (useful for CI and for the bundled mock core).
#include <QCoreApplication>
#include <QCommandLineParser>
#include <QTextStream>
#include "sim/Scenario.h"

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName("coretester-cli");
    qRegisterMetaType<TraceEntry>();
    qRegisterMetaType<TestResult>();
    QCommandLineParser p;
    p.setApplicationDescription("Open5GS core tester - headless test runner");
    p.addHelpOption();
    p.addOptions({ { "config", "Configuration file (JSON).", "file" },
                   { "list", "List the available test cases." },
                   { "rat", "Run every test of this RAT (5G or LTE).", "rat" },
                   { "ue", "Index of the subscriber to use (default 0).", "n", "0" },
                   { "trace", "Print every message." } });
    p.addPositionalArgument("tests", "Test case ids to run.");
    p.process(app);
    QTextStream out(stdout);

    CoreConfig cfg;
    if (p.isSet("config") && !cfg.load(p.value("config"))) { out << "cannot read " << p.value("config") << "\n"; return 2; }
    QList<TestCase> all = allTestCases();
    if (p.isSet("list")) {
        for (const TestCase &t : all) out << t.id.leftJustified(24) << t.rat.leftJustified(5) << t.title << "\n";
        return 0;
    }
    QList<TestCase> sel;
    for (const TestCase &t : all)
        if (p.positionalArguments().contains(t.id) || (p.isSet("rat") && t.rat == p.value("rat"))) sel << t;
    if (sel.isEmpty()) { out << "no test selected (use --list)\n"; return 2; }

    Sim5G nr(&cfg);
    SimLte lte(&cfg);
    TestRunner runner(&nr, &lte, &cfg);
    bool trace = p.isSet("trace");
    auto onTrace = [&](const TraceEntry &e) {
        if (trace) out << "    " << e.from.leftJustified(6) << "-> " << e.to.leftJustified(6) << e.title
                       << (e.subtitle.isEmpty() ? QString() : "  [" + e.subtitle + "]") << "\n" << Qt::flush;
    };
    QObject::connect(&nr, &SimBase::trace, onTrace);
    QObject::connect(&lte, &SimBase::trace, onTrace);
    auto onLog = [&](const QString &lvl, const QString &t) { if (trace || lvl != "info") out << "    [" << lvl << "] " << t << "\n" << Qt::flush; };
    QObject::connect(&nr, &SimBase::log, onLog);
    QObject::connect(&lte, &SimBase::log, onLog);
    QObject::connect(&runner, &TestRunner::testStarted, [&](const QString &id) { if (trace) out << "== " << id << "\n" << Qt::flush; });
    QObject::connect(&runner, &TestRunner::stepStarted, [&](const QString &, const QString &l) { if (trace) out << "  * " << l << "\n" << Qt::flush; });
    QObject::connect(&runner, &TestRunner::testFinished, [&](const TestResult &r) {
        out << (r.status == TestResult::Pass ? "PASS  " : "FAIL  ") << r.id.leftJustified(24) << QString::number(r.durationMs).rightJustified(6)
            << " ms  " << (r.failedStep.isEmpty() ? QString() : "[" + r.failedStep + "] ") << r.detail << "\n" << Qt::flush;
    });
    int failed = 0;
    QObject::connect(&runner, &TestRunner::allFinished, [&](int pass, int fail) {
        out << "\n" << pass << " passed, " << fail << " failed\n" << Qt::flush;
        failed = fail;
        app.quit();
    });
    runner.run(sel, p.value("ue").toInt());
    app.exec();
    return failed ? 1 : 0;
}
