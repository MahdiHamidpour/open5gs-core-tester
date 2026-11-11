#include <QApplication>
#include <QCommandLineParser>
#include <QFile>
#include <QStyleFactory>
#include <QTimer>
#include "ui/MainWindow.h"

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QApplication::setApplicationName("open5gs-core-tester");
    QApplication::setOrganizationName("coretester");
    QApplication::setStyle(QStyleFactory::create("Fusion"));
    qRegisterMetaType<TraceEntry>();
    qRegisterMetaType<TestResult>();

    QFile qss(":/style.qss");
    if (qss.open(QIODevice::ReadOnly)) app.setStyleSheet(QString::fromUtf8(qss.readAll()));

    QCommandLineParser p;
    p.setApplicationDescription("Open5GS Core Tester - graphical LTE / 5G procedure tester");
    p.addHelpOption();
    p.addOptions({ { "config", "Load this configuration file instead of the saved one.", "file" },
                   { "run", "Comma separated test ids to run at start-up.", "ids" },
                   { "screenshot", "Save a screenshot after --delay ms and exit (used for the documentation).", "png" },
                   { "tab", "Centre tab to show (0 flow, 1 results, 2 UE state).", "n", "0" },
                   { "delay", "Delay for --screenshot in ms.", "ms", "4000" } });
    p.process(app);

    MainWindow w;
    if (p.isSet("config") && w.config().load(p.value("config"))) w.applyConfig();
    w.show();
    if (p.isSet("run")) QTimer::singleShot(300, &w, [&] { w.runTests(p.value("run").split(',')); });
    if (p.isSet("screenshot"))
        QTimer::singleShot(p.value("delay").toInt(), &w, [&] {
            w.selectTab(p.value("tab").toInt());
            w.selectMessage(3);
            QTimer::singleShot(900, &w, [&] { w.grab().save(p.value("screenshot")); app.quit(); });
        });
    return app.exec();
}
