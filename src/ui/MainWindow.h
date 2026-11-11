#pragma once
#include <QMainWindow>
#include <QMap>
#include "sim/Scenario.h"
#include "Catalog.h"

class LadderView; class QTreeWidget; class QTreeWidgetItem; class QPlainTextEdit; class QTableWidget;
class QLabel; class QComboBox; class QLineEdit; class QTextBrowser; class QTabWidget; class QAction;
class MessageBuilderDialog;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    void runTests(const QStringList &ids);
    void selectTab(int index);
    void selectMessage(int fromEnd);
    CoreConfig &config() { return m_cfg; }
    void applyConfig();
protected:
    void closeEvent(QCloseEvent *) override;
private:
    void buildUi();
    void buildTestTree();
    void buildCatalogTree();
    void filterCatalog();
    void onTrace(const TraceEntry &e);
    void onLog(const QString &level, const QString &text);
    void onTestStarted(const QString &id);
    void onTestFinished(const TestResult &r);
    void showEntry(int row);
    void showTestInfo(QTreeWidgetItem *item);
    void runSelected();
    void runAll(const QString &rat);
    void openSettings();
    void openBuilder(const QString &rat = QString(), const QString &hint = QString());
    void exportReport();
    void clearAll();
    void refreshUeTable();
    void updateStatus();
    QStringList checkedTests() const;
    void setRunning(bool on);

    CoreConfig m_cfg;
    Sim5G *m_nr; SimLte *m_lte; TestRunner *m_runner;
    QList<TestCase> m_tests;
    QList<CatalogGroup> m_catalog;
    QList<TestResult> m_results;
    QMap<QString, QTreeWidgetItem *> m_testItems;
    QMap<QString, QList<TraceEntry>> m_testTraces;
    QString m_currentTest;

    LadderView *m_ladder;
    QTreeWidget *m_testTree, *m_catalogTree, *m_detailTree;
    QPlainTextEdit *m_hex, *m_log;
    QTableWidget *m_resultTable, *m_ueTable;
    QTextBrowser *m_testInfo;
    QLabel *m_conn5g, *m_connLte, *m_progress, *m_summary;
    QComboBox *m_ueCombo, *m_catFilter;
    QLineEdit *m_catSearch;
    QTabWidget *m_center;
    QAction *m_runAct, *m_stopAct, *m_run5gAct, *m_runLteAct;
    MessageBuilderDialog *m_builder = nullptr;
};
