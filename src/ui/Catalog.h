// Procedure catalogue (about 400 LTE / 5G procedures) and its mapping to test coverage.
#pragma once
#include <QString>
#include <QStringList>
#include <QList>

struct CatalogItem {
    QString name, messages, description;
    enum Coverage { Automated, Builder, Indirect, NotCovered } coverage = NotCovered;
    QStringList tests;                 // test case ids that exercise the procedure
};
struct CatalogGroup {
    QString id, category, title, iface, spec, daemon;
    QList<CatalogItem> items;
};

QList<CatalogGroup> loadCatalog();
QString coverageText(CatalogItem::Coverage c);
