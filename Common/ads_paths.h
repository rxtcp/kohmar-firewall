#ifndef ADS_PATHS_H
#define ADS_PATHS_H

#include <QString>

namespace AdsPaths {
bool initialize(QString &error);
QString file(const QString &name);
QString database();
QString defaultDatabase();
void setDatabase(const QString &path);
}

#endif
