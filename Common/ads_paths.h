#ifndef ADS_PATHS_H
#define ADS_PATHS_H

#include <QDir>

class AdsPaths {
public:
  AdsPaths();
  bool initialize(QString &error);
  QString file(const QString &name) const;
  QString database() const;
  QString defaultDatabase() const;

private:
  QDir workingDirectory;
  bool workingOverride;
  QString dataDirectory;
};

#endif
