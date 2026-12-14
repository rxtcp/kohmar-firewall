#ifndef ADS_PATHS_H
#define ADS_PATHS_H

#include <QDir>

class AdsPaths {
public:
  AdsPaths();
  explicit AdsPaths(const QDir &profile);
  bool initialize(QString &error);
  QString file(const QString &name) const;
  QString database() const;
  QString defaultDatabase() const;

private:
  QString workingDatabase() const;

  QDir workingDirectory;
  bool workingOverride;
  QString dataDirectory;
};

#endif
