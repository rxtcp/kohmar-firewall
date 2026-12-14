#include "ads_paths.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QStandardPaths>

#ifndef ADS_INSTALLED_DATA
#define ADS_INSTALLED_DATA "../share/kohmar-firewall"
#endif

namespace {
const auto databaseName = QStringLiteral("db_firewall.sqlite");
}

AdsPaths::AdsPaths()
    : workingDirectory(QDir::currentPath()),
      workingOverride(workingDirectory.exists("ads.settings") || workingDirectory.exists("readerd.conf")) {}

AdsPaths::AdsPaths(const QDir &profile) : workingOverride(false), dataDirectory(profile.absolutePath()) {}

bool AdsPaths::initialize(QString &error) {
  const QDir binary(QCoreApplication::applicationDirPath());
  QDir defaults(binary.filePath("ads-data"));
  if (!defaults.exists())
    defaults = QDir(binary.filePath(QStringLiteral(ADS_INSTALLED_DATA)));
  if (!defaults.exists()) {
    if (workingDirectory.exists("ads.settings") && workingDirectory.exists("readerd.conf"))
      return true;
    error = "Cannot find the ADS runtime data directory";
    return false;
  }

  QDir state(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation));
  if (state.path() == "." || !QDir().mkpath(state.absolutePath())) {
    error = "Cannot create the ADS data directory " + state.absolutePath();
    return false;
  }
  QLockFile lock(state.filePath(".initialize.lock"));
  if (!lock.tryLock(5000)) {
    error = "Cannot lock the ADS data directory " + state.absolutePath();
    return false;
  }
  const QStringList assets{"ads.settings",   "readerd.conf",  databaseName,  "flow.samples",
                           "http.samples",   "https.samples", "ftp.samples", "ssh.samples",
                           "telnet.samples", "common.samples"};
  for (const auto &name : assets) {
    if (workingOverride &&
        (name == databaseName ? !workingDatabase().isEmpty() : workingDirectory.exists(name)))
      continue;
    const auto target = state.filePath(name);
    if (QFileInfo::exists(target))
      continue;
    QFile source(defaults.filePath(name));
    if (!source.copy(target)) {
      error = "Cannot initialize " + target + ": " + source.errorString();
      return false;
    }
    if (!QFile::setPermissions(target, QFileDevice::ReadOwner | QFileDevice::WriteOwner)) {
      error = "Cannot set permissions on " + target;
      return false;
    }
  }
  dataDirectory = state.absolutePath();
  return true;
}

QString AdsPaths::file(const QString &name) const {
  if (workingOverride) {
    if (workingDirectory.exists(name))
      return workingDirectory.filePath(name);
    if (name.endsWith(".feedback") && workingDirectory.exists(name.left(name.lastIndexOf('.')) + ".samples"))
      return workingDirectory.filePath(name);
  }
  return dataDirectory.isEmpty() ? workingDirectory.filePath(name) : QDir(dataDirectory).filePath(name);
}

QString AdsPaths::workingDatabase() const {
  for (const auto &candidate : {databaseName, QStringLiteral("../Common/db_firewall.sqlite")}) {
    if (workingDirectory.exists(candidate))
      return workingDirectory.filePath(candidate);
  }
  const auto sourceTemplate = QStringLiteral("assets/db_firewall.sqlite");
  if (workingOverride && workingDirectory.exists(sourceTemplate))
    return workingDirectory.filePath(sourceTemplate);
  return {};
}

QString AdsPaths::database() const {
  if (!dataDirectory.isEmpty())
    return defaultDatabase();

  // Library callers without an initialized data directory use their local database.
  const auto local = workingDatabase();
  return local.isEmpty() ? workingDirectory.filePath(databaseName) : local;
}

QString AdsPaths::defaultDatabase() const {
  if (workingOverride) {
    const auto local = workingDatabase();
    if (!local.isEmpty())
      return local;
  }
  return QDir(dataDirectory.isEmpty() ? QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)
                                      : dataDirectory)
      .filePath(databaseName);
}
