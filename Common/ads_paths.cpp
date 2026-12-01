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
QString dataDirectory;
}

bool AdsPaths::initialize(QString &error) {
  // Keep the established workflow for editable source trees and custom working directories.
  if (QFileInfo::exists("ads.settings") || QFileInfo::exists("readerd.conf"))
    return true;

  const QDir binary(QCoreApplication::applicationDirPath());
  QDir defaults(binary.filePath("ads-data"));
  if (!defaults.exists())
    defaults = QDir(binary.filePath(QStringLiteral(ADS_INSTALLED_DATA)));
  if (!defaults.exists()) {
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
  const QStringList assets{"ads.settings", "readerd.conf", "db_firewall.sqlite", "flow.samples",
                           "http.samples", "https.samples", "ftp.samples", "ssh.samples",
                           "telnet.samples", "common.samples"};
  for (const auto &name : assets) {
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

QString AdsPaths::file(const QString &name) {
  return dataDirectory.isEmpty() ? name : QDir(dataDirectory).filePath(name);
}

QString AdsPaths::database() {
  const QString local = file("db_firewall.sqlite");
  if (!dataDirectory.isEmpty())
    return local;
  const QString legacy = "../Common/db_firewall.sqlite";
  return QFileInfo::exists(legacy) || !QFileInfo::exists(local) ? legacy : local;
}
