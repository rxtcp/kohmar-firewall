/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_samples.h"

#include <QFile>
#include <QLockFile>
#include <QSaveFile>
#include <fstream>

void Samples::add(const char *smp) { samples.emplace_back(smp); }

BYTE Samples::getElem(int sampleIndex, int index) const {
  if (index < 0 || index >= sizeSample(sampleIndex))
    return BYTE(-1);
  return samples[sampleIndex][index];
}

int Samples::sizeSample(int sampleIndex) const {
  return sampleIndex >= 0 && sampleIndex < numOfSamples() ? static_cast<int>(samples[sampleIndex].size()) : -1;
}

int Samples::numOfSamples() const { return samples.size(); }

int Samples::sizeAll() const {
  int res = 0;
  for (const auto &sample : samples)
    res += sample.size();
  return res;
}

int Samples::loadFromFile(const char *filename) {
  std::ifstream file(filename);
  if (!file)
    return -1;

  int count = 0;
  std::string token;
  while (file >> token) {
    add(token.c_str());
    ++count;
  }
  return count;
}

const char *Samples::getSample(int index) const { return samples[index].c_str(); }

bool Samples::save(const QString &path, const QList<QByteArray> &lines, bool append, QString &error) {
  QLockFile lock(path + ".lock");
  if (!lock.tryLock(0)) {
    error = "Cannot lock " + path;
    return false;
  }
  QSaveFile file(path);
  if (!file.open(QIODevice::WriteOnly)) {
    error = file.errorString();
    return false;
  }
  QFile previous(path);
  if (append && previous.exists()) {
    if (!previous.open(QIODevice::ReadOnly)) {
      error = previous.errorString();
      return false;
    }
    QByteArray bytes;
    char last = '\n';
    while (!(bytes = previous.read(65536)).isEmpty()) {
      if (file.write(bytes) != bytes.size()) {
        error = file.errorString();
        return false;
      }
      last = bytes.back();
    }
    if (previous.error() != QFileDevice::NoError) {
      error = previous.errorString();
      return false;
    }
    if (last != '\n' && file.write("\n", 1) != 1) {
      error = file.errorString();
      return false;
    }
  }
  for (const auto &line : lines) {
    if (file.write(line) != line.size() || file.write("\n", 1) != 1) {
      error = file.errorString();
      return false;
    }
  }
  if (!file.commit()) {
    error = file.errorString();
    return false;
  }
  return true;
}
