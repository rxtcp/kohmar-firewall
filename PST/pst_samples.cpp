/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_samples.h"

#include <QFile>
#include <QLockFile>
#include <QSaveFile>
#include <QUuid>
#include <algorithm>
#include <fstream>
#include <iterator>
#include <limits>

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

int Samples::loadFromFile(const char *filename, QString *feedbackEpoch,
                          unsigned char firstSymbol, unsigned char lastSymbol) {
  std::ifstream file(filename);
  if (!file)
    return -1;

  std::vector<std::string> loaded;
  QString epoch;
  std::string token;
  while (file >> token) {
    if (loaded.empty() && epoch.isEmpty() && token == "#feedback-epoch") {
      if (!(file >> token))
        return -1;
      const auto identifier = QUuid(QString::fromStdString(token));
      if (identifier.isNull())
        return -1;
      epoch = identifier.toString(QUuid::WithoutBraces);
      continue;
    }
    if (token.size() > size_t(std::numeric_limits<int>::max()) ||
        std::any_of(token.begin(), token.end(), [&](unsigned char symbol) {
          return symbol < firstSymbol || symbol > lastSymbol;
        }))
      return -1;
    loaded.push_back(std::move(token));
  }
  if (file.bad() || !file.eof() || loaded.size() > size_t(std::numeric_limits<int>::max()) - samples.size())
    return -1;
  const int count = loaded.size();
  samples.insert(samples.end(), std::make_move_iterator(loaded.begin()), std::make_move_iterator(loaded.end()));
  if (feedbackEpoch)
    *feedbackEpoch = std::move(epoch);
  return count;
}

const char *Samples::getSample(int index) const { return samples[index].c_str(); }

bool Samples::save(const QString &path, const QList<QByteArray> &lines, bool append, QString &error,
                   const QString &feedbackEpoch) {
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
  if (!append && !feedbackEpoch.isEmpty()) {
    const auto header = "#feedback-epoch " + feedbackEpoch.toLatin1() + '\n';
    if (file.write(header) != header.size()) {
      error = file.errorString();
      return false;
    }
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
