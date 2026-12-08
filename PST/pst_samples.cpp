/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_samples.h"

#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QSaveFile>
#include <QUuid>
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <utility>

namespace {
constexpr auto maximumFileBytes = 8 * 1024 * 1024;
constexpr std::size_t maximumRecords = 65536;
constexpr std::size_t maximumStates = 1024 * 1024;
} // namespace

void Samples::add(std::string_view sequence) { samples.emplace_back(sequence); }

std::optional<std::uint8_t> Samples::getElem(std::size_t sampleIndex, std::size_t index) const {
  const auto sample = getSample(sampleIndex);
  if (!sample || index >= sample->size())
    return std::nullopt;
  return static_cast<std::uint8_t>((*sample)[index]);
}

std::size_t Samples::numOfSamples() const { return samples.size(); }

std::size_t Samples::sizeAll() const {
  std::size_t res = 0;
  for (const auto &sample : samples)
    res += sample.size();
  return res;
}

int Samples::loadFromFile(const char *filename, QString *feedbackEpoch, unsigned char firstSymbol,
                          unsigned char lastSymbol, QString *error) {
  const auto fail = [&](const char *reason) {
    if (error)
      *error = QString("%1. %2").arg(QFile::decodeName(filename), QString::fromLatin1(reason));
    return -1;
  };
  if (error)
    error->clear();
  if (!QFileInfo(QFile::decodeName(filename)).isFile())
    return fail("Cannot open the PST training sample");
  std::ifstream file(filename, std::ios::binary | std::ios::ate);
  if (!file || file.tellg() < 0)
    return fail("Cannot read the PST training sample");
  if (file.tellg() > maximumFileBytes)
    return fail("PST training sample exceeds 8 MiB");
  file.seekg(0);

  std::vector<std::string> loaded;
  auto states = sizeAll();
  QString epoch;
  std::string token;
  while (file >> std::setw(maximumRecordBytes + 1) >> token) {
    if (loaded.empty() && epoch.isEmpty() && token == "#feedback-epoch") {
      if (!(file >> std::setw(65) >> token))
        return fail("Missing PST feedback epoch");
      const auto identifier = QUuid(QString::fromStdString(token));
      if (identifier.isNull())
        return fail("Invalid PST feedback epoch");
      epoch = identifier.toString(QUuid::WithoutBraces);
      continue;
    }
    if (token.size() > maximumRecordBytes)
      return fail("PST training record exceeds 65536 bytes");
    if (std::any_of(token.begin(), token.end(),
                    [&](unsigned char symbol) { return symbol < firstSymbol || symbol > lastSymbol; }))
      return fail("PST training record contains an invalid state");
    if (states > maximumStates || token.size() > maximumStates - states ||
        samples.size() + loaded.size() >= maximumRecords)
      return fail("PST training sample exceeds the state or record budget");
    states += token.size();
    loaded.push_back(std::move(token));
  }
  if (file.bad() || !file.eof())
    return fail("Cannot complete the PST training sample read");
  const auto count = static_cast<int>(loaded.size()); // Bounded by maximumRecords.
  samples.insert(samples.end(), std::make_move_iterator(loaded.begin()), std::make_move_iterator(loaded.end()));
  if (feedbackEpoch)
    *feedbackEpoch = std::move(epoch);
  return count;
}

std::optional<std::string_view> Samples::getSample(std::size_t index) const {
  if (index >= samples.size())
    return std::nullopt;
  return samples[index];
}

bool Samples::save(const QString &path, const QList<QByteArray> &lines, bool append, QString &error,
                   const QString &feedbackEpoch) {
  QLockFile lock(path + ".lock");
  if (!lock.tryLock(0)) {
    error = "Cannot lock " + path;
    return false;
  }
  const auto previousSize = append ? QFileInfo(path).size() : 0;
  Samples previousSamples;
  if (previousSize > 0 && previousSamples.loadFromFile(QFile::encodeName(path), nullptr, 1, 255, &error) < 0)
    return false;
  auto states = previousSamples.sizeAll();
  for (const auto &line : lines) {
    if (line.size() > maximumRecordBytes) {
      error = "PST training record exceeds 65536 bytes";
      return false;
    }
    const auto length = static_cast<std::size_t>(line.size());
    if (length > maximumStates - states) {
      error = "PST training sample exceeds the state budget";
      return false;
    }
    states += length;
  }
  if (std::cmp_greater(lines.size(), maximumRecords - previousSamples.numOfSamples())) {
    error = "PST training sample exceeds the record budget";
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
  if (file.pos() > maximumFileBytes) {
    error = "PST training sample exceeds 8 MiB";
    return false;
  }
  if (!file.commit()) {
    error = file.errorString();
    return false;
  }
  return true;
}
