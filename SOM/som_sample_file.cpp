/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "som_sample_file.h"

#include <QDebug>
#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QLocale>
#include <QSaveFile>
#include <QTextStream>
#include <algorithm>
#include <charconv>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <limits>
#include <utility>

namespace {
constexpr auto maximumSampleBytes = 64 * 1024 * 1024;

int recordLimit(int dimension) {
  constexpr int maximumCoefficients = 2 * 1024 * 1024;
  return std::min(SomTrainingSample::maximumTrainingRecords, maximumCoefficients / dimension);
}

bool readInteger(std::istream &file, int &value) {
  std::string token;
  if (!(file >> std::setw(33) >> token) || token.size() > 32)
    return false;
  const auto end = token.data() + token.size();
  const auto result = std::from_chars(token.data(), end, value);
  return result.ec == std::errc{} && result.ptr == end;
}
} // namespace

QList<SomTrainingSample> loadSomSamples(const QString &fileName, QString *error, int *referenceWindow) {
  QList<SomTrainingSample> samples;
  const auto fail = [&](const QString &reason) {
    const QString message = QString("%1: %2").arg(fileName, reason);
    if (error)
      *error = message;
    qWarning().noquote() << message;
    return QList<SomTrainingSample>{};
  };
  if (error)
    error->clear();
  if (referenceWindow)
    *referenceWindow = 0;
  if (!QFileInfo(fileName).isFile())
    return fail("Cannot open training sample");
  std::ifstream file(QFile::encodeName(fileName).constData(), std::ios::binary | std::ios::ate);
  if (!file || file.tellg() < 0)
    return fail("Cannot open training sample");
  if (file.tellg() > maximumSampleBytes)
    return fail("Training sample exceeds 64 MiB");
  file.seekg(0);
  file.imbue(std::locale::classic());
  int dimension = 0, window = 0;
  if (!readInteger(file, dimension) || dimension < 1 || dimension > 1024)
    return fail("Invalid training dimension");

  file >> std::ws;
  if (file.peek() == '#') {
    std::string tag;
    if (!(file >> std::setw(8) >> tag) || tag != "#window" || !readInteger(file, window) || window < 1 ||
        window > SomTrainingSample::maximumWindow)
      return fail("Invalid reference window");
  }

  while ((file >> std::ws) && !file.eof()) {
    if (samples.size() >= recordLimit(dimension))
      return fail("Training sample exceeds the record limit");
    double anomaly;
    if (!(file >> anomaly) || !std::isfinite(anomaly) || anomaly < 0. || anomaly > 100.)
      return fail("Invalid anomaly label");
    SomTrainingSample sample(dimension);
    sample.setAnomaly(anomaly);
    for (int i = 0; i < dimension; ++i) {
      double value;
      if (!(file >> value) || !std::isfinite(value))
        return fail("Incomplete or invalid training vector");
      sample.setCoefficient(i, value);
    }
    if ((dimension == 8 || dimension == 9) && !sample.isValidFlow(window))
      return fail("Invalid traffic features");
    samples.append(std::move(sample));
  }
  if (file.bad() || samples.isEmpty())
    return fail("Empty or unreadable training sample");
  if (referenceWindow)
    *referenceWindow = window;
  return samples;
}

bool saveSomSamples(const QString &path, const QList<SomTrainingSample> &samples, int referenceWindow,
                    bool append, bool normalLabel, QString &error) {
  error.clear();
  if (samples.isEmpty()) {
    error = "Null training set!";
    return false;
  }
  if (referenceWindow < 0 || referenceWindow > SomTrainingSample::maximumWindow) {
    error = "Invalid training file header";
    return false;
  }
  const int dimension = samples.first().getDimension();
  if (dimension < 1 || dimension > 1024 || samples.size() > recordLimit(dimension)) {
    error = "Training sample exceeds the record limit or has an invalid dimension";
    return false;
  }
  for (const auto &sample : samples) {
    if (sample.getDimension() != dimension || !sample.isValid() ||
        ((dimension == 8 || dimension == 9) && !sample.isValidFlow(referenceWindow))) {
      error = "Invalid training vector";
      return false;
    }
  }
  QLockFile lock(path + ".lock");
  if (!lock.tryLock(0)) {
    error = "Training file is in use";
    return false;
  }
  QSaveFile file(path);
  if (!file.open(QIODevice::WriteOnly)) {
    error = file.errorString();
    return false;
  }
  QFile existing(path);
  bool writeHeader = true;
  QList<SomTrainingSample> previous;
  if (append && existing.exists() && existing.size() > 0) {
    int storedWindow = 0;
    previous = loadSomSamples(path, &error, &storedWindow);
    if (previous.size() > recordLimit(dimension) - samples.size()) {
      error = "Training sample exceeds the record limit";
      return false;
    }
    const bool adoptWindow =
        storedWindow == 0 && referenceWindow > 0 && (dimension == 8 || dimension == 9) &&
        std::all_of(previous.cbegin(), previous.cend(), [referenceWindow](const SomTrainingSample &sample) {
          return sample.isValidFlow(referenceWindow);
        });
    if (previous.isEmpty() || previous.first().getDimension() != dimension ||
        (storedWindow != referenceWindow && !adoptWindow)) {
      if (error.isEmpty())
        error = "Incompatible or unreadable training file";
      return false;
    }
    if (!adoptWindow) {
      if (!existing.open(QIODevice::ReadOnly)) {
        error = existing.errorString();
        return false;
      }
      while (!existing.atEnd()) {
        const auto bytes = existing.read(65536);
        if (bytes.isEmpty() || file.write(bytes) != bytes.size()) {
          error = "Cannot copy existing training file";
          return false;
        }
      }
      writeHeader = false;
    }
  }
  QTextStream out(&file);
  out.setLocale(QLocale::c());
  out.setRealNumberNotation(QTextStream::SmartNotation);
  out.setRealNumberPrecision(std::numeric_limits<double>::max_digits10);
  if (writeHeader) {
    out << dimension << '\n';
    if (referenceWindow > 0)
      out << "#window " << referenceWindow << '\n';
    out << '\n';
  } else {
    out << '\n';
  }
  const auto writeSample = [&](const SomTrainingSample &sample, bool normal) {
    out << (normal ? 0. : sample.getAnomaly()) << '\n';
    for (int i = 0; i < dimension; ++i)
      out << sample.coefficient(i) << '\n';
    out << '\n';
  };
  if (writeHeader)
    for (const auto &sample : previous)
      writeSample(sample, false);
  for (const auto &sample : samples)
    writeSample(sample, normalLabel);
  out.flush();
  if (file.pos() > maximumSampleBytes) {
    error = "Training sample exceeds 64 MiB";
    return false;
  }
  if (out.status() != QTextStream::Ok || !file.commit()) {
    error = file.errorString();
    return false;
  }
  return true;
}
