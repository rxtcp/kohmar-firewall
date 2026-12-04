/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "samplesom.h"
#include <QSaveFile>
#include <QLockFile>
#include <QLocale>
#include <QScopeGuard>
#include <algorithm>
#include <charconv>
#include <fstream>
#include <cmath>
#include <limits>
#include <memory>

SampleSom::SampleSom(int dimension) : Neuron(dimension, false) {}

bool SampleSom::isValid() const {
  const int dimension = getDimension();
  if (dimension < 1 || dimension > 1024 || !std::isfinite(getAnomaly()) ||
      getAnomaly() < 0. || getAnomaly() > 100.)
    return false;
  for (int i = 0; i < dimension; ++i)
    if (!std::isfinite(getKoeff(i)))
      return false;
  return true;
}

bool SampleSom::isValidFlow(int referenceWindow) const {
  const int dimension = getDimension();
  if ((dimension != 8 && dimension != 9) || !isValid())
    return false;
  for (int i = 0; i < dimension; ++i)
    if (getKoeff(i) < 0.)
      return false;

  constexpr double rounding = .000001;
  const auto count = referenceWindow > 0 ? referenceWindow : maximumWindow;
  // Eight-feature recordings can include the length of a legacy aggregate.
  return (dimension == 8 || getKoeff(0) <= 65535.) && getKoeff(1) <= maximumWindow &&
         getKoeff(2) <= 100. && getKoeff(3) <= 100. && getKoeff(5) <= 100. &&
         getKoeff(2) + getKoeff(5) <= 100. + rounding &&
         getKoeff(4) <= count + rounding &&
         getKoeff(6) + getKoeff(7) <= count + rounding;
}

namespace {
int recordLimit(int dimension) {
  constexpr int maximumCoefficients = 2 * 1024 * 1024;
  return std::min(SampleSom::maximumTrainingRecords, maximumCoefficients / dimension);
}

bool readInteger(std::istream &file, int &value) {
  std::string token;
  if (!(file >> token))
    return false;
  const auto end = token.data() + token.size();
  const auto result = std::from_chars(token.data(), end, value);
  return result.ec == std::errc{} && result.ptr == end;
}
}

QList<SampleSom *> SampleSom::loadFromFile(const QString &fileName, QString *error, int *referenceWindow) {
  QList<SampleSom *> samples;
  const auto fail = [&](const QString &reason) {
    const QString message = QString("%1: %2").arg(fileName, reason);
    if (error)
      *error = message;
    qWarning().noquote() << message;
    qDeleteAll(samples);
    samples.clear();
    return samples;
  };
  if (error) error->clear();
  if (referenceWindow) *referenceWindow = 0;
  std::ifstream file(QFile::encodeName(fileName).constData());
  if (!file)
    return fail("Cannot open training sample");
  file.imbue(std::locale::classic());
  int dimension = 0, window = 0;
  if (!readInteger(file, dimension) || dimension < 1 || dimension > 1024)
    return fail("Invalid training dimension");

  file >> std::ws;
  if (file.peek() == '#') {
    std::string tag;
    if (!(file >> tag) || tag != "#window" || !readInteger(file, window) ||
        window < 1 || window > maximumWindow)
      return fail("Invalid reference window");
  }

  while ((file >> std::ws) && !file.eof()) {
    if (samples.size() >= recordLimit(dimension))
      return fail("Training sample exceeds the record limit");
    double anomaly;
    if (!(file >> anomaly) || !std::isfinite(anomaly) || anomaly < 0. || anomaly > 100.)
      return fail("Invalid anomaly label");
    auto sample = std::unique_ptr<SampleSom>(new SampleSom(dimension));
    sample->setAnomaly(anomaly);
    for (int i = 0; i < dimension; ++i) {
      double value;
      if (!(file >> value) || !std::isfinite(value))
        return fail("Incomplete or invalid training vector");
      sample->setKoeff(i, value);
    }
    if ((dimension == 8 || dimension == 9) && !sample->isValidFlow(window))
      return fail("Invalid traffic features");
    samples.append(sample.release());
  }
  if (file.bad() || samples.isEmpty())
    return fail("Empty or unreadable training sample");
  if (referenceWindow)
    *referenceWindow = window;
  return samples;
}

bool SampleSom::save(const QString &path, const QList<SampleSom *> &samples, int referenceWindow,
                     bool append, bool normalLabel, QString &error) {
  error.clear();
  if (samples.isEmpty()) {
    error = "Null training set!";
    return false;
  }
  if (referenceWindow < 0 || referenceWindow > maximumWindow || !samples.first()) {
    error = "Invalid training file header";
    return false;
  }
  const int dimension = samples.first()->getDimension();
  if (dimension < 1 || dimension > 1024 || samples.size() > recordLimit(dimension)) {
    error = "Training sample exceeds the record limit or has an invalid dimension";
    return false;
  }
  for (const auto *sample : samples) {
    if (!sample || sample->getDimension() != dimension || !sample->isValid() ||
        ((dimension == 8 || dimension == 9) && !sample->isValidFlow(referenceWindow))) {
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
  QList<SampleSom *> previous;
  const auto releasePrevious = qScopeGuard([&] { qDeleteAll(previous); });
  if (append && existing.exists() && existing.size() > 0) {
    int storedWindow = 0;
    previous = loadFromFile(path, &error, &storedWindow);
    if (previous.size() > recordLimit(dimension) - samples.size()) {
      error = "Training sample exceeds the record limit";
      return false;
    }
    const bool adoptWindow = storedWindow == 0 && referenceWindow > 0 &&
        (dimension == 8 || dimension == 9) &&
        std::all_of(previous.cbegin(), previous.cend(), [referenceWindow](const SampleSom *sample) {
          return sample->isValidFlow(referenceWindow);
        });
    if (previous.isEmpty() || previous.first()->getDimension() != dimension ||
        (storedWindow != referenceWindow && !adoptWindow)) {
      if (error.isEmpty()) error = "Incompatible or unreadable training file";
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
  const auto writeSample = [&](const SampleSom &sample, bool normal) {
    out << (normal ? 0. : sample.getAnomaly()) << '\n';
    for (int i = 0; i < dimension; ++i)
      out << sample.getKoeff(i) << '\n';
    out << '\n';
  };
  if (writeHeader)
    for (const auto *sample : previous)
      writeSample(*sample, false);
  for (const auto *sample : samples)
    writeSample(*sample, normalLabel);
  out.flush();
  if (out.status() != QTextStream::Ok || !file.commit()) {
    error = file.errorString();
    return false;
  }
  return true;
}
