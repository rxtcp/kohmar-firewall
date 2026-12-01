/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "samplesom.h"
#include <QSaveFile>
#include <QLockFile>
#include <QLocale>
#include <fstream>
#include <cmath>
#include <memory>

SampleSom::SampleSom(int _dimension) : Neuron(_dimension) {}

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
  int dimension = 0;
  if (!(file >> dimension) || dimension < 1 || dimension > 1024)
    return fail("Invalid training dimension");

  file >> std::ws;
  if (file.peek() == '#') {
    std::string tag;
    int window = 0;
    if (!(file >> tag >> window) || tag != "#window" || window < 1 || window > 200)
      return fail("Invalid reference window");
    if (referenceWindow) *referenceWindow = window;
  }

  while ((file >> std::ws) && !file.eof()) {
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
    samples.append(sample.release());
  }
  if (file.bad() || samples.isEmpty())
    return fail("Empty or unreadable training sample");
  return samples;
}

bool SampleSom::save(const QString &path, const QList<SampleSom *> &samples, int referenceWindow,
                     bool append, bool normalLabel, QString &error) {
  if (samples.isEmpty()) {
    error = "Null training set!";
    return false;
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
  const int dimension = samples.first()->getDimension();
  QFile existing(path);
  bool writeHeader = true;
  if (append && existing.exists() && existing.size() > 0) {
    int storedWindow = 0;
    auto previous = loadFromFile(path, &error, &storedWindow);
    const bool compatible = !previous.isEmpty() && previous.first()->getDimension() == dimension &&
                            storedWindow == referenceWindow;
    qDeleteAll(previous);
    if (!compatible || !existing.open(QIODevice::ReadOnly)) {
      if (error.isEmpty()) error = "Incompatible or unreadable training file";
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
  QTextStream out(&file);
  out.setLocale(QLocale::c());
  out.setRealNumberNotation(QTextStream::FixedNotation);
  out.setRealNumberPrecision(6);
  if (writeHeader) {
    out << dimension << '\n';
    if (referenceWindow > 0)
      out << "#window " << referenceWindow << '\n';
    out << '\n';
  } else {
    out << '\n';
  }
  for (auto *sample : samples) {
    if (sample->getDimension() != dimension) {
      error = "Inconsistent training dimensions";
      return false;
    }
    out << (normalLabel ? 0. : sample->getAnomaly()) << '\n';
    for (int i = 0; i < dimension; ++i)
      out << sample->getKoeff(i) << '\n';
    out << '\n';
  }
  out.flush();
  if (out.status() != QTextStream::Ok || !file.commit()) {
    error = file.errorString();
    return false;
  }
  return true;
}
