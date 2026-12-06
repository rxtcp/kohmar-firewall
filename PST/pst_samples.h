/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef SAMPLES_H
#define SAMPLES_H

#include "pst_common.h"
#include <QByteArray>
#include <QList>
#include <QString>
#include <cstddef>
#include <string>
#include <vector>

class Samples {
private:
  std::vector<std::string> samples;

public:
  static constexpr int maximumRecordBytes = 65536;
  void add(const char *smp);
  BYTE getElem(int sampleIndex, int index) const;
  int sizeSample(int sampleIndex) const;
  std::size_t sizeAll() const;
  int numOfSamples() const;
  int loadFromFile(const char *filename, QString *feedbackEpoch = nullptr, unsigned char firstSymbol = 1,
                   unsigned char lastSymbol = 255, QString *error = nullptr);
  const char *getSample(int index) const;
  static bool save(const QString &path, const QList<QByteArray> &lines, bool append, QString &error,
                   const QString &feedbackEpoch = {});
};

#endif // SAMPLES_H
