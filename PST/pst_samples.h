/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef SAMPLES_H
#define SAMPLES_H

#include <QByteArray>
#include <QList>
#include <QString>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

class Samples {
private:
  std::vector<std::string> samples;

public:
  static constexpr int maximumRecordBytes = 65536;
  void add(std::string_view sequence);
  std::optional<std::uint8_t> getElem(std::size_t sampleIndex, std::size_t index) const;
  std::size_t sizeAll() const;
  std::size_t numOfSamples() const;
  int loadFromFile(const char *filename, QString *feedbackEpoch = nullptr, unsigned char firstSymbol = 1,
                   unsigned char lastSymbol = 255, QString *error = nullptr);
  // The view borrows the record until the samples are modified or destroyed.
  std::optional<std::string_view> getSample(std::size_t index) const;
  static bool save(const QString &path, const QList<QByteArray> &lines, bool append, QString &error,
                   const QString &feedbackEpoch = {});
};

#endif // SAMPLES_H
