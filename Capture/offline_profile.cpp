#include "offline_profile.h"

#include "../PST/pst_samples.h"
#include "../SOM/som_sample_file.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>
#include <array>
#include <cmath>

namespace capture {
std::expected<void, QString> writeOfflineProfile(const QString &features, const QString &templateDirectory,
                                                 const QString &outputDirectory) {
  QFile input(features);
  if (!input.open(QIODevice::ReadOnly) || input.size() > 16 * 1024 * 1024)
    return std::unexpected(QStringLiteral("Cannot read the bounded training feature file"));
  const auto json = QJsonDocument::fromJson(input.readAll()).object();
  if (json.value("format_version").toInt() != 1)
    return std::unexpected(QStringLiteral("Unsupported training feature format"));
  const auto dimension = json.value("dimension").toInt();
  const auto window = json.value("reference_window").toInt();
  const auto vectors = json.value("som").toArray();
  if ((dimension != 8 && dimension != 9) || vectors.isEmpty() || vectors.size() > 512 || window < 1 ||
      window > SomTrainingSample::maximumWindow)
    return std::unexpected(QStringLiteral("Invalid SOM training dimensions, coverage or window"));
  QList<SomTrainingSample> samples;
  for (const auto &vector : vectors) {
    const auto values = vector.toArray();
    if (values.size() != dimension)
      return std::unexpected(QStringLiteral("Incomplete SOM training vector"));
    SomTrainingSample sample(dimension);
    sample.setAnomaly(0.);
    for (int index = 0; index < dimension; ++index) {
      const auto item = values.at(index);
      if (!item.isDouble() || !std::isfinite(item.toDouble()))
        return std::unexpected(QStringLiteral("Invalid SOM coefficient"));
      sample.setCoefficient(index, item.toDouble());
    }
    samples.append(std::move(sample));
  }
  constexpr std::array names{"http", "ftp", "https", "ssh", "telnet", "common"};
  std::array<QList<QByteArray>, names.size()> states;
  const auto pst = json.value("pst").toObject();
  for (std::size_t index = 0; index < names.size(); ++index) {
    const auto sequence = pst.value(QLatin1StringView(names[index])).toArray();
    if (sequence.isEmpty() || sequence.size() > 4096)
      return std::unexpected(QStringLiteral("Invalid PST sample count"));
    for (const auto &item : sequence) {
      const auto text = item.toString();
      if (text.isEmpty() || !std::ranges::all_of(text, [](QChar symbol) {
            return symbol.unicode() >= '0' && symbol.unicode() <= '0' + 63;
          }))
        return std::unexpected(QStringLiteral("Invalid PST training state"));
      states[index].append(text.toLatin1());
    }
  }
  const QFileInfo target(QDir::cleanPath(outputDirectory));
  if (!target.absoluteDir().mkdir(target.fileName()))
    return std::unexpected(QStringLiteral("The profile output must be a new directory"));
  const QDir output(target.absoluteFilePath());
  QString error;
  if (!QFile::copy(QDir(templateDirectory).filePath("ads.settings"), output.filePath("ads.settings")))
    return std::unexpected(QStringLiteral("Cannot copy the profile settings"));
  for (std::size_t index = 0; index < names.size(); ++index)
    if (!Samples::save(output.filePath(QString::fromLatin1(names[index]) + ".samples"), states[index], false,
                       error))
      return std::unexpected(error);
  if (!saveSomSamples(output.filePath("flow.samples"), samples, window, false, true, error))
    return std::unexpected(error);
  return {};
}
} // namespace capture
