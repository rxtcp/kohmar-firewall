#include "som_demo_session.h"
#include "som_sample_file.h"

#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSettings>
#include <QTextStream>
#include <cmath>

#ifndef SOM_INSTALLED_DATA
#define SOM_INSTALLED_DATA "../share/kohmar-firewall/som"
#endif

namespace {
constexpr qint64 maximumRecognitionBytes = 64 * 1024;

QString dataFile(const QString &name) {
  if (QFileInfo::exists(name))
    return name;
  const QDir binary(QCoreApplication::applicationDirPath());
  const auto alongside = binary.filePath(QStringLiteral("som-data/") + name);
  if (QFileInfo::exists(alongside))
    return alongside;
  return binary.filePath(QStringLiteral(SOM_INSTALLED_DATA "/") + name);
}

std::optional<SomTrainingSample> readRecognitionSample(QTextStream &stream, int dimension,
                                                       int referenceWindow, QString &error) {
  SomTrainingSample sample(dimension);
  for (int i = 0; i < dimension; ++i) {
    QString token;
    stream >> token;
    bool ok;
    // The distributed recognition vector uses a decimal comma.
    const double value = token.replace(',', '.').toDouble(&ok);
    if (!ok || !std::isfinite(value)) {
      error = QCoreApplication::translate("SomDemoSession", "Invalid value in toRecognize.dat");
      return {};
    }
    sample.setCoefficient(i, value);
  }
  if (!stream.readAll().trimmed().isEmpty()) {
    error = QCoreApplication::translate("SomDemoSession", "Unexpected extra values in toRecognize.dat");
    return {};
  }
  if ((dimension == 8 || dimension == 9) && !sample.isValidFlow(referenceWindow)) {
    error = QCoreApplication::translate("SomDemoSession", "Invalid traffic features in toRecognize.dat");
    return {};
  }
  return sample;
}
} // namespace

SomDemoSession::LoadResult SomDemoSession::load() {
  LoadResult result;
  samples = loadSomSamples(dataFile("flow.samples"), &result.trainingError, &referenceWindow);
  if (samples.isEmpty())
    return result;

  const QSettings settings(dataFile("ads.settings"), QSettings::IniFormat);
  training = readSomTrainingParameters(settings);
  const int configured = settings.value("flow_packs_max_count", 30).toInt();
  if (!referenceWindow)
    referenceWindow = configured >= 20 && configured <= SomTrainingSample::maximumWindow ? configured : 30;

  QFile file(dataFile("toRecognize.dat"));
  if (!QFileInfo(file.fileName()).isFile() || !file.open(QIODevice::ReadOnly | QIODevice::Text)) {
    result.recognitionError =
        QCoreApplication::translate("SomDemoSession", "Cannot open the recognition vector %1.")
            .arg(file.fileName());
  } else if (file.size() > maximumRecognitionBytes) {
    result.recognitionError =
        QCoreApplication::translate("SomDemoSession", "The recognition vector exceeds 64 KiB.");
  } else {
    QTextStream stream(&file);
    recognitionInput = readRecognitionSample(stream, samples.first().getDimension(), referenceWindow,
                                             result.recognitionError);
  }

  currentMap = createMap();
  return result;
}

std::unique_ptr<SelfOrganizedMap> SomDemoSession::createMap() const {
  const int dimension = samples.first().getDimension();
  return std::make_unique<SelfOrganizedMap>(rows, columns, dimension, training.somIterations,
                                            training.somRadius, 1., training.somRate,
                                            SelfOrganizedMap::flowScales(dimension, referenceWindow));
}

std::unique_ptr<SelfOrganizedMap> SomDemoSession::train(QString &error,
                                                        const std::atomic_bool &stopping) const {
  auto candidate = createMap();
  if (!candidate->learn(samples, &stopping)) {
    error = QCoreApplication::translate("SomDemoSession", "The SOM training work budget was exceeded.");
    return {};
  }
  error.clear();
  return candidate;
}

bool SomDemoSession::install(std::unique_ptr<SelfOrganizedMap> map) {
  currentMap = std::move(map);
  return recognitionInput.has_value();
}

std::optional<SomDemoSession::Recognition> SomDemoSession::recognize() const {
  if (!recognitionInput || !currentMap)
    return std::nullopt;
  const auto score = currentMap->score(*recognitionInput);
  if (!score)
    return std::nullopt;
  const auto winner = score->match.index;
  return Recognition{winner / columns, winner % columns, score->anomaly};
}
