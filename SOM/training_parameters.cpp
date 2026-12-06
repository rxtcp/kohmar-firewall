#include "training_parameters.h"

#include <QDebug>
#include <QSettings>
#include <QVariant>

SomTrainingParameters readSomTrainingParameters(const QSettings &settings) {
  using namespace detection;
  SomTrainingParameters values;
  const auto invalid = [&](const char *key) {
    if (settings.contains(key))
      qWarning().noquote() << settings.fileName() << "Invalid setting" << key;
  };
  bool ok = false;
  const int iterations = settings.value("som_iterations").toInt(&ok);
  if (ok && somIterationsRange.contains(iterations))
    values.somIterations = iterations;
  else
    invalid("som_iterations");
  const int radius = settings.value("som_radius").toInt(&ok);
  if (ok && somRadiusRange.contains(radius))
    values.somRadius = radius;
  else
    invalid("som_radius");
  const double rate = settings.value("som_rate").toDouble(&ok);
  if (ok && somRateRange.contains(rate))
    values.somRate = rate;
  else
    invalid("som_rate");
  return values;
}
