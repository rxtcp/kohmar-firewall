#include "training_parameters.h"

#include <QSettings>
#include <QVariant>

SomTrainingParameters readSomTrainingParameters(const QSettings &settings) {
  SomTrainingParameters values;
  bool ok;
  const int iterations = settings.value("som_iterations").toInt(&ok);
  if (ok && iterations >= 20 && iterations <= 1000)
    values.somIterations = iterations;
  const int radius = settings.value("som_radius").toInt(&ok);
  if (ok && radius >= 1 && radius <= 99)
    values.somRadius = radius;
  const double rate = settings.value("som_rate").toDouble(&ok);
  if (ok && rate >= .01 && rate <= 1.)
    values.somRate = rate;
  return values;
}
