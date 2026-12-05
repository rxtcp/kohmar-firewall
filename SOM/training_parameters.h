#ifndef SOM_TRAINING_PARAMETERS_H
#define SOM_TRAINING_PARAMETERS_H

#include "../Detection/domain/som_training_parameters.h"

class QSettings;
SomTrainingParameters readSomTrainingParameters(const QSettings &settings);

#endif
