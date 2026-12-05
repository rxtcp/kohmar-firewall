#ifndef DETECTION_SOM_TRAINING_PARAMETERS_H
#define DETECTION_SOM_TRAINING_PARAMETERS_H

struct SomTrainingParameters {
  int somIterations = 150;
  int somRadius = 4;
  double somRate = .1;
};

#endif
