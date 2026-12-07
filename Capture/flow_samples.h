#ifndef ADS_FLOW_SAMPLES_H
#define ADS_FLOW_SAMPLES_H

#include "../SOM/som_training_sample.h"
struct FlowObservation;

SomTrainingSample makeFlowSample(const FlowObservation &flow);

#endif
