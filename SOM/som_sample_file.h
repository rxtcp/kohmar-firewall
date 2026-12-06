#ifndef ADS_SOM_SAMPLE_FILE_H
#define ADS_SOM_SAMPLE_FILE_H

#include "som_training_sample.h"
#include "som_sample_file.h"

#include <QList>
#include <QString>

QList<SomTrainingSample> loadSomSamples(const QString &path, QString *error = nullptr,
                                        int *referenceWindow = nullptr);
bool saveSomSamples(const QString &path, const QList<SomTrainingSample> &samples, int referenceWindow,
                    bool append, bool normalLabel, QString &error);

#endif
