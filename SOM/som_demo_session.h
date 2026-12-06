#ifndef SOM_DEMO_SESSION_H
#define SOM_DEMO_SESSION_H

#include "selforganizedmap.h"
#include "training_parameters.h"

#include <memory>
#include <optional>

class SomDemoSession {
public:
  static constexpr int rows = 15;
  static constexpr int columns = 15;

  struct LoadResult {
    QString trainingError;
    QString recognitionError;
  };
  struct Recognition {
    int row;
    int column;
    double score;
  };

  LoadResult load();
  const SelfOrganizedMap *map() const { return currentMap.get(); }
  std::unique_ptr<SelfOrganizedMap> train(QString &error, const std::atomic_bool &stopping) const;
  bool install(std::unique_ptr<SelfOrganizedMap> map);
  std::optional<Recognition> recognize() const;

private:
  std::unique_ptr<SelfOrganizedMap> createMap() const;

  QList<SomTrainingSample> samples;
  std::unique_ptr<SelfOrganizedMap> currentMap;
  std::optional<SomTrainingSample> recognitionInput;
  int referenceWindow = 0;
  SomTrainingParameters training;
};

#endif
