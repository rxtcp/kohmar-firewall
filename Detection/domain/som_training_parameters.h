#ifndef DETECTION_SOM_TRAINING_PARAMETERS_H
#define DETECTION_SOM_TRAINING_PARAMETERS_H

namespace detection {
template <typename T> struct SettingRange {
  T minimum;
  T maximum;
  constexpr bool contains(T value) const { return value >= minimum && value <= maximum; }
};

inline constexpr SettingRange<int> somIterationsRange{20, 1000};
inline constexpr SettingRange<int> somRadiusRange{1, 99};
inline constexpr SettingRange<double> somRateRange{.01, 1.};
} // namespace detection

struct SomTrainingParameters {
  int somIterations = 150;
  int somRadius = 4;
  double somRate = .1;
};

#endif
