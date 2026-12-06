#include "pst_dot.h"
#include "pst_predictor.h"
#include "pst_samples.h"

#include <cstdlib>
#include <iomanip>
#include <iostream>

int main() {
  Samples samples;
  if (samples.loadFromFile("http.samples", nullptr, '0', '0' + 63) <= 0) {
    std::cerr << "No valid training records in http.samples\n";
    return EXIT_FAILURE;
  }

  PstPredictor predictor;
  constexpr int modelOrder = 6;
  predictor.init(256, .0001, 2., .000001, 2., modelOrder, 1.);
  predictor.learn(&samples);
  if (!predictor.root) {
    std::cerr << "The training records did not produce a PST model\n";
    return EXIT_FAILURE;
  }

  writePstDot(predictor.root.get(), ".dot");
  const std::string_view sequence = "13R";
  std::cout << std::fixed << std::setprecision(6);
  std::cout << "Learned!\nlogEval = " << predictor.logEval(sequence) << '\n';
  predictor.retrainForSeq(sequence);
  std::cout << "after_retrain_logEval = " << predictor.logEval(sequence) << '\n';
  return EXIT_SUCCESS;
}
