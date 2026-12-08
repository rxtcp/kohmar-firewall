/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef PSTBUILDER_H
#define PSTBUILDER_H

#include "pst_node.h"
#include "pst_samples.h"

class PstBuilder {
public:
  explicit PstBuilder(int alphabetSize = 256, unsigned firstSymbol = 0);
  std::unique_ptr<PstNode> build(const Samples &samples, double pMin, double alpha, double probabilityFloor,
                                 double ratioThreshold, int maximumDepth) const;

private:
  int alphabetSize;
  unsigned firstSymbol;
};

#endif // PSTBUILDER_H
