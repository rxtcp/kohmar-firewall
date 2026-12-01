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
  explicit PstBuilder(int alphabetSize = 256);
  PstNode *build(const Samples *samples, double pMin, double alpha,
                 double probabilityFloor, double ratioThreshold, int maximumDepth) const;

private:
  int alphabetSize;
};

#endif // PSTBUILDER_H
