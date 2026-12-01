/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef PSTBUILDER_H
#define PSTBUILDER_H

#include "pst_node.h"
#include "pst_samples.h"
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>

class PstBuilder {
protected:
  int ALPHABET_RANGE;
  int S_INITIAL_SIZE;
  // int UNSIGNED_BYTE_MASK = 0xFF;

  int alphabetSize;
  int strHits;
  std::vector<int> strCharHits;
  std::vector<int> charStrHits;
  std::vector<int> charStrHitsPerSample;

  Samples *samples;

  std::vector<std::string> queryStrs;
  std::vector<std::vector<double>> suffStrNextSymProb;
  PstNode *pstRoot;

  PstNode *createPstRoot(const double *nextSymProb);
  void init(double pMin, double nextSymProbMin);
  void updateQueryStrs(std::string &str, const std::vector<double> &nextSymProb, double pMin);
  void addToTree(std::string &str, std::vector<double> strNSymProb, double nextSymProbMin);
  void initHitCounts(std::string &str);
  bool isConditionB(const double *StrNSymProb, const double *suffStrNSymProb, double alpha,
                    double nextSymProbMin, double addedValThreshold);
  void smooth(std::vector<double> &prob, double nsMinP);
  std::vector<double> computeNextSymProb();

public:
  PstBuilder();
  PstBuilder(int abSize);
  PstNode *build(Samples *_samples, double pMin, double alpha,
                 double nextSymProbMin, double addedValThreshold,
                 int strMaxLength);
};

#endif // PSTBUILDER_H
