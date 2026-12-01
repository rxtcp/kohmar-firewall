/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef PSTNODE_H
#define PSTNODE_H

#include "pst_context.h"
#include <QString>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <memory>
#include <vector>

class PstNode {
protected:
  int ABSIZE;
  std::vector<double> nextSymProbability;
  std::vector<std::unique_ptr<PstNode>> childrens;
  bool isLeaf;
  int absize;
  std::string idStr;

public:
  PstNode();
  PstNode(int abSize);
  PstNode(std::string idStr, const double *_nextSymProbability, int alphabetSize);
  PstNode *get(const std::string &str);
  PstNode *get(char symbol);
  PstNode *get(Context *context);
  std::string getString();
  void insert(char symbol, const double *_nextSymProbability);
  QString printMe();
  void printRecursively(int parent, double prob);
  void predict(double *pArr);
  int getAlphabetSize();
  int subTreeHeight();
  void retrainProbs(double weight, int index, double floor);
};

#endif // PSTNODE_H
