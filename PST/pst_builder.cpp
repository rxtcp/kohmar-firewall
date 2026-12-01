/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_builder.h"

#include <algorithm>
#include <QDebug>
#include <string>
using namespace std;

PstBuilder::PstBuilder() : PstBuilder(256) {}

PstBuilder::PstBuilder(int abSize)
    : ALPHABET_RANGE(abSize), S_INITIAL_SIZE(1024), alphabetSize(abSize),
      strHits(0), strCharHits(abSize), charStrHits(abSize),
      charStrHitsPerSample(abSize), samples(nullptr), pstRoot(nullptr) {}

PstNode *PstBuilder::build(Samples *_samples, double pMin, double alpha,
                           double nextSymProbMin, double addedValThreshold,
                           int strMaxLength) {
  samples = _samples;
  pstRoot = nullptr;
  queryStrs.clear();
  suffStrNextSymProb.clear();
  if (!samples || samples->sizeAll() == 0 || alphabetSize <= 0)
    return nullptr;
  init(pMin, nextSymProbMin);

  // start building the PST
  string str;

  qDebug() << "run build";

  while (queryStrs.size() > 0) {
    str = queryStrs.at(0);
    queryStrs.erase(queryStrs.begin());

    const auto suffixProbabilities = std::move(suffStrNextSymProb.front());
    suffStrNextSymProb.erase(suffStrNextSymProb.begin());

    initHitCounts(str);
    auto strNSymProb = computeNextSymProb();

    if (isConditionB(strNSymProb.data(), suffixProbabilities.data(), alpha,
                     nextSymProbMin, addedValThreshold)) {
      addToTree(str, strNSymProb, nextSymProbMin);
    }

    if ((int)str.size() < strMaxLength)
      updateQueryStrs(str, strNSymProb, pMin);
  }

  return pstRoot;
}

void PstBuilder::init(double pMin, double nextSymProbMin) {
  if (nextSymProbMin * alphabetSize > 1) {
    return;
  }

  const int numOfSamples = samples->numOfSamples();
  int allLength = 0;
  std::fill(strCharHits.begin(), strCharHits.end(), 0);

  for (int sample = 0; sample < numOfSamples; ++sample) {
    const int size = samples->sizeSample(sample);
    for (int index = 0; index < size; ++index) {
      const auto symbol = static_cast<unsigned char>(samples->getElem(sample, index));
      if (symbol < alphabetSize) {
        ++strCharHits[symbol];
        ++allLength;
      }
    }
  }

  if (allLength == 0)
    return;

  std::vector<double> prob(alphabetSize);
  for (int i = 0; i < alphabetSize; ++i) {
    prob[i] = static_cast<double>(strCharHits[i]) / allLength;
    if (prob[i] > pMin)
      queryStrs.emplace_back(1, static_cast<char>(i));
  }

  suffStrNextSymProb.assign(queryStrs.size(), prob);
  smooth(prob, nextSymProbMin);
  pstRoot = createPstRoot(prob.data());
}

void PstBuilder::smooth(std::vector<double> &prob, double nsMinP) {
  const double factor = 1 - alphabetSize * nsMinP;
  for (double &value : prob)
    value = factor * value + nsMinP;
}

PstNode *PstBuilder::createPstRoot(const double *nextSymProb) {
  std::string str;

  PstNode *root = new PstNode(str, nextSymProb, alphabetSize); //!!
  return root;
}

void PstBuilder::initHitCounts(string &str) {
  for (int i = 0; i < alphabetSize; i++) {
    strCharHits[i] = 0;
    charStrHits[i] = 0;
    charStrHitsPerSample[i] = 0;
  }

  strHits = 0;

  std::vector<bool> isUpdatePerSample(alphabetSize);
  int sampleSize, loopTest, strSize = str.size();

  // BYTE * strBytes;
  for (int sampleID = 0, numOfSamples = samples->numOfSamples();
       sampleID < numOfSamples; sampleID++) {
    for (int i = 0; i < alphabetSize; i++)
      isUpdatePerSample[i] = true;

    sampleSize = samples->sizeSample(sampleID);
    loopTest = sampleSize - strSize;

    for (int i = 0, j = 0; i < loopTest; i++) {
      for (j = 0; j < strSize; j++) {
        if (samples->getElem(sampleID, i + j) != str[j])
          break;
      }

      if (j == strSize) {
        strHits++;

        const auto next = static_cast<unsigned char>(samples->getElem(sampleID, i + j));
        if (next < alphabetSize)
          strCharHits[next]++;

        if (i > 0) {
          int charId = static_cast<unsigned char>(samples->getElem(sampleID, i - 1));
          if (charId >= alphabetSize)
            continue;
          charStrHits[charId]++;
          if (isUpdatePerSample[charId]) {
            isUpdatePerSample[charId] = false;
            charStrHitsPerSample[charId]++;
          }
        }
      }
    }
  }
}

std::vector<double> PstBuilder::computeNextSymProb() {
  std::vector<double> retVal(alphabetSize);

  int strCharAll = 0;

  for (int i = 0; i < alphabetSize; i++) {
    strCharAll += strCharHits[i];
  }

  if (strCharAll == 0)
    return retVal;

  for (int i = 0; i < alphabetSize; ++i) {
    retVal[i] = (double)strCharHits[i] / strCharAll;
  }
  return retVal;
}

bool PstBuilder::isConditionB(const double *StrNSymProb, const double *suffStrNSymProb,
                              double alpha, double nextSymProbMin,
                              double addedValThreshold) {
  double factor = 0;

  for (int i = 0; i < alphabetSize; i++) {
    if (StrNSymProb[i] > 0 && StrNSymProb[i] >= (1 + alpha) * nextSymProbMin) {
      factor = StrNSymProb[i] / suffStrNSymProb[i];

      if ((factor >= addedValThreshold) || (factor <= 1 / addedValThreshold)) {
        return true;
      }
    }
  }

  return false;
}

void PstBuilder::updateQueryStrs(string &str, const std::vector<double> &nextSymProb,
                                 double pMin) {
  int allPossibleMatches = 0;
  int test = samples->numOfSamples();
  int chStrLen = str.size() + 1;

  for (int i = 0; i < test; i++) {
    allPossibleMatches += std::max(0, samples->sizeSample(i) - chStrLen + 1);
  }

  if (allPossibleMatches == 0)
    return;

  for (int i = 0; i < alphabetSize; i++) {
    if (((double)charStrHits[i] / allPossibleMatches) >= pMin) {
      // char * ch = new char[2];
      string out;
      string ch = "0";
      ch[0] = (char)i;
      out = ch + str;
      queryStrs.push_back(out);
      suffStrNextSymProb.push_back(nextSymProb);
    }
  }
}

void PstBuilder::addToTree(string &str, std::vector<double> strNSymProb,
                           double nextSymProbMin) {
  PstNode *deepestNode = pstRoot->get(str);
  int str_length = str.size();
  int deep_length = 0;
  if (deepestNode->getString() != "")
    deep_length = deepestNode->getString().size();

  if (deep_length == str_length - 1) {
    smooth(strNSymProb, nextSymProbMin);
    deepestNode->insert(str[0], strNSymProb.data());
  } else {
    const auto savedStrChHits = strCharHits;
    const auto savedChStrHits = charStrHits;

    for (int i = str_length - deep_length - 1; i > -1; i--) {
      string si(1, str[i]);
      initHitCounts(si);
      auto prob = computeNextSymProb();
      smooth(prob, nextSymProbMin);
      deepestNode->insert(str[i], prob.data());
    }

    charStrHits = savedChStrHits;
    strCharHits = savedStrChHits;

    // deepestNode = deepestNode->get(str[i]);//
  }
}
