/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_samples.h"

#include <fstream>
#include <string>

Samples::Samples() {}

void Samples::add(char *smp) { samples.push_back(smp); }

BYTE Samples::getElem(int sampleIndex, int index) {
  BYTE res = -1;

  if (sampleIndex >= 0 && sampleIndex < this->numOfSamples()) {
    if (index >= 0 && index < this->sizeSample(sampleIndex)) {
      res = samples[sampleIndex][index];
    }
  }

  return res;
}

int Samples::sizeSample(int sampleIndex) {
  int res = -1;

  if (sampleIndex >= 0 && sampleIndex < this->numOfSamples()) {
    res = strlen(samples[sampleIndex]);
  }

  return res;
}

int Samples::numOfSamples() { return samples.size(); }

int Samples::sizeAll() {
  int res = 0;

  for (int i = 0; i < this->numOfSamples(); i++) {
    res += this->sizeSample(i);
  }

  return res;
}

int Samples::loadFromFile(const char *filename) {
  std::ifstream file(filename);
  if (!file)
    return -1;

  int count = 0;
  std::string token;
  while (file >> token) {
    auto *sample = new char[token.size() + 1];
    memcpy(sample, token.c_str(), token.size() + 1);
    add(sample);
    ++count;
  }
  return count;
}

char *Samples::getSample(int index) { return this->samples[index]; }
