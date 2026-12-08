/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef CONTEXT_H_
#define CONTEXT_H_

#include <cstddef>
#include <vector>

class Context {
private:
  std::vector<int> context;
  std::size_t nextAddIndex = 0;
  std::size_t population = 0;
  std::size_t iterInd = 0;
  std::size_t iterCount = 0;

  std::size_t indexBefore(std::size_t index) const;

public:
  explicit Context(int maximumLength);
  virtual ~Context();
  Context(const Context &) = delete;
  Context &operator=(const Context &) = delete;

  void add(int symbol);
  bool hasNext();
  int nextSymbol();
  Context &getIterator();
};

#endif /* CONTEXT_H_ */
