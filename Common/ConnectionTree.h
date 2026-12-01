/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef CONNECTION_TREE_H
#define CONNECTION_TREE_H

#include <cstdint>

class UnixSemaphore;

struct ConnectionTreeNode {
  unsigned int ip_src = 0;
  unsigned int ip_dest = 0;
  unsigned int port_src = 0;
  unsigned int port_dest = 0;
  ConnectionTreeNode *left = nullptr;
  ConnectionTreeNode *right = nullptr;
  char *states = nullptr;
  char *learning_string = nullptr;
  UnixSemaphore *sem = nullptr;
  long packs_transmitted = 0;
  int bal = 0;
  int id = 0;
  int subtreeHeight = 1;
};

class ConnectionTree {
public:
  ConnectionTree() = default;
  ConnectionTree(const ConnectionTree &) = delete;
  ConnectionTree &operator=(const ConnectionTree &) = delete;
  virtual ~ConnectionTree();

  void insertLeaf(unsigned int ip_src, unsigned int ip_dest,
                  unsigned int port_src, unsigned int port_dest);
  ConnectionTreeNode *traverse(bool deleteall);
  ConnectionTreeNode *find(unsigned int ip_src, unsigned int ip_dest,
                           unsigned int port_src, unsigned int port_dest);
  void del(unsigned int ip_src, unsigned int ip_dest,
           unsigned int port_src, unsigned int port_dest);
  void leftRootRight();
  void print();
  void move(bool right, ConnectionTreeNode *node, ConnectionTreeNode *parent);
  int height(ConnectionTreeNode *node);
  int balanceCount(ConnectionTreeNode *node);
  bool isEqual(ConnectionTreeNode *a, ConnectionTreeNode *b);
  bool isGreather(ConnectionTreeNode *a, ConnectionTreeNode *b);

protected:
  int count = 0;
  ConnectionTreeNode *root = nullptr;

private:
  std::uint64_t nextId = 0;
};

#endif
