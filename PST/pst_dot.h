#ifndef ADS_PST_DOT_H
#define ADS_PST_DOT_H

#include <QString>

class PstNode;

QString renderPstDot(const PstNode &root);
bool writePstDot(const PstNode *root, const QString &path);

#endif
