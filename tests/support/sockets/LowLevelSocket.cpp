#include "LowLevelSocket.h"
#include <stdlib.h>
#include <string.h>

/* send a string by using convertion to char * and length of string */
ssize_t LowLevelSocket::send(const std::string &buf) { return send(buf.c_str(), buf.length()); }

/* receive to a string */
ssize_t LowLevelSocket::receive(std::string &buf) {
    char charbuf[1024];
    const auto r = receive(charbuf, 1023);
    buf.assign(charbuf, r > 0 ? static_cast<size_t>(r) : 0);
    return r;
}

LowLevelSocket::LowLevelSocket() {
  //
}

LowLevelSocket::~LowLevelSocket() {
  //
}
