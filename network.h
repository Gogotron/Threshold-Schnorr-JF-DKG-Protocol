#include <openssl/bn.h>


#ifndef NETWORK_H
#define NETWORK_H

typedef struct data_t {
  size_t x;
  size_t y;
  BIGNUM* n;
} data_t;


typedef enum {
  VERIF,
  SHARE,
  COMPLAINT
} datatype_t;


int broadcast(datatype_t type, data_t data);

#endif /* NETWORK_H */
