#include <openssl/bn.h>


#ifndef NETWORK_H
#define NETWORK_H

typedef enum {
  VERIF,
  SHARE,
  COMPLAINT
} datatype_t;


typedef struct data_t {
  datatype_t type;
  size_t x;
  size_t y;
  BIGNUM* n;
} data_t;


int send_pub(data_t data);


int initialize(size_t* index, size_t n);

#endif /* NETWORK_H */
