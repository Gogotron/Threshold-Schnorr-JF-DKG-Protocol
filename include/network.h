#ifndef NETWORK_H
#define NETWORK_H

#include <stdbool.h>

#include <openssl/bn.h>

#define SEND_OK 0
#define SEND_ERR -1

#define RECEIVE_STOP 0
#define RECEIVE_CONTINUE 1
#define RECEIVE_ERR -1

typedef enum {
  SYNC,
  VERIF,
  SHARE,
  COMPLAINT,
  REVEAL
} datatype_t;


typedef struct data_t {
  datatype_t type;
  size_t x;
  size_t y;
  BIGNUM* n;
} data_t;


int initialize(size_t* index, size_t n, bool reset_index, bool qual[n]);


int resynchronize(size_t n, bool qual[n]);


int send_pub(data_t data);


int send_priv(data_t data, size_t dest);


int receive_pub(data_t* data);


int receive_priv(data_t* data);

#endif /* NETWORK_H */
