#ifndef NETWORK_H
#define NETWORK_H

#include <stdbool.h>

#include <openssl/bn.h>
#include <openssl/ec.h>

#define SEND_ERROR -1
#define SEND_SUCCESS 0

#define RECEIVE_ERROR -1
#define RECEIVE_END 0
#define RECEIVE_SUCCESS 1

typedef enum {
  SYNC,
  VERIF,
  SHARE,
  COMPLAINT,
  REVEAL
} datatype_t;

typedef enum {
  FF, /* Finite Field */
  EC  /* Elliptic Curve */
} group_type_t;

typedef struct data_t {
  datatype_t type;
  size_t x;
  size_t y;
  BIGNUM* n;
} data_t;


int initialize(group_type_t gt, size_t* index, size_t n, bool reset_index, bool qual[n], EC_GROUP* ecg);


int resynchronize(size_t n, bool qual[n]);


int send_pub(data_t data);


int send_priv(data_t data, size_t dest);


int receive_pub(data_t* data);


int receive_priv(data_t* data);

#endif /* NETWORK_H */
