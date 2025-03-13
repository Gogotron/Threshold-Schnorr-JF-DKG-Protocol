#ifndef STRUCTURES_H
#define STRUCTURES_H

#include <stdbool.h>

#include <openssl/bn.h>

typedef struct group_t {
  BIGNUM* p;
  BIGNUM* q;
  BIGNUM* g;
} group_t;


typedef struct private_key_t {
  group_t group;
  size_t n;
  size_t t;
  BIGNUM* y;
  bool* qual;
  BIGNUM** y_shares;
  size_t index;
  BIGNUM* z_i;
  BIGNUM** s_j;
} private_key_t;


typedef struct public_key_t {
  group_t group;
  size_t n;
  size_t t;
  BIGNUM* y;
  bool* qual;
} public_key_t;


typedef struct signature_t {
  BIGNUM* c;
  BIGNUM* s;
} signature_t;

#endif /* STRUCTURES_H */
