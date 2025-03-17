#ifndef STRUCTURES_H
#define STRUCTURES_H

#include <stdbool.h>

#include <openssl/bn.h>
#include <openssl/ec.h>


typedef struct group_t {
  BIGNUM* p;
  BIGNUM* q;
  BIGNUM* g;
} group_t;


typedef struct ec_group_t {
  EC_GROUP* real_group;
  BIGNUM* q;
  EC_POINT* g;
  int nid;
} ec_group_t;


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


typedef struct ec_private_key_t {
  ec_group_t group;
  size_t n;
  size_t t;
  EC_POINT* y;
  bool* qual;
  EC_POINT** y_shares;
  size_t index;
  BIGNUM* z_i;
  BIGNUM** s_j;
} ec_private_key_t;


typedef struct public_key_t {
  group_t group;
  size_t n;
  size_t t;
  BIGNUM* y;
  bool* qual;
} public_key_t;


typedef struct ec_public_key_t {
  ec_group_t group;
  size_t n;
  size_t t;
  EC_POINT* y;
  bool* qual;
} ec_public_key_t;


typedef struct signature_t {
  BIGNUM* c;
  BIGNUM* s;
} signature_t;

#endif /* STRUCTURES_H */
