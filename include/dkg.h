#ifndef DKG_H
#define DKG_H

#include <stdbool.h>

#include <openssl/bn.h>

#include "structures.h"


/* For testing purposes, we induce some dishonesty. */
#define HONESTY_FACTOR 70


BIGNUM* randnum(BIGNUM* p);


int jf_dkg(group_t group, size_t t, size_t n, bool qual[n], size_t index, private_key_t* pk);


int ec_jf_dkg(ec_group_t group, size_t t, size_t n, bool qual[n], size_t index, ec_private_key_t* pk);

#endif /* DKG_H */
