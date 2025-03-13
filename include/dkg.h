#ifndef DKG_H
#define DKG_H

#include <stdbool.h>

#include <openssl/bn.h>

#include "structures.h"


int jf_dkg(group_t group, size_t t, size_t n, bool qual[n], size_t index, private_key_t* pk);

#endif /* DKG_H */
