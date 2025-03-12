#include "poly.h"

#include <endian.h>


#define BN_SUCCESS 1
#define BN_FAILURE 0


/* Depending on whether we're in big endian or little endian, we use the corresponding (le)bin2bn function. */
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
static int size2bn (BIGNUM* res, size_t n) {
  return BN_lebin2bn((unsigned char*) &n, sizeof(size_t), res) != NULL ? BN_SUCCESS : BN_FAILURE;
}
#else
static int size2bn (BIGNUM* res, size_t n) {
  return BN_bin2bn((unsigned char*) &n, sizeof(size_t), res) != NULL ? BN_SUCCESS : BN_FAILURE;
}
#endif


BIGNUM** poly_alloc(size_t d) {
  BIGNUM** poly = malloc(sizeof(BIGNUM*) * (d + 1));
  if (poly == NULL)
    return NULL;

  size_t i;
  for (i = 0; i <= d; i++) {
    poly[i] = BN_new();
    if (poly[i] == NULL)
      goto err;
  }

  return poly;

  err:
  for (size_t j=0; j < i; j++)
    BN_free(poly[j]);
  free(poly);
  return NULL;
}


void poly_free(BIGNUM* poly[], size_t d) {
  for (size_t i = 0; i <= d; i++) {
    BN_free(poly[i]);
  }

  free(poly);
}


int poly_rand(BIGNUM* poly[], size_t d, BIGNUM* q) {
  /* Initialize random d-1 coefficients. */
  for (size_t i = 0; i < d; i++) {
    if (BN_rand_range(poly[i], q) != BN_SUCCESS) return BN_FAILURE;
  }

  /* Ensure last coefficient is not 0. */
  do {
    if (BN_rand_range(poly[d], q) != BN_SUCCESS) return BN_FAILURE;
  } while (BN_is_zero(poly[d]));

  return BN_SUCCESS;
}


int horner (BIGNUM* res, BIGNUM* poly[], size_t d, BIGNUM* value, BIGNUM* q) {
  BN_CTX* ctx = BN_CTX_new();

  if (ctx == NULL) goto err;

  if (BN_copy(res, poly[d]) == NULL) goto err;
  for (size_t i = 1; i <= d; i++) {
    if (BN_mod_mul(res, res, value, q, ctx) != BN_SUCCESS) goto err;
    if (BN_mod_add(res, res, poly[d - i], q, ctx) != BN_SUCCESS) goto err;
  }

  BN_CTX_free(ctx);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);

  return BN_FAILURE;
}


int interpol(BIGNUM* res, size_t n, BIGNUM* values[n], BIGNUM* q) {
  BN_CTX* ctx = BN_CTX_new();
  BIGNUM* poly = BN_new();
  BIGNUM* sub_den = BN_new();
  BIGNUM* den = BN_new();
  BIGNUM* neg = BN_new();
  BIGNUM* BN_zero = BN_new();
  BIGNUM* BN_i = BN_new();
  BIGNUM* BN_j = BN_new();

  if (ctx == NULL) goto err;

  for (size_t i = 0; i < n; i++)
  {
    if (values[i] == NULL) continue;
    if (BN_one(poly) != BN_SUCCESS) goto err;
    for (size_t j = 0; j < n; j++)
    {
      if (values[j] == NULL) continue;
      if (i != j)
      {
        if (size2bn(BN_i, i+1) != BN_SUCCESS) goto err;
        if (size2bn(BN_j, j+1) != BN_SUCCESS) goto err;
        /* sub_den = index[i] - index[j] mod p */
        if (BN_mod_sub(sub_den, BN_i, BN_j, q, ctx) != BN_SUCCESS) goto err;

        /* den = (index[i] - index[j])^(-1) mod p */
        if (BN_mod_inverse(den, sub_den, q, ctx) == NULL) goto err;
        
        /* neg = 0 - index[j] mod p */
        BN_copy(neg, BN_j);
        if (BN_mod_sub(neg, BN_zero, neg, q, ctx) != BN_SUCCESS) goto err;
        
        /* At the end of those two lines, we have poly = poly * den * neg*/
        if (BN_mod_mul(poly, poly, neg, q, ctx) != BN_SUCCESS) goto err;
        if (BN_mod_mul(poly, poly, den, q, ctx) != BN_SUCCESS) goto err;
      }
    }

    /* At the end of those two lines, we have res = res + poly * values[i] */
    if (BN_mod_mul(poly, poly, values[i], q, ctx) != BN_SUCCESS) goto err;
    if (BN_mod_add(res, res, poly, q, ctx) != BN_SUCCESS) goto err;
  }

  BN_CTX_free(ctx);
  BN_free(poly);
  BN_free(sub_den);
  BN_free(den);
  BN_free(neg);
  BN_free(BN_zero);
  BN_free(BN_i);
  BN_free(BN_j);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);
  BN_free(poly);
  BN_free(sub_den);
  BN_free(den);
  BN_free(neg);
  BN_free(BN_zero);
  BN_free(BN_i);
  BN_free(BN_j);

  return BN_FAILURE;
}
