#include <openssl/bn.h>

/* Allocate a polynomial of degree d. The 0 polynomial cannot be represented this way, since it has negative degree. */
BIGNUM** poly_alloc(size_t d);

/* Free the bignums of a polynomial */
void poly_free(BIGNUM* poly[], size_t d);

/* Generate a random polynomial over Z_q */
int poly_rand(BIGNUM* poly[], size_t d, BIGNUM* q);

/* Evaluate poly of degree d at value over Z_q. */
int horner (BIGNUM* res, BIGNUM* poly[], size_t d, BIGNUM* value, BIGNUM* q);

/* Lagrange (French :-p) interpolation on 0 over Z_q. Coordinates are (index[i], values[i]). Result is written in res */
int interpol(BIGNUM* res, BIGNUM* index[], BIGNUM* values[], size_t n, BIGNUM* q);