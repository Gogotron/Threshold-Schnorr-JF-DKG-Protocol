#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include <openssl/bn.h>
#include <endian.h>


#define BN_SUCCESS 1
#define BN_FAILURE 0


void poly_free(BIGNUM* poly[], size_t d) {
  for (size_t i = 0; i <= d; i++) {
    BN_free(poly[i]);
  }
  free(poly);
}


/* Allocate a polynomial of degree d. The 0 polynomial cannot be represented this way, since it has negative degree. */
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


int poly_rand(BIGNUM* poly[], size_t d, BIGNUM* q) {
  for (size_t i = 0; i < d; i++) {
    if (BN_rand_range(poly[i], q) != BN_SUCCESS) return BN_FAILURE;
  }
    
  do {
    if (BN_rand_range(poly[d], q) != BN_SUCCESS) return BN_FAILURE;
  } while (BN_is_zero(poly[d]));

  return BN_SUCCESS;
}


/* Evaluate poly of degree d at value. */
int horner (BIGNUM* res, BIGNUM* poly[], size_t d, BIGNUM* value, BIGNUM* q) {
  if (d == 0)
    return BN_copy(res, poly[0]) != NULL ? BN_SUCCESS : BN_FAILURE;

  if (BN_copy(res, poly[d]) == NULL) return BN_FAILURE;
  BN_CTX* ctx = BN_CTX_new();
  if (ctx == NULL) return BN_FAILURE;
  for (size_t i = 1; i <= d; i++) {
    if (BN_mod_mul(res, res, value, q, ctx) != BN_SUCCESS) return BN_FAILURE;
    if (BN_mod_add(res, res, poly[d - i], q, ctx) != BN_SUCCESS) return BN_FAILURE;
  }
  BN_CTX_free(ctx);

  return BN_SUCCESS;
}


#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
/* Depending on whether we're in big endian or little endian, we use the corresponding (le)bin2bn function. */
int size2bn (BIGNUM* res, size_t n) {
  return BN_lebin2bn((unsigned char*) &n, sizeof(size_t), res) != NULL ? BN_SUCCESS : BN_FAILURE;
}
#else
int size2bn (BIGNUM* res, size_t n) {
  return BN_bin2bn((unsigned char*) &n, sizeof(size_t), res) != NULL ? BN_SUCCESS : BN_FAILURE;
}
#endif


/* The first round of the JF-DKG protocol. All errors immediately return BN_FAILURE, with no memory cleanup. This needs to be changed. */
int round1(BIGNUM* q, BIGNUM* p, BIGNUM* g, size_t t, size_t n, BIGNUM* A[n], BIGNUM* s[n]) {
  BIGNUM** poly = poly_alloc(t);
  if (poly == NULL) return BN_FAILURE;
  poly_rand(poly, t, q);

  //for (size_t k = 0; k <= t; k++) {
  //  char* coeff = BN_bn2dec(poly[k]);
  //  printf("a_%ld : %s\n", k, coeff);
  //  OPENSSL_free(coeff);
  //}

  BIGNUM* A_k = BN_new();
  if (A_k == NULL) return BN_FAILURE;
  BN_CTX* ctx = BN_CTX_new();
  if (ctx == NULL) return BN_FAILURE;
  for (size_t k = 0; k <= t; k++) {
    /* A_ik = g ^ a_ik mod p */
    if (BN_mod_exp(A_k, g, poly[k], p, ctx) != BN_SUCCESS) return BN_FAILURE;
    /* Broadcast A_ik */
    if (BN_copy(A[k], A_k) == NULL) return BN_FAILURE;

    //char* digits = BN_bn2dec(A_k);
    //printf("A_%ld : %s\n", k, digits);
    //OPENSSL_free(digits);
  }
  BN_CTX_free(ctx);
  BN_free(A_k);

  BIGNUM* s_j = BN_new();
  if (s_j == NULL) return BN_FAILURE;
  BIGNUM* BN_j = BN_new();
  if (BN_j == NULL) return BN_FAILURE;
  for (size_t j = 1; j <= n; j++) {
    /* s_ij = f_i(j) mod q */
    if (size2bn(BN_j, j) != BN_SUCCESS) return BN_FAILURE;
    if (horner(s_j, poly, t, BN_j, q) != BN_SUCCESS) return BN_FAILURE;
    /* Send s_ij secretly */
    if (BN_copy(s[j-1], s_j) == NULL) return BN_FAILURE;

    //char* digits = BN_bn2dec(s_j);
    //printf("s_%ld : %s\n", j, digits);
    //OPENSSL_free(digits);
  }
  BN_free(BN_j);
  BN_free(s_j);

  poly_free(poly, t);

  return BN_SUCCESS;
}


int round2(BIGNUM* q, BIGNUM* p, BIGNUM* g, size_t t, size_t n, BIGNUM* A[n][t+1], BIGNUM* s[n], size_t j, bool complaints[n]) {
  BIGNUM* p_moins1 = BN_dup(p);
  if (p_moins1 == NULL) return BN_FAILURE;
  BN_sub_word(p_moins1, 1);

  BN_CTX* ctx = BN_CTX_new();
  if (ctx == NULL) return BN_FAILURE;
  BIGNUM* BN_j = BN_new();
  if (BN_j == NULL) return BN_FAILURE;
  if (size2bn(BN_j, j) != BN_SUCCESS) return BN_FAILURE;

  BIGNUM* LHS = BN_new();
  if (LHS == NULL) return BN_FAILURE;
  BIGNUM* RHS = BN_new();
  if (RHS == NULL) return BN_FAILURE;

  BIGNUM* exponent = BN_new();
  if (exponent == NULL) return BN_FAILURE;
  BIGNUM* power = BN_new();
  if (power == NULL) return BN_FAILURE;

  for (size_t i = 0; i < n; i++) {
    /* Verfify equality (3) and broadcast any complaints. */
    /* LHS = g ^ s_ij mod p */
    if (BN_mod_exp(LHS, g, s[i], p, ctx) != BN_SUCCESS) return BN_FAILURE;

    if (BN_one(RHS) != BN_SUCCESS) return BN_FAILURE;
    if (BN_one(exponent) != BN_SUCCESS) return BN_FAILURE;
    for (size_t k = 0; k <= t; k++) {
      /* Consecutive multiplication of (A_ik)^(j^k) terms */
      /* power = (A_ik)^(j^k) */
      if (BN_mod_exp(power, A[i][k], exponent, p, ctx) != BN_SUCCESS) return BN_FAILURE;
      /* RHS *= power */
      if (BN_mod_mul(RHS, RHS, power, p, ctx) != BN_SUCCESS) return BN_FAILURE;

      /* exponent *= j */
      if (BN_mod_mul(exponent, exponent, BN_j, p_moins1, ctx) != BN_SUCCESS) return BN_FAILURE;
    }

    if (BN_cmp(LHS, RHS) != 0) {
      /* Complaint */
      complaints[i] = true;
    }
  }

  BN_free(p_moins1);
  BN_CTX_free(ctx);
  BN_free(BN_j);
  BN_free(LHS);
  BN_free(RHS);
  BN_free(power);
  BN_free(exponent);

  return BN_SUCCESS;
}


int round3(size_t n, bool complaints[n], BIGNUM* s[n], BIGNUM* reveals[n]) {
  for (size_t j = 0; j < n; j++) {
    if (complaints[j]) {
      /* Reveal s_ij */
      reveals[j] = s[j];
    }
  }

  return BN_SUCCESS;
}


int round4(BIGNUM* q, BIGNUM* p, BIGNUM* g, size_t t, size_t n, BIGNUM* A[n][t+1], BIGNUM* s[n], bool complaints[n][n], BIGNUM* reveals[n][n], BIGNUM* pub_val[t+1], BIGNUM* share) {
  BIGNUM* p_moins1 = BN_dup(p);
  if (p_moins1 == NULL) return BN_FAILURE;
  BN_sub_word(p_moins1, 1);

  BN_CTX* ctx = BN_CTX_new();
  if (ctx == NULL) return BN_FAILURE;
  BIGNUM* BN_j = BN_new();
  if (BN_j == NULL) return BN_FAILURE;

  BIGNUM* LHS = BN_new();
  if (LHS == NULL) return BN_FAILURE;
  BIGNUM* RHS = BN_new();
  if (RHS == NULL) return BN_FAILURE;

  BIGNUM* exponent = BN_new();
  if (exponent == NULL) return BN_FAILURE;
  BIGNUM* power = BN_new();
  if (power == NULL) return BN_FAILURE;

  bool qual[n];

  for (size_t i = 0; i < n; i++) {
    qual[i] = true;

    for (size_t j = 0; j < n; j++) {
      if (complaints[j][i]) {
        if (reveals[i][j] == NULL) {
          /* disqual */
          qual[i] = false;
          break;
        }

        if (size2bn(BN_j, j) != BN_SUCCESS) return BN_FAILURE;

        /* LHS = g ^ s_ij mod p */
        if (BN_mod_exp(LHS, g, reveals[i][j], p, ctx) != BN_SUCCESS) return BN_FAILURE;

        if (BN_one(RHS) != BN_SUCCESS) return BN_FAILURE;
        if (BN_one(exponent) != BN_SUCCESS) return BN_FAILURE;
        for (size_t k = 0; k <= t; k++) {
          /* Consecutive multiplication of (A_ik)^(j^k) terms */
          /* power = (A_ik)^(j^k) */
          if (BN_mod_exp(power, A[i][k], exponent, p, ctx) != BN_SUCCESS) return BN_FAILURE;
          /* RHS *= power */
          if (BN_mod_mul(RHS, RHS, power, p, ctx) != BN_SUCCESS) return BN_FAILURE;

          /* exponent *= j */
          if (BN_mod_mul(exponent, exponent, BN_j, p_moins1, ctx) != BN_SUCCESS) return BN_FAILURE;
        }

        if (BN_cmp(LHS, RHS) != 0) {
          /* disqual */
          qual[i] = false;
          break;
        }
      }
    }
  }

  BN_free(p_moins1);
  BN_free(BN_j);
  BN_free(LHS);
  BN_free(RHS);
  BN_free(power);
  BN_free(exponent);

  for (size_t k = 0; k <= t; k++) {
    if (BN_one(pub_val[k]) != BN_SUCCESS) return BN_FAILURE;
    for (size_t i = 0; i < n; i++) {
      if (qual[i]) {
        if(BN_mod_mul(pub_val[k], pub_val[k], A[i][k], p, ctx) != BN_SUCCESS) return BN_FAILURE;
      }
    }
  }

  BN_zero(share);
  for (size_t i = 0; i < n; i++) {
    if (qual[i]) {
      if(BN_mod_add(share, share, s[i], q, ctx) != BN_SUCCESS) return BN_FAILURE;
    }
  }

  BN_CTX_free(ctx);

  return BN_SUCCESS;
}


int main() {
  /* q divides p-1 and 2 generates the subgroup of Zp of order q */
  const char n1[] = "1559";
  BIGNUM *q = NULL;
  BN_dec2bn(&q, n1);

  const char n2[] = "3119";
  BIGNUM *p = NULL;
  BN_dec2bn(&p, n2);

  const char n3[] = "2";
  BIGNUM *g = NULL;
  BN_dec2bn(&g, n3);

  size_t t = 3;
  size_t n = 5;

  BIGNUM* A[n][t+1];
  BIGNUM* s[n][n];
  for (size_t i = 0; i < n; i++) {
    for (size_t k = 0; k <= t; k++) {
      A[i][k] = BN_new();
      if (A[i][k] == NULL) return EXIT_FAILURE;
    }
    for (size_t j = 0; j < n; j++) {
      s[i][j] = BN_new();
      if (s[i][j] == NULL) return EXIT_FAILURE;
    }

    if (round1(q, p, g, t, n, A[i], s[i]) != BN_SUCCESS) return EXIT_FAILURE;

    for (size_t k = 0; k <= t; k++) {
      printf("P_%ld broadcasts: A_{%ld,%ld}=", i, i, k);
      if (BN_print_fp(stdout, A[i][k]) != BN_SUCCESS) return EXIT_FAILURE;
      printf("\n");
    }
    for (size_t j = 0; j < n; j++) {
      printf("P_%ld sends to P_%ld: s_{%ld,%ld}=", i, j, i, j);
      if (BN_print_fp(stdout, s[i][j]) != BN_SUCCESS) return EXIT_FAILURE;
      printf("\n");
    }
  }

  bool complaints[n][n];
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      complaints[i][j] = false;
  for (size_t j = 0; j < n; j++) {
    BIGNUM* s_j[n];
    for (size_t i = 0; i < n; i++)
      s_j[i] = s[i][j];

    if (round2(q, p, g, t, n, A, s_j, j+1, complaints[j]) != BN_SUCCESS) return EXIT_FAILURE;

    for (size_t i = 0; i < n; i++)
      if (complaints[j][i])
        printf("P_%ld complains against P_%ld\n", j, i);
  }

  BIGNUM* reveals[n][n];
  for (size_t i = 0; i < n; i++) {
    bool complaints_i[n];
    for (size_t j = 0; j < n; j++)
      complaints_i[j] = complaints[j][i];

    for (size_t j = 0; j < n; j++)
      reveals[i][j] = NULL;

    if (round3(n, complaints_i, s[i], reveals[i]) != BN_SUCCESS) return EXIT_FAILURE;

    for (size_t j = 0; j < n; j++) {
      if (reveals[i][j] != NULL) {
        printf("P_%ld reveals: s_{%ld,%ld}=", i, i, j);
        if (BN_print_fp(stdout, reveals[i][j]) != BN_SUCCESS) return EXIT_FAILURE;
        printf("\n");
      }
    }
  }

  BIGNUM* pub_val[n][t+1];
  BIGNUM* share[n];
  for (size_t j = 0; j < n; j++) {
    BIGNUM* s_j[n];
    for (size_t i = 0; i < n; i++)
      s_j[i] = s[i][j];

    share[j] = BN_new();
    if (share[j] == NULL) return EXIT_FAILURE;
    for (size_t k = 0; k <= t; k++) {
      pub_val[j][k] = BN_new();
      if (pub_val[j][k] == NULL) return EXIT_FAILURE;
    }

    if (round4(q, p, g, t, n, A, s_j, complaints, reveals, pub_val[j], share[j]) != BN_SUCCESS) return EXIT_FAILURE;

    printf("P_%ld calculates public value: y=", j);
    if (BN_print_fp(stdout, pub_val[j][0]) != BN_SUCCESS) return EXIT_FAILURE;
    printf("\n");
    for (size_t k = 1 ; k <= t; k++) {
      printf("P_%ld calculates public verification value: A_%ld=", j, k);
      if (BN_print_fp(stdout, pub_val[j][k]) != BN_SUCCESS) return EXIT_FAILURE;
      printf("\n");
    }
    printf("P_%ld calculates its share of the secret: x_%ld=", j, j);
    if (BN_print_fp(stdout, share[j]) != BN_SUCCESS) return EXIT_FAILURE;
    printf("\n");
  }

  BN_free(q);
  BN_free(p);
  BN_free(g);
  for (size_t i = 0; i < n; i++)
    for (size_t k = 0; k <= t; k++)
      BN_free(A[i][k]);
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      BN_free(s[i][j]);
  for (size_t j = 0; j < n; j++)
    BN_free(share[j]);
  for (size_t j = 0; j < n; j++)
    for (size_t k = 0; k <= t; k++)
      BN_free(pub_val[j][k]);

  return EXIT_SUCCESS;
}
