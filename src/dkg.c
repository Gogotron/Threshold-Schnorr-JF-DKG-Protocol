#include "dkg.h"

#include <stdio.h>
#include <unistd.h>

#include <err.h>

#include "network.h"
#include "poly.h"


#define BN_SUCCESS 1
#define BN_FAILURE 0

#define NOT_IMPLEMENTED() {err(EXIT_FAILURE, "not implemented");}



BIGNUM* randnum(BIGNUM* mod) {
  BIGNUM* r = NULL;

  r = BN_new();
  if (r == NULL) goto err;

  if (BN_rand_range(r, mod) != BN_SUCCESS) goto err;

  return r;

  err:
  BN_free(r);

  return NULL;
}


static int verify_equality(bool* equal, group_t group, size_t t, BIGNUM* A[t+1], BIGNUM* s, size_t j) {
  BN_CTX* ctx = BN_CTX_new();
  BIGNUM* BN_j = BN_new();
  BIGNUM* LHS = BN_new();
  BIGNUM* RHS = BN_new();
  BIGNUM* exponent = BN_new();
  BIGNUM* power = BN_new();

  if (size2bn(BN_j, j+1) != BN_SUCCESS) goto err;

  /* Verfify equality (3) and broadcast any complaints. */
  /* LHS = g ^ s_j mod p */
  if (BN_mod_exp(LHS, group.g, s, group.p, ctx) != BN_SUCCESS) goto err;

  if (BN_one(RHS) != BN_SUCCESS) goto err;
  if (BN_one(exponent) != BN_SUCCESS) goto err;
  for (size_t k = 0; k <= t; k++) {
    /* Consecutive multiplication of (A_k)^(j^k) terms */
    /* power = (A_k)^(j^k) */
    if (BN_mod_exp(power, A[k], exponent, group.p, ctx) != BN_SUCCESS) goto err;
    /* RHS *= power */
    if (BN_mod_mul(RHS, RHS, power, group.p, ctx) != BN_SUCCESS) goto err;

    /* exponent *= j */
    if (BN_mod_mul(exponent, exponent, BN_j, group.q, ctx) != BN_SUCCESS) goto err;
  }

  /* Check equality (3) LHS=RHS. */
  *equal = BN_cmp(LHS, RHS) == 0;

  BN_CTX_free(ctx);
  BN_free(BN_j);
  BN_free(LHS);
  BN_free(RHS);
  BN_free(power);
  BN_free(exponent);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);
  BN_free(BN_j);
  BN_free(LHS);
  BN_free(RHS);
  BN_free(power);
  BN_free(exponent);

  return BN_FAILURE;
}


static int computation1(group_t group, size_t t, size_t n, bool qual[n], BIGNUM* A[t+1], BIGNUM* s[n], BIGNUM* z) {
  BIGNUM** poly = poly_alloc(t);
  BIGNUM* A_k = BN_new();
  BN_CTX* ctx = BN_CTX_new();
  BIGNUM* s_j = BN_new();
  BIGNUM* BN_j = BN_new();

  if (poly == NULL) goto err;
  if (A_k == NULL) goto err;
  if (ctx == NULL) goto err;
  if (s_j == NULL) goto err;
  if (BN_j == NULL) goto err;

  poly_rand(poly, t, group.q);

  if (BN_copy(z, poly[0]) == NULL) goto err;

  /* Compute A_ik */
  for (size_t k = 0; k <= t; k++) {
    /* A_ik = g ^ a_ik mod p */
    if (BN_mod_exp(A_k, group.g, poly[k], group.p, ctx) != BN_SUCCESS) goto err;
    /* Broadcast A_ik */
    if (BN_copy(A[k], A_k) == NULL) goto err;
  }

  /* Compute s_ij */
  for (size_t j = 0; j < n; j++) {
    if (!qual[j]) continue;

    /* s_ij = f_i(j) mod q */
    if (size2bn(BN_j, j+1) != BN_SUCCESS) goto err;
    if (horner(s_j, poly, t, BN_j, group.q) != BN_SUCCESS) goto err;
    /* Send s_ij secretly */
    if (BN_copy(s[j], s_j) == NULL) goto err;
  }

  poly_free(poly, t);
  BN_CTX_free(ctx);
  BN_free(A_k);
  BN_free(BN_j);
  BN_free(s_j);

  return BN_SUCCESS;

  err:
  poly_free(poly, t);
  BN_CTX_free(ctx);
  BN_free(A_k);
  BN_free(BN_j);
  BN_free(s_j);

  return BN_FAILURE;
}


static int computation2(group_t group, size_t t, size_t n, bool qual[n], BIGNUM* A[n][t+1], BIGNUM* s[n], size_t j, bool complaints[n]) {
  if (!qual[j]) goto err;

  for (size_t i = 0; i < n; i++) {
    complaints[i] = false;

    if (!qual[i]) continue;

    bool equal;
    if (verify_equality(&equal, group, t, A[i], s[i], j) == BN_FAILURE) goto err;

    complaints[i] = !equal;
  }

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int computation3(group_t group, size_t n, bool complaints[n], BIGNUM* s[n], BIGNUM* reveals[n]) {
  for (size_t j = 0; j < n; j++) {
    if (complaints[j]) {
      /* Reveal s_ij */
      if (rand() % HONESTY_FACTOR != 0) {
        /* Honest */
        reveals[j] = BN_dup(s[j]);
      } else {
        /* Dishonest */
        reveals[j] = randnum(group.q);
      }
      if (reveals[j] == NULL) goto err;
    }
  }

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int computation4(group_t group, size_t t, size_t n, bool qual[n], BIGNUM* A[n][t+1], BIGNUM* s[n], bool complaints[n][n], BIGNUM* reveals[n][n], size_t j, bool qual_prime[n], BIGNUM* pub_val[t+1], BIGNUM* share) {
  BN_CTX* ctx = BN_CTX_new();

  if (ctx == NULL) goto err;

  /* Compute the set QUAL */
  for (size_t i = 0; i < n; i++)
    qual_prime[i] = qual[i];
  for (size_t i = 0; i < n; i++) {
    if (!qual_prime[i]) continue;

    for (size_t j = 0; j < n; j++) {
      if (complaints[i][j]) {
        if (reveals[i][j] == NULL) {
          /* disqual */
          qual_prime[i] = false;
          break;
        }

        bool equal;
        if (verify_equality(&equal, group, t, A[i], reveals[i][j], j) == BN_FAILURE) goto err;

        if (!equal) {
          /* disqual */
          qual_prime[i] = false;
          break;
        }
      }
    }
  }

  /* Compute public A_k values. */
  for (size_t k = 0; k <= t; k++) {
    if (BN_one(pub_val[k]) != BN_SUCCESS) goto err;
    for (size_t i = 0; i < n; i++) {
      if (qual_prime[i]) {
        if(BN_mod_mul(pub_val[k], pub_val[k], A[i][k], group.p, ctx) != BN_SUCCESS) goto err;
      }
    }
  }

  /* Compute private share of the secret. */
  BN_zero(share);
  for (size_t i = 0; i < n; i++) {
    if (qual_prime[i]) {
      if(BN_mod_add(share, share, complaints[i][j] ? reveals[i][j] : s[i], group.q, ctx) != BN_SUCCESS) goto err;
    }
  }

  BN_CTX_free(ctx);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);

  return BN_FAILURE;
}


int jf_dkg(group_t group, size_t t, size_t n, bool qual[n], size_t index, private_key_t* pk) {
  BIGNUM* A_i[t+1];
  BIGNUM* s_i[n];
  BIGNUM* A[n][t+1];
  BIGNUM* s_j[n];
  bool complaints_j[n];
  bool complaints[n][n];
  BIGNUM* reveals_i[n];
  BIGNUM* reveals[n][n];
  bool qual_prime[n];
  BIGNUM* pub_val[t+1];
  pk->qual = malloc(sizeof(bool) * n);
  pk->y_shares = malloc(sizeof(BIGNUM*) * n);
  pk->s_j = malloc(sizeof(BIGNUM*) * n);

  for (size_t k = 0; k <= t; k++)
    A_i[k] = BN_new();
  for (size_t j = 0; j < n; j++) {
    s_i[j] = NULL;
    if (qual[j])
      s_i[j] = BN_new();
  }
  BIGNUM* z_i = BN_new();
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      for (size_t k = 0; k <= t; k++)
        A[i][k] = NULL;
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      s_j[i] = NULL;
  for (size_t j = 0; j < n; j++)
    reveals_i[j] = NULL;
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      reveals[i][j] = NULL;
  BIGNUM* share = BN_new();
  for (size_t k = 0; k <= t; k++)
    pub_val[k] = BN_new();
  if (pk->y_shares != NULL)
    for (size_t i = 0; i < n; i++)
      pk->y_shares[i] = NULL;
  if (pk->s_j != NULL)
    for (size_t i = 0; i < n; i++)
      pk->s_j[i] = NULL;

  if (!qual[index]) goto err;

  for (size_t k = 0; k <= t; k++)
    if (A_i[k] == NULL) goto err;
  for (size_t j = 0; j < n; j++)
    if (qual[j])
      if (s_i[j] == NULL) goto err;
  if (z_i == NULL) goto err;

  if (computation1(group, t, n, qual, A_i, s_i, z_i) != BN_SUCCESS) goto err;

  /* Round 1 start */
  for (size_t k = 0; k <= t; k++) {
    if (send_pub((data_t) { VERIF, index, k, A_i[k] }) == SEND_ERROR) goto err;
  }
  for (size_t j = 0; j < n; j++) {
    if (qual[j]) {
      if (rand() % HONESTY_FACTOR != 0) {
        /* Honest */
        if (send_priv((data_t) { SHARE, index, j, s_i[j] }, j) == SEND_ERROR) goto err;
      } else {
        /* Dishonest. */
        if (send_priv((data_t) { SHARE, index, j, randnum(group.q) }, j) == SEND_ERROR) goto err;
      }
    }
  }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

  for (size_t i = 0; i < n; i++) {
    if (!qual[i]) continue;
    for (size_t k = 0; k <= t; k++) {
      data_t data;
      while (receive_pub(&data) == RECEIVE_END);  /* check error values */
      switch (data.type) {
        case VERIF:
          A[data.x][data.y] = data.n;
          break;

        default:
          /* panic */
          goto err;
      }
    }

    data_t data;
    while (receive_priv(&data) == RECEIVE_END);
    switch (data.type) {
      case SHARE:
        s_j[data.x] = data.n;
        break;

      default:
        /* panic */
        goto err;
    }
  }

  /* Ensure everyone has finished reading. */
  sleep(1);
  /* Round 1 end */

  if (computation2(group, t, n, qual, A, s_j, index, complaints_j) != BN_SUCCESS) goto err;

  /* Round 2 start */
  for (size_t i = 0; i < n; i++)
    if (complaints_j[i]) {
      send_pub((data_t) { COMPLAINT, i, index, NULL });
    }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      complaints[i][j] = false;
  {
    data_t data;
    while (receive_pub(&data) == RECEIVE_SUCCESS) { /* check error val */
      switch (data.type) {
        case COMPLAINT:
          complaints[data.x][data.y] = true;
          break;

        default:
          /* panic */
          goto err;
      }
    }
  }

  /* Ensure everyone has finished reading. */
  sleep(1);
  /* Round 2 end */

  if (computation3(group, n, complaints[index], s_i, reveals_i) != BN_SUCCESS) goto err;

  /* Round 3 start */
  for (size_t j = 0; j < n; j++) {
    if (reveals_i[j] != NULL) {
      send_pub((data_t) { REVEAL, index, j, reveals_i[j] });
    }
  }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

  {
    data_t data;
    while (receive_pub(&data) != RECEIVE_END) { /* check error val */
      switch (data.type) {
        case REVEAL:
          reveals[data.x][data.y] = data.n;
          break;

        default:
          /* panic */
          goto err;
      }
    }
  }
  /* Round 3 end */

  /* Final computations */
  if (share == NULL) goto err;
  for (size_t k = 0; k <= t; k++)
    if (pub_val[k] == NULL) goto err;

  if (computation4(group, t, n, qual, A, s_j, complaints, reveals, index, qual_prime, pub_val, share) != BN_SUCCESS) goto err;

  printf("P_%ld calculates public value: y=", index);
  if (BN_print_fp(stdout, pub_val[0]) != BN_SUCCESS) goto err;
  printf("\n");
  for (size_t k = 1 ; k <= t; k++) {
    printf("P_%ld calculates public verification value: A_%ld=", index, k);
    if (BN_print_fp(stdout, pub_val[k]) != BN_SUCCESS) goto err;
    printf("\n");
  }
  printf("P_%ld calculates its share of the secret: s_%ld=", index, index);
  if (BN_print_fp(stdout, share) != BN_SUCCESS) goto err;
  printf("\n");
  printf("P_%ld's additive component of the secret is: z_%ld=", index, index);
  if (BN_print_fp(stdout, z_i) != BN_SUCCESS) goto err;
  printf("\n");

  printf("The qualified parties are: { ");
  for (size_t i = 0; i < n; i++)
    if (qual_prime[i])
      printf("%ld, ", i);
  printf("}\n");

  bool equal;
  if (verify_equality(&equal, group, t, pub_val, share, index) == BN_FAILURE) goto err;
  if (equal) {
    printf("Private share matches public verification value.\n");
  } else {
    printf("Private share DOES NOT match public verification value.\n");
  }

  pk->group = group;
  pk->t = t;
  pk->n = n;
  pk->y = BN_dup(pub_val[0]);
  if (pk->y == NULL) goto err;
  if (pk->qual == NULL) goto err;
  for (size_t i = 0; i < n; i++)
    pk->qual[i] = qual_prime[i];
  if (pk->y_shares == NULL) goto err;
  for (size_t i = 0; i < n; i++)
    if (qual_prime[i]) {
      pk->y_shares[i] = BN_dup(A[i][0]);
      if (pk->y_shares[i] == NULL) goto err;
    }
  pk->index = index;
  pk->z_i = BN_dup(z_i);
  if (pk->z_i == NULL) goto err;
  if (pk->s_j == NULL) goto err;
  for (size_t i = 0; i < n; i++)
    if (qual_prime[i]) {
      pk->s_j[i] = BN_dup(complaints[i][index] ? reveals[i][index] : s_j[i]);
      if (pk->s_j[i] == NULL) goto err;
    }

  for (size_t k = 0; k <= t; k++)
    BN_free(A_i[k]);
  for (size_t j = 0; j < n; j++)
    if (qual[j])
      BN_free(s_i[j]);
  BN_free(z_i);
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      for (size_t k = 0; k <= t; k++)
        BN_free(A[i][k]);
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      BN_free(s_j[i]);
  for (size_t j = 0; j < n; j++)
    BN_free(reveals_i[j]);
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      BN_free(reveals[i][j]);
  for (size_t k = 0; k <= t; k++)
    BN_free(pub_val[k]);

  return BN_SUCCESS;

  err:
  for (size_t k = 0; k <= t; k++)
    BN_free(A_i[k]);
  for (size_t j = 0; j < n; j++)
    if (qual[j])
      BN_free(s_i[j]);
  BN_free(z_i);
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      for (size_t k = 0; k <= t; k++)
        BN_free(A[i][k]);
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      BN_free(s_j[i]);
  for (size_t j = 0; j < n; j++)
    BN_free(reveals_i[j]);
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      BN_free(reveals[i][j]);
  for (size_t k = 0; k <= t; k++)
    BN_free(pub_val[k]);

  if (pk->y_shares != NULL) {
    for (size_t i = 0; i < n; i++)
      BN_free(pk->y_shares[i]);
    free(pk->y_shares);
  }
  if (pk->s_j != NULL) {
    for (size_t i = 0; i < n; i++)
      BN_free(pk->s_j[i]);
    free(pk->s_j);
  }

  return BN_FAILURE;
}


/* Functions for EC type */

static int EC_print_fp(ec_group_t group, EC_POINT* p, FILE* fp) {

  BN_CTX* ctx = BN_CTX_new();

  char* buff = NULL;
  if (ctx == NULL) goto err;

  buff = EC_POINT_point2hex(group.real_group, p, POINT_CONVERSION_COMPRESSED, ctx);
  if (buff == NULL) goto err;

  fprintf(fp, "%s\n", buff);

  OPENSSL_free(buff);
  BN_CTX_free(ctx);

  return EXIT_SUCCESS;

  err:
  OPENSSL_free(buff);
  BN_CTX_free(ctx);

  return EXIT_FAILURE;
}


static int ec_verify_equality(bool* equal, ec_group_t group, size_t t, EC_POINT* A[t+1], BIGNUM* s, size_t j) {
  BN_CTX* ctx = BN_CTX_new();
  BIGNUM* BN_j = BN_new();
  EC_POINT* LHS = EC_POINT_new(group.real_group);
  EC_POINT* RHS = EC_POINT_new(group.real_group);
  BIGNUM* exponent = BN_new();
  EC_POINT* power = EC_POINT_new(group.real_group);

  if (size2bn(BN_j, j+1) != BN_SUCCESS) goto err;

  /* Verfify equality (3) and broadcast any complaints. */
  /* LHS = g ^ s_j mod p */
  if (EC_POINT_mul(group.real_group, LHS, s, NULL, NULL, ctx) != BN_SUCCESS) goto err;

  if (EC_POINT_set_to_infinity(group.real_group, RHS) != BN_SUCCESS) goto err;
  if (BN_one(exponent) != BN_SUCCESS) goto err;
  for (size_t k = 0; k <= t; k++) {
    /* Consecutive multiplication of (A_k)^(j^k) terms */
    /* power = (A_k)^(j^k) */
    if (EC_POINT_mul(group.real_group, power, NULL, A[k], exponent, ctx) != BN_SUCCESS) goto err;
    /* RHS *= power */
    if (EC_POINT_add(group.real_group, RHS, RHS, power, ctx) != BN_SUCCESS) goto err;

    /* exponent *= j */
    if (BN_mod_mul(exponent, exponent, BN_j, group.q, ctx) != BN_SUCCESS) goto err;
  }

  /* Check equality (3) LHS=RHS. */
  *equal = EC_POINT_cmp(group.real_group, LHS, RHS, ctx) == 0;

  BN_CTX_free(ctx);
  BN_free(BN_j);
  EC_POINT_clear_free(LHS);
  EC_POINT_clear_free(RHS);
  EC_POINT_clear_free(power);
  BN_free(exponent);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);
  BN_free(BN_j);
  EC_POINT_clear_free(LHS);
  EC_POINT_clear_free(RHS);
  EC_POINT_clear_free(power);
  BN_free(exponent);

  return BN_FAILURE;
}


static int ec_computation1(ec_group_t group, size_t t, size_t n, bool qual[n], EC_POINT* A[t+1], BIGNUM* s[n], BIGNUM* z) {
  BIGNUM** poly = poly_alloc(t);
  EC_POINT* A_k = EC_POINT_new(group.real_group);
  BN_CTX* ctx = BN_CTX_new();
  BIGNUM* s_j = BN_new();
  BIGNUM* BN_j = BN_new();

  if (poly == NULL) goto err;
  if (A_k == NULL) goto err;
  if (ctx == NULL) goto err;
  if (s_j == NULL) goto err;
  if (BN_j == NULL) goto err;

  poly_rand(poly, t, group.q);

  if (BN_copy(z, poly[0]) == NULL) goto err;

  /* Compute A_ik */
  for (size_t k = 0; k <= t; k++) {
    /* A_ik = g ^ a_ik mod p */
    if (EC_POINT_mul(group.real_group, A_k, poly[k], NULL, NULL, ctx) != BN_SUCCESS) goto err;
    /* Broadcast A_ik */
    if (EC_POINT_copy(A[k], A_k) == BN_SUCCESS) goto err;
  }

  /* Compute s_ij */
  for (size_t j = 0; j < n; j++) {
    if (!qual[j]) continue;

    /* s_ij = f_i(j) mod q */
    if (size2bn(BN_j, j+1) != BN_SUCCESS) goto err;
    if (horner(s_j, poly, t, BN_j, group.q) != BN_SUCCESS) goto err;
    /* Send s_ij secretly */
    if (BN_copy(s[j], s_j) == NULL) goto err;
  }

  poly_free(poly, t);
  BN_CTX_free(ctx);
  EC_POINT_clear_free(A_k);
  BN_free(BN_j);
  BN_free(s_j);

  return BN_SUCCESS;

  err:
  poly_free(poly, t);
  BN_CTX_free(ctx);
  EC_POINT_clear_free(A_k);
  BN_free(BN_j);
  BN_free(s_j);

  return BN_FAILURE;
}


static int ec_computation2(ec_group_t group, size_t t, size_t n, bool qual[n], EC_POINT* A[n][t+1], BIGNUM* s[n], size_t j, bool complaints[n]) {
  if (!qual[j]) goto err;

  for (size_t i = 0; i < n; i++) {
    complaints[i] = false;

    if (!qual[i]) continue;

    bool equal;
    if (ec_verify_equality(&equal, group, t, A[i], s[i], j) == BN_FAILURE) goto err;

    complaints[i] = !equal;
  }

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int ec_computation3(ec_group_t group, size_t n, bool complaints[n], BIGNUM* s[n], BIGNUM* reveals[n]) {
  for (size_t j = 0; j < n; j++) {
    if (complaints[j]) {
      /* Reveal s_ij */
      if (rand() % HONESTY_FACTOR != 0) {
        /* Honest */
        reveals[j] = BN_dup(s[j]);
      } else {
        /* Dishonest */
        reveals[j] = randnum(group.q);
      }
      if (reveals[j] == NULL) goto err;
    }
  }

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int ec_computation4(ec_group_t group, size_t t, size_t n, bool qual[n], EC_POINT* A[n][t+1], BIGNUM* s[n], bool complaints[n][n], BIGNUM* reveals[n][n], size_t j, bool qual_prime[n], EC_POINT* pub_val[t+1], BIGNUM* share) {
  BN_CTX* ctx = BN_CTX_new();

  if (ctx == NULL) goto err;

  /* Compute the set QUAL */
  for (size_t i = 0; i < n; i++)
    qual_prime[i] = qual[i];
  for (size_t i = 0; i < n; i++) {
    if (!qual_prime[i]) continue;

    for (size_t j = 0; j < n; j++) {
      if (complaints[i][j]) {
        if (reveals[i][j] == NULL) {
          /* disqual */
          qual_prime[i] = false;
          break;
        }

        bool equal;
        if (ec_verify_equality(&equal, group, t, A[i], reveals[i][j], j) == BN_FAILURE) goto err;

        if (!equal) {
          /* disqual */
          qual_prime[i] = false;
          break;
        }
      }
    }
  }

  /* Compute public A_k values. */
  for (size_t k = 0; k <= t; k++) {
    if (EC_POINT_set_to_infinity(group.real_group, pub_val[k]) != BN_SUCCESS) goto err;
    for (size_t i = 0; i < n; i++) {
      if (qual_prime[i]) {
        if(EC_POINT_add(group.real_group, pub_val[k], pub_val[k], A[i][k], ctx) != BN_SUCCESS) goto err;
      }
    }
  }

  /* Compute private share of the secret. */
  BN_zero(share);
  for (size_t i = 0; i < n; i++) {
    if (qual_prime[i]) {
      if(BN_mod_add(share, share, complaints[i][j] ? reveals[i][j] : s[i], group.q, ctx) != BN_SUCCESS) goto err;
    }
  }

  BN_CTX_free(ctx);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);

  return BN_FAILURE;
}


int ec_jf_dkg(ec_group_t group, size_t t, size_t n, bool qual[n], size_t index, ec_private_key_t* pk) {
  EC_POINT* A_i[t+1];
  BIGNUM* s_i[n];
  EC_POINT* A[n][t+1];
  BIGNUM* s_j[n];
  bool complaints_j[n];
  bool complaints[n][n];
  BIGNUM* reveals_i[n];
  BIGNUM* reveals[n][n];
  bool qual_prime[n];
  EC_POINT* pub_val[t+1];
  pk->qual = malloc(sizeof(bool) * n);
  pk->y_shares = malloc(sizeof(EC_POINT*) * n);
  pk->s_j = malloc(sizeof(BIGNUM*) * n);

  for (size_t k = 0; k <= t; k++)
    A_i[k] = EC_POINT_new(group.real_group);
  for (size_t j = 0; j < n; j++) {
    s_i[j] = NULL;
    if (qual[j])
      s_i[j] = BN_new();
  }
  BIGNUM* z_i = BN_new();
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      for (size_t k = 0; k <= t; k++)
        A[i][k] = NULL;
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      s_j[i] = NULL;
  for (size_t j = 0; j < n; j++)
    reveals_i[j] = NULL;
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      reveals[i][j] = NULL;
  BIGNUM* share = BN_new();
  for (size_t k = 0; k <= t; k++)
    pub_val[k] = EC_POINT_new(group.real_group);
  if (pk->y_shares != NULL)
    for (size_t i = 0; i < n; i++)
      pk->y_shares[i] = NULL;
  if (pk->s_j != NULL)
    for (size_t i = 0; i < n; i++)
      pk->s_j[i] = NULL;

  if (!qual[index]) goto err;

  for (size_t k = 0; k <= t; k++)
    if (A_i[k] == NULL) goto err;
  for (size_t j = 0; j < n; j++)
    if (qual[j])
      if (s_i[j] == NULL) goto err;
  if (z_i == NULL) goto err;

  if (ec_computation1(group, t, n, qual, A_i, s_i, z_i) != BN_SUCCESS) goto err;

  /* Round 1 start */
  for (size_t k = 0; k <= t; k++) {
    if (send_pub((data_t) { VERIF, index, k, A_i[k] }) == SEND_ERROR) goto err;
  }
  for (size_t j = 0; j < n; j++) {
    if (qual[j]) {
      if (rand() % HONESTY_FACTOR != 0) {
        /* Honest */
        if (send_priv((data_t) { SHARE, index, j, s_i[j] }, j) == SEND_ERROR) goto err;
      } else {
        /* Dishonest. */
        if (send_priv((data_t) { SHARE, index, j, randnum(group.q) }, j) == SEND_ERROR) goto err;
      }
    }
  }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

  for (size_t i = 0; i < n; i++) {
    if (!qual[i]) continue;
    for (size_t k = 0; k <= t; k++) {
      data_t data;
      while (receive_pub(&data) == RECEIVE_END);  /* check error values */
      switch (data.type) {
        case VERIF:
          A[data.x][data.y] = data.n;
          break;

        default:
          /* panic */
          goto err;
      }
    }

    data_t data;
    while (receive_priv(&data) == RECEIVE_END);
    switch (data.type) {
      case SHARE:
        s_j[data.x] = data.n;
        break;

      default:
        /* panic */
        goto err;
    }
  }

  /* Ensure everyone has finished reading. */
  sleep(1);
  /* Round 1 end */

  if (ec_computation2(group, t, n, qual, A, s_j, index, complaints_j) != BN_SUCCESS) goto err;

  /* Round 2 start */
  for (size_t i = 0; i < n; i++)
    if (complaints_j[i]) {
      send_pub((data_t) { COMPLAINT, i, index, NULL });
    }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      complaints[i][j] = false;
  {
    data_t data;
    while (receive_pub(&data) == RECEIVE_SUCCESS) { /* check error val */
      switch (data.type) {
        case COMPLAINT:
          complaints[data.x][data.y] = true;
          break;

        default:
          /* panic */
          goto err;
      }
    }
  }

  /* Ensure everyone has finished reading. */
  sleep(1);
  /* Round 2 end */

  if (ec_computation3(group, n, complaints[index], s_i, reveals_i) != BN_SUCCESS) goto err;

  /* Round 3 start */
  for (size_t j = 0; j < n; j++) {
    if (reveals_i[j] != NULL) {
      send_pub((data_t) { REVEAL, index, j, reveals_i[j] });
    }
  }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

  {
    data_t data;
    while (receive_pub(&data) != RECEIVE_END) { /* check error val */
      switch (data.type) {
        case REVEAL:
          reveals[data.x][data.y] = data.n;
          break;

        default:
          /* panic */
          goto err;
      }
    }
  }
  /* Round 3 end */

  /* Final computations */
  if (share == NULL) goto err;
  for (size_t k = 0; k <= t; k++)
    if (pub_val[k] == NULL) goto err;

  if (ec_computation4(group, t, n, qual, A, s_j, complaints, reveals, index, qual_prime, pub_val, share) != BN_SUCCESS) goto err;

  printf("P_%ld calculates public value: y=", index);
  if (EC_print_fp(group, pub_val[0], stdout) != BN_SUCCESS) goto err;
  printf("\n");
  for (size_t k = 1 ; k <= t; k++) {
    printf("P_%ld calculates public verification value: A_%ld=", index, k);
    if (EC_print_fp(group, pub_val[k], stdout) != BN_SUCCESS) goto err;
    printf("\n");
  }
  printf("P_%ld calculates its share of the secret: s_%ld=", index, index);
  if (BN_print_fp(stdout, share) != BN_SUCCESS) goto err;
  printf("\n");
  printf("P_%ld's additive component of the secret is: z_%ld=", index, index);
  if (BN_print_fp(stdout, z_i) != BN_SUCCESS) goto err;
  printf("\n");

  printf("The qualified parties are: { ");
  for (size_t i = 0; i < n; i++)
    if (qual_prime[i])
      printf("%ld, ", i);
  printf("}\n");

  bool equal;
  if (ec_verify_equality(&equal, group, t, pub_val, share, index) == BN_FAILURE) goto err;
  if (equal) {
    printf("Private share matches public verification value.\n");
  } else {
    printf("Private share DOES NOT match public verification value.\n");
  }

  pk->group = group;
  pk->t = t;
  pk->n = n;
  pk->y = EC_POINT_dup(pub_val[0], group.real_group);
  if (pk->y == NULL) goto err;
  if (pk->qual == NULL) goto err;
  for (size_t i = 0; i < n; i++)
    pk->qual[i] = qual_prime[i];
  if (pk->y_shares == NULL) goto err;
  for (size_t i = 0; i < n; i++)
    if (qual_prime[i]) {
      pk->y_shares[i] = EC_POINT_dup(A[i][0], group.real_group);
      if (pk->y_shares[i] == NULL) goto err;
    }
  pk->index = index;
  pk->z_i = BN_dup(z_i);
  if (pk->z_i == NULL) goto err;
  if (pk->s_j == NULL) goto err;
  for (size_t i = 0; i < n; i++)
    if (qual_prime[i]) {
      pk->s_j[i] = BN_dup(complaints[i][index] ? reveals[i][index] : s_j[i]);
      if (pk->s_j[i] == NULL) goto err;
    }

  for (size_t k = 0; k <= t; k++)
    EC_POINT_clear_free(A_i[k]);
  for (size_t j = 0; j < n; j++)
    if (qual[j])
      BN_free(s_i[j]);
  BN_free(z_i);
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      for (size_t k = 0; k <= t; k++)
        EC_POINT_clear_free(A[i][k]);
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      BN_free(s_j[i]);
  for (size_t j = 0; j < n; j++)
    BN_free(reveals_i[j]);
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      BN_free(reveals[i][j]);
  for (size_t k = 0; k <= t; k++)
    EC_POINT_clear_free(pub_val[k]);

  return BN_SUCCESS;

  err:
  for (size_t k = 0; k <= t; k++)
    EC_POINT_clear_free(A_i[k]);
  for (size_t j = 0; j < n; j++)
    if (qual[j])
      BN_free(s_i[j]);
  BN_free(z_i);
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      for (size_t k = 0; k <= t; k++)
        EC_POINT_clear_free(A[i][k]);
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      BN_free(s_j[i]);
  for (size_t j = 0; j < n; j++)
    BN_free(reveals_i[j]);
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      BN_free(reveals[i][j]);
  for (size_t k = 0; k <= t; k++)
    EC_POINT_clear_free(pub_val[k]);

  if (pk->y_shares != NULL) {
    for (size_t i = 0; i < n; i++)
      EC_POINT_clear_free(pk->y_shares[i]);
    free(pk->y_shares);
  }
  if (pk->s_j != NULL) {
    for (size_t i = 0; i < n; i++)
      BN_free(pk->s_j[i]);
    free(pk->s_j);
  }

  return BN_FAILURE;
}
