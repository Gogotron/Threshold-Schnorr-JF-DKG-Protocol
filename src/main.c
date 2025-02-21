#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <endian.h>

#include "network.h"


#define BN_SUCCESS 1
#define BN_FAILURE 0

/* For testing purposes, we induce some dishonesty. */
#define HONESTY_FACTOR 7


typedef struct group_t {
  BIGNUM* p;
  BIGNUM* q;
  BIGNUM* g;
} group_t;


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


/* Evaluate poly of degree d at value. */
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


/* Depending on whether we're in big endian or little endian, we use the corresponding (le)bin2bn function. */
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
int size2bn (BIGNUM* res, size_t n) {
  return BN_lebin2bn((unsigned char*) &n, sizeof(size_t), res) != NULL ? BN_SUCCESS : BN_FAILURE;
}
#else
int size2bn (BIGNUM* res, size_t n) {
  return BN_bin2bn((unsigned char*) &n, sizeof(size_t), res) != NULL ? BN_SUCCESS : BN_FAILURE;
}
#endif


int round1(group_t group, size_t t, size_t n, BIGNUM* A[t+1], BIGNUM* s[n]) {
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

  /* Compute A_ik */
  for (size_t k = 0; k <= t; k++) {
    /* A_ik = g ^ a_ik mod p */
    if (BN_mod_exp(A_k, group.g, poly[k], group.p, ctx) != BN_SUCCESS) goto err;
    /* Broadcast A_ik */
    if (BN_copy(A[k], A_k) == NULL) goto err;
  }

  /* Compute s_ij */
  for (size_t j = 1; j <= n; j++) {
    /* s_ij = f_i(j) mod q */
    if (size2bn(BN_j, j) != BN_SUCCESS) goto err;
    if (horner(s_j, poly, t, BN_j, group.q) != BN_SUCCESS) goto err;
    /* Send s_ij secretly */
    if (BN_copy(s[j-1], s_j) == NULL) goto err;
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


int round2(group_t group, size_t t, size_t n, BIGNUM* A[n][t+1], BIGNUM* s[n], size_t j, bool complaints[n]) {
  BN_CTX* ctx = BN_CTX_new();
  BIGNUM* BN_j = BN_new();
  BIGNUM* LHS = BN_new();
  BIGNUM* RHS = BN_new();
  BIGNUM* exponent = BN_new();
  BIGNUM* power = BN_new();

  if (ctx == NULL) goto err;
  if (BN_j == NULL) goto err;
  if (LHS == NULL) goto err;
  if (RHS == NULL) goto err;
  if (exponent == NULL) goto err;
  if (power == NULL) goto err;

  if (size2bn(BN_j, j) != BN_SUCCESS) goto err;

  for (size_t i = 0; i < n; i++) {
    /* Verfify equality (3) and broadcast any complaints. */
    /* LHS = g ^ s_ij mod p */
    if (BN_mod_exp(LHS, group.g, s[i], group.p, ctx) != BN_SUCCESS) goto err;

    if (BN_one(RHS) != BN_SUCCESS) goto err;
    if (BN_one(exponent) != BN_SUCCESS) goto err;
    for (size_t k = 0; k <= t; k++) {
      /* Consecutive multiplication of (A_ik)^(j^k) terms */
      /* power = (A_ik)^(j^k) */
      if (BN_mod_exp(power, A[i][k], exponent, group.p, ctx) != BN_SUCCESS) goto err;
      /* RHS *= power */
      if (BN_mod_mul(RHS, RHS, power, group.p, ctx) != BN_SUCCESS) goto err;

      /* exponent *= j */
      if (BN_mod_mul(exponent, exponent, BN_j, group.q, ctx) != BN_SUCCESS) goto err;
    }

    /* Check equality (3) LHS=RHS. */
    if (BN_cmp(LHS, RHS) != 0) {
      /* Complaint */
      complaints[i] = true;
    }
  }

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


int round3(size_t n, bool complaints[n], BIGNUM* s[n], BIGNUM* reveals[n]) {
  for (size_t j = 0; j < n; j++) {
    if (complaints[j]) {
      /* Reveal s_ij */
      if (rand() % HONESTY_FACTOR != 0) {
        /* Honest */
        reveals[j] = s[j];
      } else {
        /* Dishonest */
        reveals[j] = s[(j+1)%n];
      }
    }
  }

  return BN_SUCCESS;
}


int round4(group_t group, size_t t, size_t n, BIGNUM* A[n][t+1], BIGNUM* s[n], bool complaints[n][n], BIGNUM* reveals[n][n], BIGNUM* pub_val[t+1], BIGNUM* share) {
  BN_CTX* ctx = BN_CTX_new();
  BIGNUM* BN_j = BN_new();
  BIGNUM* LHS = BN_new();
  BIGNUM* RHS = BN_new();
  BIGNUM* exponent = BN_new();
  BIGNUM* power = BN_new();

  if (ctx == NULL) goto err;
  if (BN_j == NULL) goto err;
  if (LHS == NULL) goto err;
  if (RHS == NULL) goto err;
  if (exponent == NULL) goto err;
  if (power == NULL) goto err;

  {
    bool qual[n];

    /* Compute the set QUAL */
    for (size_t i = 0; i < n; i++) {
      qual[i] = true;

      for (size_t j = 0; j < n; j++) {
        if (complaints[j][i]) {
          if (reveals[i][j] == NULL) {
            /* disqual */
            qual[i] = false;
            break;
          }

          if (size2bn(BN_j, j) != BN_SUCCESS) goto err;

          /* LHS = g ^ s_ij mod p */
          if (BN_mod_exp(LHS, group.g, reveals[i][j], group.p, ctx) != BN_SUCCESS) goto err;

          if (BN_one(RHS) != BN_SUCCESS) goto err;
          if (BN_one(exponent) != BN_SUCCESS) goto err;
          for (size_t k = 0; k <= t; k++) {
            /* Consecutive multiplication of (A_ik)^(j^k) terms */
            /* power = (A_ik)^(j^k) */
            if (BN_mod_exp(power, A[i][k], exponent, group.p, ctx) != BN_SUCCESS) goto err;
            /* RHS *= power */
            if (BN_mod_mul(RHS, RHS, power, group.p, ctx) != BN_SUCCESS) goto err;

            /* exponent *= j */
            if (BN_mod_mul(exponent, exponent, BN_j, group.q, ctx) != BN_SUCCESS) goto err;
          }

          if (BN_cmp(LHS, RHS) != 0) {
            /* disqual */
            qual[i] = false;
            break;
          }
        }
      }
    }

    /* Compute public A_k values. */
    for (size_t k = 0; k <= t; k++) {
      if (BN_one(pub_val[k]) != BN_SUCCESS) goto err;
      for (size_t i = 0; i < n; i++) {
        if (qual[i]) {
          if(BN_mod_mul(pub_val[k], pub_val[k], A[i][k], group.p, ctx) != BN_SUCCESS) goto err;
        }
      }
    }

    /* Compute private share of the secret. */
    BN_zero(share);
    for (size_t i = 0; i < n; i++) {
      if (qual[i]) {
        if(BN_mod_add(share, share, s[i], group.q, ctx) != BN_SUCCESS) goto err;
      }
    }
  }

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


group_t group_new() {
  group_t group;
  group.p = BN_new();
  group.q = BN_new();
  group.g = BN_new();

  return group;
}


int group_load(group_t* group, char* filename) {
  FILE* fp = NULL;
  char* p_digits = NULL;
  char* q_digits = NULL;
  char* g_digits = NULL;

  fp = fopen(filename, "r");
  if (fp == NULL) goto err;

  /* q divides p-1 and g generates the subgroup of Zp of order q */
  size_t p_length;
  if (getline(&p_digits, &p_length, fp) == -1) goto err;
  if (BN_hex2bn(&group->p, p_digits) == BN_FAILURE) goto err;

  size_t q_length;
  if (getline(&q_digits, &q_length, fp) == -1) goto err;
  if (BN_hex2bn(&group->q, q_digits) == BN_FAILURE) goto err;

  size_t g_length;
  if (getline(&g_digits, &g_length, fp) == -1) goto err;
  if (BN_hex2bn(&group->g, g_digits) == BN_FAILURE) goto err;

  free(p_digits);
  free(q_digits);
  free(g_digits);
  fclose(fp);

  return 1;

  err:
  free(p_digits);
  free(q_digits);
  free(g_digits);
  fclose(fp);

  return 0;
}


void group_free(group_t group) {
  BN_free(group.p);
  BN_free(group.q);
  BN_free(group.g);
}


int main() {
  srand(time(NULL) ^ getpid());

  group_t group = group_new();
  if (group_load(&group, "params.txt") != 1) return EXIT_FAILURE;

  printf("p=");
  if (BN_print_fp(stdout, group.p) != BN_SUCCESS) return EXIT_FAILURE;
  printf("\n");
  printf("q=");
  if (BN_print_fp(stdout, group.q) != BN_SUCCESS) return EXIT_FAILURE;
  printf("\n");
  printf("g=");
  if (BN_print_fp(stdout, group.g) != BN_SUCCESS) return EXIT_FAILURE;
  printf("\n");

  size_t t = 2;
  size_t n = 5;

  printf("t=%ld\n", t);
  printf("n=%ld\n", n);

  size_t index;
  initialize(&index, n);
  printf("%ld\n", index);

  /* Round 1 */
  BIGNUM* A_i[t+1];
  BIGNUM* s_i[n];
  for (size_t k = 0; k <= t; k++) {
    A_i[k] = BN_new();
    if (A_i[k] == NULL) return EXIT_FAILURE;
  }
  for (size_t j = 0; j < n; j++) {
    s_i[j] = BN_new();
    if (s_i[j] == NULL) return EXIT_FAILURE;
  }

  if (round1(group, t, n, A_i, s_i) != BN_SUCCESS) return EXIT_FAILURE;

  for (size_t k = 0; k <= t; k++) {
    if (send_pub((data_t) { VERIF, index, k, A_i[k] }) == SEND_ERR) return EXIT_FAILURE;
  }
  for (size_t j = 0; j < n; j++) {
    if (rand() % HONESTY_FACTOR != 0) {
      /* Honest */
      if (send_priv((data_t) { SHARE, index, j, s_i[j] }, j) == SEND_ERR) return EXIT_FAILURE;
    } else {
      /* Dishonest. */
      if (send_priv((data_t) { SHARE, index, j, s_i[(j+1)%n] }, j) == SEND_ERR) return EXIT_FAILURE;
    }
  }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

  BIGNUM* A[n][t+1];
  BIGNUM* s_j[n];
  for (size_t i = 0; i < n; i++) {
    for (size_t k = 0; k <= t; k++) {
      data_t data;
      while (receive_pub(&data) == RECEIVE_STOP);  /* check error values */
      switch (data.type) {
        case VERIF:
          A[data.x][data.y] = data.n;
          break;

        default:
          /* panic */
          return EXIT_FAILURE;
      }
    }

    data_t data;
    while (receive_priv(&data) == RECEIVE_STOP);
    switch (data.type) {
      case SHARE:
        s_j[data.x] = data.n;
        break;

      default:
        /* panic */
        return EXIT_FAILURE;
    }
  }

  /* Ensure everyone has finished reading. */
  sleep(1);

  /* Round 2 */
  bool complaints_j[n];
  for (size_t i = 0; i < n; i++)
    complaints_j[i] = false;

  if (round2(group, t, n, A, s_j, index+1, complaints_j) != BN_SUCCESS) return EXIT_FAILURE;

  for (size_t i = 0; i < n; i++)
    if (complaints_j[i]) {
      send_pub((data_t) { COMPLAINT, i, index, NULL });
    }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

  bool complaints[n][n];
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      complaints[i][j] = false;
  {
    data_t data;
    while (receive_pub(&data) == RECEIVE_CONTINUE) { /* check error val */
      switch (data.type) {
        case COMPLAINT:
          complaints[data.x][data.y] = true;
          break;

        default:
          /* panic */
          return EXIT_FAILURE;
      }
    }
  }

  /* Ensure everyone has finished reading. */
  sleep(1);

  /* Round 3 */
  BIGNUM* reveals_i[n];
  for (size_t j = 0; j < n; j++)
    reveals_i[j] = NULL;

  if (round3(n, complaints[index], s_i, reveals_i) != BN_SUCCESS) return EXIT_FAILURE;

  for (size_t j = 0; j < n; j++) {
    if (reveals_i[j] != NULL) {
      send_pub((data_t) { SHARE, index, j, reveals_i[j] });
    }
  }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

  BIGNUM* reveals[n][n];
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++)
      reveals[i][j] = NULL;
  {
    data_t data;
    while (receive_pub(&data) != RECEIVE_STOP) { /* check error val */
      switch (data.type) {
        case SHARE:
          reveals[data.x][data.y] = data.n;
          break;

        default:
          /* panic */
          return EXIT_FAILURE;
      }
    }
  }

  /* Final computations */
  BIGNUM* pub_val[t+1];
  BIGNUM* share;

  share = BN_new();
  if (share == NULL) return EXIT_FAILURE;
  for (size_t k = 0; k <= t; k++) {
    pub_val[k] = BN_new();
    if (pub_val[k] == NULL) return EXIT_FAILURE;
  }

  if (round4(group, t, n, A, s_j, complaints, reveals, pub_val, share) != BN_SUCCESS) return EXIT_FAILURE;

  printf("P_%ld calculates public value: y=", index);
  if (BN_print_fp(stdout, pub_val[0]) != BN_SUCCESS) return EXIT_FAILURE;
  printf("\n");
  for (size_t k = 1 ; k <= t; k++) {
    printf("P_%ld calculates public verification value: A_%ld=", index, k);
    if (BN_print_fp(stdout, pub_val[k]) != BN_SUCCESS) return EXIT_FAILURE;
    printf("\n");
  }
  printf("P_%ld calculates its share of the secret: x_%ld=", index, index);
  if (BN_print_fp(stdout, share) != BN_SUCCESS) return EXIT_FAILURE;
  printf("\n");

  printf("The unqualified parties are: { ");
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < n; j++) {
      if (complaints[i][j] && (reveals[i][j] == NULL)) {
        printf("%ld, ", i);
        break;
      }
    }
  printf("}\n");

  //for (size_t i = 0; i < n; i++)
  //  for (size_t k = 0; k <= t; k++)
  //    BN_free(A[i][k]);
  //for (size_t i = 0; i < n; i++)
  //  for (size_t j = 0; j < n; j++)
  //    BN_free(s[i][j]);
  //for (size_t j = 0; j < n; j++)
  //  BN_free(share[j]);
  //for (size_t j = 0; j < n; j++)
  //  for (size_t k = 0; k <= t; k++)
  //    BN_free(pub_val[j][k]);
  //group_free(group);

  //return EXIT_SUCCESS;
}
