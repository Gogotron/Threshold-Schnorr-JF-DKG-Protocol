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

int interpol(BIGNUM* res, BIGNUM* index[], BIGNUM* values[], size_t n, BIGNUM* q) {
  BN_CTX* ctx = BN_CTX_new();
  BIGNUM* poly = BN_new();
  BIGNUM* sub_den = BN_new();
  BIGNUM* den = BN_new();
  BIGNUM* neg = BN_new();
  BIGNUM* BN_zero = BN_new();

  if (ctx == NULL) goto err;

  for (size_t i = 0; i < n; i++)
  {
    if (BN_one(poly) != BN_SUCCESS) goto err;
    for (size_t j = 0; j < n; j++)
    {
      if (i != j)
      {
        if (BN_mod_sub(sub_den, index[i], index[j], q, ctx) != BN_SUCCESS) goto err;
        printf("sub_den = ");
        BN_print_fp(stdout, sub_den);
        printf("\n");

        if (BN_mod_inverse(den, sub_den, q, ctx) == NULL) goto err;
        printf("den = ");
        BN_print_fp(stdout, den);
        printf("\n");

        /*printf("0 = ");
        BN_print_fp(stdout, BN_zero);
        printf("\n");*/

        printf("index = ");
        BN_copy(neg, index[j]);
        BN_print_fp(stdout, neg);
        printf("\n");
        /*BN_set_negative(neg, 1);
        BN_mod_add(neg, neg, q, q, ctx);
        BN_print_fp(stdout, neg);
        printf("\n");*/

        if (BN_mod_sub(neg, BN_zero, neg, q, ctx) != BN_SUCCESS) goto err;
        printf("neg = ");
        BN_print_fp(stdout, neg);
        printf("\n");

        if (BN_mod_mul(poly, poly, neg, q, ctx) != BN_SUCCESS) goto err;
        if (BN_mod_mul(poly, poly, den, q, ctx) != BN_SUCCESS) goto err;
        //BN_set_negative(neg, 0);
      }
    }
    if (BN_mod_mul(poly, poly, values[i], q, ctx) != BN_SUCCESS) goto err;
    if (BN_mod_add(res, res, poly, q, ctx) != BN_SUCCESS) goto err;
  }

  BN_CTX_free(ctx);
  BN_free(poly);
  BN_free(sub_den);
  BN_free(den);
  BN_free(neg);
  BN_free(BN_zero);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);
  BN_free(poly);
  BN_free(sub_den);
  BN_free(den);
  BN_free(neg);
  BN_free(BN_zero);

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


int verify_equality(bool* equal, group_t group, size_t t, BIGNUM* A[t+1], BIGNUM* s, size_t j) {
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


int round1(group_t group, size_t t, size_t n, BIGNUM* A[t+1], BIGNUM* s[n], BIGNUM* z) {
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


int round2(group_t group, size_t t, size_t n, BIGNUM* A[n][t+1], BIGNUM* s[n], size_t j, bool complaints[n]) {
  for (size_t i = 0; i < n; i++) {
    bool equal;
    if (verify_equality(&equal, group, t, A[i], s[i], j) == BN_FAILURE) goto err;

    complaints[i] = !equal;
  }

  return BN_SUCCESS;

  err:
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


int round4(group_t group, size_t t, size_t n, BIGNUM* A[n][t+1], BIGNUM* s[n], bool complaints[n][n], BIGNUM* reveals[n][n], size_t j, bool qual[n], BIGNUM* pub_val[t+1], BIGNUM* share) {
  BN_CTX* ctx = BN_CTX_new();

  if (ctx == NULL) goto err;

  /* Compute the set QUAL */
  for (size_t i = 0; i < n; i++) {
    qual[i] = true;

    for (size_t j = 0; j < n; j++) {
      if (complaints[i][j]) {
        if (reveals[i][j] == NULL) {
          /* disqual */
          qual[i] = false;
          break;
        }

        bool equal;
        if (verify_equality(&equal, group, t, A[i], reveals[i][j], j) == BN_FAILURE) goto err;

        if (!equal) {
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
      if(BN_mod_add(share, share, complaints[i][j] ? reveals[i][j] : s[i], group.q, ctx) != BN_SUCCESS) goto err;
    }
  }

  BN_CTX_free(ctx);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);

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


int jf_dkg(group_t group, size_t t, size_t n, bool qual[n], size_t index, private_key_t* pk) {
  {
  /* Round 1 */
  BIGNUM* A_i[t+1];
  BIGNUM* s_i[n];
  for (size_t k = 0; k <= t; k++) {
    A_i[k] = BN_new();
    if (A_i[k] == NULL) goto err;
  }
  for (size_t j = 0; j < n; j++) {
    s_i[j] = BN_new();
    if (s_i[j] == NULL) goto err;
  }
  BIGNUM* z_i = BN_new();
  if (z_i == NULL) goto err;

  if (round1(group, t, n, A_i, s_i, z_i) != BN_SUCCESS) goto err;

  for (size_t k = 0; k <= t; k++) {
    if (send_pub((data_t) { VERIF, index, k, A_i[k] }) == SEND_ERR) goto err;
  }
  for (size_t j = 0; j < n; j++) {
    if (rand() % HONESTY_FACTOR != 0) {
      /* Honest */
      if (send_priv((data_t) { SHARE, index, j, s_i[j] }, j) == SEND_ERR) goto err;
    } else {
      /* Dishonest. */
      if (send_priv((data_t) { SHARE, index, j, s_i[(j+1)%n] }, j) == SEND_ERR) goto err;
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
          goto err;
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
        goto err;
    }
  }

  /* Ensure everyone has finished reading. */
  sleep(1);

  /* Round 2 */
  bool complaints_j[n];

  if (round2(group, t, n, A, s_j, index, complaints_j) != BN_SUCCESS) goto err;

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
          goto err;
      }
    }
  }

  /* Ensure everyone has finished reading. */
  sleep(1);

  /* Round 3 */
  BIGNUM* reveals_i[n];
  for (size_t j = 0; j < n; j++)
    reveals_i[j] = NULL;

  if (round3(n, complaints[index], s_i, reveals_i) != BN_SUCCESS) goto err;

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
          goto err;
      }
    }
  }

  /* Final computations */
  bool qual_prime[n];
  BIGNUM* pub_val[t+1];
  BIGNUM* share;

  share = BN_new();
  if (share == NULL) goto err;
  for (size_t k = 0; k <= t; k++) {
    pub_val[k] = BN_new();
    if (pub_val[k] == NULL) goto err;
  }

  if (round4(group, t, n, A, s_j, complaints, reveals, index, qual_prime, pub_val, share) != BN_SUCCESS) goto err;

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
  pk->y = pub_val[0];
  pk->qual = qual_prime;
  pk->y_shares = malloc(sizeof(BIGNUM*) * n);
  for (size_t i = 0; i < n; i++)
    if (qual_prime[i])
      pk->y_shares[i] = A[i][0];
  pk->index = index;
  pk->z_i = z_i;
  pk->s_j = malloc(sizeof(BIGNUM*) * n);
  for (size_t i = 0; i < n; i++)
    if (qual_prime[i])
      pk->s_j[i] = complaints[i][index] ? reveals[i][index] : s_j[i];

  }

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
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
  BIGNUM* z_i = BN_new();
  if (z_i == NULL) return EXIT_FAILURE;

  if (round1(group, t, n, A_i, s_i, z_i) != BN_SUCCESS) return EXIT_FAILURE;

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

  if (round2(group, t, n, A, s_j, index, complaints_j) != BN_SUCCESS) return EXIT_FAILURE;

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
  bool qual[n];
  BIGNUM* pub_val[t+1];
  BIGNUM* share;

  share = BN_new();
  if (share == NULL) return EXIT_FAILURE;
  for (size_t k = 0; k <= t; k++) {
    pub_val[k] = BN_new();
    if (pub_val[k] == NULL) return EXIT_FAILURE;
  }

  if (round4(group, t, n, A, s_j, complaints, reveals, index, qual, pub_val, share) != BN_SUCCESS) return EXIT_FAILURE;

  printf("P_%ld calculates public value: y=", index);
  if (BN_print_fp(stdout, pub_val[0]) != BN_SUCCESS) return EXIT_FAILURE;
  printf("\n");
  for (size_t k = 1 ; k <= t; k++) {
    printf("P_%ld calculates public verification value: A_%ld=", index, k);
    if (BN_print_fp(stdout, pub_val[k]) != BN_SUCCESS) return EXIT_FAILURE;
    printf("\n");
  }
  printf("P_%ld calculates its share of the secret: s_%ld=", index, index);
  if (BN_print_fp(stdout, share) != BN_SUCCESS) return EXIT_FAILURE;
  printf("\n");
  printf("P_%ld's additive component of the secret is: z_%ld=", index, index);
  if (BN_print_fp(stdout, z_i) != BN_SUCCESS) return EXIT_FAILURE;
  printf("\n");

  printf("The qualified parties are: { ");
  for (size_t i = 0; i < n; i++)
    if (qual[i])
      printf("%ld, ", i);
  printf("}\n");

  bool equal;
  if (verify_equality(&equal, group, t, pub_val, share, index) == BN_FAILURE) return EXIT_FAILURE;
  if (equal) {
    printf("Private share matches public verification value.\n");
  } else {
    printf("Private share DOES NOT match public verification value.\n");
  }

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

  //BIGNUM* base[3] = {(BIGNUM*) 1, (BIGNUM*) 2, (BIGNUM*) 3};
  //BIGNUM* values[3] = {(BIGNUM*) 4, (BIGNUM*) 4, (BIGNUM*) 1};
  BIGNUM* hopeone = BN_new();
  BIGNUM* seven = BN_new();
  /*BIGNUM* one = BN_new();
  BIGNUM* two = BN_new();
  BIGNUM* three = BN_new();
  BIGNUM* four = BN_new();*/

  const char *s = "7";
  const char *un = "1";
  const char *deux = "2";
  const char *trois = "3";
  const char *quatre = "6";

  BIGNUM* base[3];
  BIGNUM* values[3];
  for (int i = 0; i < 3; i++)
  {
    base[i] = BN_new();
    if (base[i] == NULL) return EXIT_FAILURE;
    values[i] = BN_new();
    if (values[i] == NULL) return EXIT_FAILURE;
  }
  
  if (BN_hex2bn(&seven, s) != BN_SUCCESS) return EXIT_FAILURE;
  if (BN_hex2bn(&base[0], un) != BN_SUCCESS) return EXIT_FAILURE;
  if (BN_hex2bn(&base[1], deux) != BN_SUCCESS) return EXIT_FAILURE;
  if (BN_hex2bn(&base[2], trois) != BN_SUCCESS) return EXIT_FAILURE;
  if (BN_hex2bn(&values[0], quatre) != BN_SUCCESS) return EXIT_FAILURE;
  if (BN_hex2bn(&values[1], quatre) != BN_SUCCESS) return EXIT_FAILURE;
  if (BN_hex2bn(&values[2], trois) != BN_SUCCESS) return EXIT_FAILURE;

  //BIGNUM* base[] = { one, two, three };

  //BIGNUM* values[] = { four, four, one };

  BN_print_fp(stdout, seven);
  BN_print_fp(stdout, base[0]);

  interpol(hopeone, base, values, (size_t) 3, seven);
  //printf("here");

  if (BN_print_fp(stdout, hopeone) != BN_SUCCESS) return EXIT_FAILURE;

  /*BN_free(hopeone);
  BN_free(seven);
  for (int i = 0; i < 3; i++)
  {
    BN_free(base[i]);
    BN_free(values[i]);
  }*/

  return EXIT_SUCCESS;
}
