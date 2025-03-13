#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>

#include "dkg.h"
#include "network.h"
#include "poly.h"


#define BN_SUCCESS 1
#define BN_FAILURE 0
#define SIGN_FAILURE -1

#define HONESTY_FACTOR 7


BIGNUM* randnum(BIGNUM* p) {
  BIGNUM* r = BN_new();
  BN_rand_range(r, p);
  return r;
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


int key_save(private_key_t pk, char* filename) {
  FILE* fp = fopen(filename, "w");
  if (fp == NULL) goto err;

  BN_print_fp(fp, pk.group.p);
  fprintf(fp, "\n");
  BN_print_fp(fp, pk.group.q);
  fprintf(fp, "\n");
  BN_print_fp(fp, pk.group.g);
  fprintf(fp, "\n");
  fprintf(fp, "%ld\n", pk.n);
  fprintf(fp, "%ld\n", pk.t);
  BN_print_fp(fp, pk.y);
  fprintf(fp, "\n");
  for (size_t i = 0; i < pk.n; i++)
    fprintf(fp, "%d ", pk.qual[i]);
  fprintf(fp, "\n");
  for (size_t i = 0; i < pk.n; i++)
    if (pk.qual[i]) {
      BN_print_fp(fp, pk.y_shares[i]);
      fprintf(fp, "\n");
    }
  fprintf(fp, "%ld\n", pk.index);
  BN_print_fp(fp, pk.z_i);
  fprintf(fp, "\n");
  for (size_t i = 0; i < pk.n; i++)
    if (pk.qual[i]) {
      BN_print_fp(fp, pk.s_j[i]);
      fprintf(fp, "\n");
    }

  fclose(fp);

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


int key_load(private_key_t* pk, char* filename) {
  FILE* fp = fopen(filename, "r");
  if (fp == NULL) goto err;

  char line[4096];

  pk->group.p = BN_new();
  fgets(line, 4096, fp);
  BN_hex2bn(&pk->group.p, line);

  pk->group.q = BN_new();
  fgets(line, 4096, fp);
  BN_hex2bn(&pk->group.q, line);

  pk->group.g = BN_new();
  fgets(line, 4096, fp);
  BN_hex2bn(&pk->group.g, line);

  fscanf(fp, "%ld\n", &pk->n);

  fscanf(fp, "%ld\n", &pk->t);

  pk->y = BN_new();
  fgets(line, 4096, fp);
  BN_hex2bn(&pk->y, line);

  pk->qual = malloc(sizeof(bool) * pk->n);
  for (size_t i = 0; i < pk->n; i++) {
    int b_int;
    fscanf(fp, "%d ", &b_int);
    pk->qual[i] = b_int;
  }

  pk->y_shares = malloc(sizeof(BIGNUM*) * pk->n);
  for (size_t i = 0; i < pk->n; i++)
    if (pk->qual[i]) {
      pk->y_shares[i] = BN_new();
      fgets(line, 4096, fp);
      BN_hex2bn(&pk->y_shares[i], line);
    }

  fscanf(fp, "%ld\n", &pk->index);

  pk->z_i = BN_new();
  fgets(line, 4096, fp);
  BN_hex2bn(&pk->z_i, line);

  pk->s_j = malloc(sizeof(BIGNUM*) * pk->n);
  for (size_t i = 0; i < pk->n; i++)
    if (pk->qual[i]) {
      pk->s_j[i] = BN_new();
      fgets(line, 4096, fp);
      BN_hex2bn(&pk->s_j[i], line);
    }

  fclose(fp);

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


int hash(const unsigned char* message, size_t message_len, BIGNUM* num, BIGNUM** ret) {
  EVP_MD_CTX* mdctx = NULL;
  unsigned char* digest = NULL;
  unsigned char num_bits[BN_num_bytes(num)];

  mdctx = EVP_MD_CTX_new();
  if (mdctx == NULL) goto err;
  if (EVP_DigestInit_ex(mdctx, EVP_sha512(), NULL) != BN_SUCCESS) goto err;

  size_t num_bits_len = BN_bn2bin(num, num_bits);
  if (EVP_DigestUpdate(mdctx, num_bits, num_bits_len) != BN_SUCCESS) goto err;
  if (EVP_DigestUpdate(mdctx, message, message_len) != BN_SUCCESS) goto err;

  digest = (unsigned char *) OPENSSL_malloc(EVP_MD_size(EVP_sha512()));
  if (digest == NULL) goto err;
  unsigned int digest_len;
  if (EVP_DigestFinal_ex(mdctx, digest, &digest_len) != BN_SUCCESS) goto err;

  if (BN_bin2bn(digest, digest_len, *ret) == NULL) goto err;

  EVP_MD_CTX_free(mdctx);
  OPENSSL_free(digest);

  return BN_SUCCESS;

  err:
  EVP_MD_CTX_free(mdctx);
  OPENSSL_free(digest);

  return BN_FAILURE;
}



int verify_equality(group_t group, BIGNUM* s_i, BIGNUM* y_i, BIGNUM* r_i, BIGNUM* c, bool* equal) {
  BN_CTX* ctx = BN_CTX_new();
  BIGNUM* LHS = BN_new();
  BIGNUM* RHS = BN_new();

  if (BN_mod_exp(LHS, group.g, s_i, group.p, ctx) != BN_SUCCESS) goto err;
  if (BN_mod_exp(RHS, y_i, c, group.p, ctx) != BN_SUCCESS) goto err;
  if (BN_mod_mul(RHS, RHS, r_i, group.p, ctx) != BN_SUCCESS) goto err;

  *equal = BN_cmp(LHS, RHS) == 0;

  BN_CTX_free(ctx);
  BN_free(LHS);
  BN_free(RHS);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);
  BN_free(LHS);
  BN_free(RHS);

  return BN_FAILURE;
}


typedef struct signature_t {
  BIGNUM* c;
  BIGNUM* s;
} signature_t;


int signature_save(signature_t sign, char* filename) {
  FILE* fp = fopen(filename, "w");
  if (fp == NULL) goto err;

  BN_print_fp(fp, sign.c);
  fprintf(fp, "\n");
  BN_print_fp(fp, sign.s);

  fclose(fp);

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


int signature_load(signature_t* sign, char* filename) {
  FILE* fp = fopen(filename, "r");
  if (fp == NULL) goto err;

  char line[4096];

  sign->c = BN_new();
  fgets(line, 4096, fp);
  BN_hex2bn(&sign->c, line);

  sign->s = BN_new();
  fgets(line, 4096, fp);
  BN_hex2bn(&sign->s, line);

  fclose(fp);

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


int schnorr_sign(private_key_t pk, const unsigned char* message, size_t message_len, signature_t* signature) {
  BIGNUM* s[pk.n];
  bool qual[pk.n];

  BIGNUM* z_s[pk.n][pk.n];
  BIGNUM* u_s[pk.n][pk.n];

  BIGNUM* z[pk.n];
  BIGNUM* u[pk.n];

  for (size_t i = 0; i < pk.n; i++)
    s[i] = NULL;

  resynchronize(pk.n, pk.qual);

  private_key_t pk_prime; /* r_i, u_i, r */
  if (jf_dkg(pk.group, pk.t, pk.n, pk.qual, pk.index, &pk_prime) == BN_FAILURE) goto err;
  if (!pk_prime.qual[pk.index]) return SIGN_FAILURE;

  sleep(1);

  BIGNUM* c = BN_new();
  if (hash(message, message_len, pk_prime.y, &c) != BN_SUCCESS) goto err;

  BN_CTX* ctx = BN_CTX_new();

  BIGNUM* s_i = BN_new();
  BN_mod_mul(s_i, c, pk.z_i, pk.group.q, ctx);
  BN_mod_add(s_i, pk_prime.z_i, s_i, pk.group.q, ctx);

  if (rand() % HONESTY_FACTOR != 0) {
    if (send_pub((data_t) { SHARE, pk.index, 0, s_i }) != SEND_SUCCESS) goto err;
  } else {
    if (send_pub((data_t) { SHARE, pk.index, 0, randnum(pk.group.p) }) != SEND_SUCCESS) goto err;
  }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

  for (size_t i = 0; i < pk.n; i++) {
    if (!pk_prime.qual[i]) continue;
    data_t data;
    while (receive_pub(&data) == RECEIVE_END);  /* check error values */
    if (data.type != SHARE) goto err;
    s[data.x] = data.n;
  }

  /* Ensure everyone has finished reading. */
  sleep(1);

  for (size_t i = 0; i < pk.n; i++)
    qual[i] = false;
  for (size_t i = 0 ; i < pk.n; i++) {
    if (!pk_prime.qual[i]) continue;
    bool equal;
    if (verify_equality(pk.group, s[i], pk.y_shares[i], pk_prime.y_shares[i], c, &equal) != BN_SUCCESS) goto err;
    qual[i] = equal;
  }

  for (size_t i = 0 ; i < pk.n; i++) {
    if (!pk.qual[i]) continue;
    /* QUAL */
    if (pk_prime.qual[i]) continue;
    /* QUAL \ QUAL' */
    if (!(pk.qual[i] && !pk_prime.qual[i])) goto err;
    send_pub((data_t) { REVEAL, i, pk.index, pk.s_j[i] });
  }
  for (size_t i = 0 ; i < pk.n; i++) {
    if (!pk_prime.qual[i]) continue;
    /* QUAL' */
    if (qual[i]) continue;
    /* QUAL' \ QUAL'' */
    if (!(pk_prime.qual[i] && !qual[i])) goto err;
    send_pub((data_t) { REVEAL, i, pk.index, pk.s_j[i] });
    send_pub((data_t) { REVEAL, i, pk.index, pk_prime.s_j[i] });
  }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

  for (size_t i = 0 ; i < pk.n; i++) {
    z[i] = NULL;
    u[i] = NULL;
    for (size_t j = 0 ; j < pk.n; j++) {
      z_s[i][j] = NULL;
      u_s[i][j] = NULL;
    }
  }

  data_t data;
  while (receive_pub(&data) == RECEIVE_SUCCESS) {
    /* check error values */
    if (data.type != REVEAL) goto err;

    if (z_s[data.x][data.y] == NULL)
      z_s[data.x][data.y] = data.n;
    else
      u_s[data.x][data.y] = data.n;
  }

  /* Ensure everyone has finished reading. */
  sleep(1);

  for (size_t i = 0 ; i < pk.n; i++) {
    if (!pk.qual[i]) continue;
    if (qual[i]) continue;
    /* QUAL \ QUAL'' */

    size_t count = 0;
    for (size_t j = 0 ; j < pk.n; j++)
      if (z_s[i][j] != NULL)
        count++;
    if (count <= pk.t) return SIGN_FAILURE; /* cannot reconstruct */

    z[i] = BN_new();
    if (z[i] == NULL) goto err;
    if (interpol(z[i], pk.n, z_s[i], pk.group.q) != BN_SUCCESS) goto err;

    printf("z_%ld = ", i);
    BN_print_fp(stdout, z[i]);
    printf("\n");
  }

  for (size_t i = 0 ; i < pk.n; i++) {
    if (!pk_prime.qual[i]) continue;
    if (qual[i]) continue;
    /* QUAL' \ QUAL'' */

    size_t count = 0;
    for (size_t j = 0 ; j < pk.n; j++)
      if (u_s[i][j] != NULL)
        count++;
    if (count <= pk.t) return SIGN_FAILURE; /* cannot reconstruct */

    u[i] = BN_new();
    if (u[i] == NULL) goto err;
    if (interpol(u[i], pk.n, u_s[i], pk.group.q) != BN_SUCCESS) goto err;

    printf("u_%ld = ", i);
    BN_print_fp(stdout, u[i]);
    printf("\n");
  }

  for (size_t i = 0 ; i < pk.n; i++) {
    for (size_t j = 0 ; j < pk.n; j++) {
      if (z_s[i][j] != NULL) {
        printf("z_{%ld,%ld} = ", i, j);
        BN_print_fp(stdout, z_s[i][j]);
        printf("\n");
      }
      if (u_s[i][j] != NULL) {
        printf("u_{%ld,%ld} = ", i, j);
        BN_print_fp(stdout, u_s[i][j]);
        printf("\n");
      }
    }
  }

  /* Final s_i */
  for (size_t i = 0 ; i < pk.n; i++) {
    if (!pk.qual[i]) continue;
    if (qual[i]) continue;
    /* QUAL \ QUAL'' */

    if (s[i] == NULL) {
      s[i] = BN_new();
      if (s[i] == NULL) goto err;
    }

    if(BN_mod_mul(s[i], c, z[i], pk.group.q, ctx) != BN_SUCCESS) goto err;

    if (pk_prime.qual[i])
      /* QUAL' \ QUAL'' */
      if (BN_mod_add(s[i], s[i], u[i], pk.group.q, ctx) != BN_SUCCESS) goto err;
  }

  BIGNUM* sign = BN_new();
  for (size_t i = 0 ; i < pk.n; i++) {
    if (!pk.qual[i]) continue;
    if (BN_mod_add(sign, sign, s[i], pk.group.q, ctx) != BN_SUCCESS) goto err;
  }

  *signature = (signature_t) { c, sign };

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


int schnorr_verify(public_key_t pk, const unsigned char* message, size_t message_len, signature_t sign, bool* valid) {
  BN_CTX* ctx = BN_CTX_new();
  BIGNUM* r = BN_new();
  BIGNUM* y_inv_c = BN_new();

  if (BN_mod_exp(r, pk.group.g, sign.s, pk.group.p, ctx) != BN_SUCCESS) goto err;

  if (BN_mod_exp(y_inv_c, pk.y, sign.c, pk.group.p, ctx) != BN_SUCCESS) goto err;
  if (BN_mod_inverse(y_inv_c, y_inv_c, pk.group.p, ctx) == NULL) goto err;

  if (BN_mod_mul(r, r, y_inv_c, pk.group.p, ctx) != BN_SUCCESS) goto err;

  BIGNUM* c = BN_new();
  if (hash(message, message_len, r, &c) != BN_SUCCESS) goto err;

  *valid = BN_cmp(c, sign.c) == 0;

  BN_CTX_free(ctx);
  BN_free(r);
  BN_free(y_inv_c);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);
  BN_free(r);
  BN_free(y_inv_c);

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

  bool qual[n];
  for (size_t i = 0; i < n; i++)
    qual[i] = true;

  size_t index;
  initialize(&index, n, true, qual);
  printf("%ld\n", index);

  private_key_t pk;
  if (jf_dkg(group, t, n, qual, index, &pk) == BN_FAILURE) return EXIT_FAILURE;

  {
    char filename[100];
    snprintf(filename, 100, "priv-key_%ld", index);
    key_save(pk, filename);
    key_load(&pk, filename);
  }

  sleep(1);

  //BIGNUM* m = BN_new();
  //if (m == NULL) return EXIT_FAILURE;
  //if (BN_rand_range(m, group.q) != BN_SUCCESS) return EXIT_FAILURE;
  unsigned char message[15] = "hello world!";

  if (!pk.qual[index]) return EXIT_SUCCESS;

  signature_t signature;
  int ret = schnorr_sign(pk, message, 15, &signature);
  if (ret == BN_FAILURE) return EXIT_FAILURE;
  if (ret == SIGN_FAILURE) return EXIT_SUCCESS;

  printf("Signature: ");
  BN_print_fp(stdout, signature.c);
  printf(", ");
  BN_print_fp(stdout, signature.s);
  printf("\n");

  {
    char filename[100];
    snprintf(filename, 100, "signature_%ld", index);
    signature_save(signature, filename);
    signature_load(&signature, filename);
  }

  public_key_t pub_key = {
    pk.group,
    pk.n,
    pk.t,
    pk.y,
    pk.qual
  };

  bool valid;
  if(schnorr_verify(pub_key, message, 15, signature, &valid) != BN_SUCCESS) return EXIT_FAILURE;

  if (valid)
    printf("Signature is valid!\n");
  else
    printf("Signature is NOT valid!\n");

  return EXIT_SUCCESS;
}
