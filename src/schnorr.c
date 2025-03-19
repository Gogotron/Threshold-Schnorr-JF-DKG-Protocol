#include "schnorr.h"

#include <stdbool.h>
#include <unistd.h>

#include <err.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>

#include "dkg.h"
#include "network.h"
#include "poly.h"


#define BN_SUCCESS 1
#define BN_FAILURE 0
#define SIGN_FAILURE -1

#define NOT_IMPLEMENTED() {err(EXIT_FAILURE, "not implemented");}


static int hash(const unsigned char* message, size_t message_len, unsigned char* nonce, size_t nonce_len, BIGNUM** ret) {
  EVP_MD_CTX* mdctx = NULL;
  unsigned char* digest = NULL;

  mdctx = EVP_MD_CTX_new();
  if (mdctx == NULL) goto err;
  if (EVP_DigestInit_ex(mdctx, EVP_sha512(), NULL) != BN_SUCCESS) goto err;

  if (EVP_DigestUpdate(mdctx, nonce, nonce_len) != BN_SUCCESS) goto err;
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


static int verify_equality(group_t group, BIGNUM* s_i, BIGNUM* y_i, BIGNUM* r_i, BIGNUM* c, bool* equal) {
  BN_CTX* ctx = NULL;
  BIGNUM* LHS = NULL;
  BIGNUM* RHS = NULL;

  ctx = BN_CTX_new();
  if (ctx == NULL) goto err;
  LHS = BN_new();
  if (LHS == NULL) goto err;
  RHS = BN_new();
  if (RHS == NULL) goto err;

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


static int ec_verify_equality(ec_group_t group, BIGNUM* s_i, EC_POINT* y_i, EC_POINT* r_i, BIGNUM* c, bool* equal) {
  BN_CTX* ctx = NULL;
  EC_POINT* LHS = NULL;
  EC_POINT* RHS = NULL;

  ctx = BN_CTX_new();
  if (ctx == NULL) goto err;
  LHS = EC_POINT_new(group.real_group);
  if (LHS == NULL) goto err;
  RHS = EC_POINT_new(group.real_group);
  if (RHS == NULL) goto err;

  if (EC_POINT_mul(group.real_group, LHS, s_i, NULL, NULL, ctx) != BN_SUCCESS) goto err;
  if (EC_POINT_mul(group.real_group, RHS, NULL, y_i, c, ctx) != BN_SUCCESS) goto err;
  if (EC_POINT_add(group.real_group, RHS, RHS, r_i, ctx) != BN_SUCCESS) goto err;

  int ret = EC_POINT_cmp(group.real_group, LHS, RHS, ctx);
  if (ret == -1) goto err;
  *equal = ret == 0;

  BN_CTX_free(ctx);
  EC_POINT_free(LHS);
  EC_POINT_free(RHS);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);
  EC_POINT_free(LHS);
  EC_POINT_free(RHS);

  return BN_FAILURE;
}


int schnorr_sign(private_key_t pk, const unsigned char* message, size_t message_len, signature_t* signature) {
  bool qual[pk.n];
  BIGNUM* s[pk.n];
  BIGNUM* z[pk.n];
  BIGNUM* u[pk.n];
  BIGNUM* z_s[pk.n][pk.n];
  BIGNUM* u_s[pk.n][pk.n];
  BIGNUM* c = NULL;
  BN_CTX* ctx = NULL;
  BIGNUM* s_i = NULL;
  BIGNUM* sign = NULL;

  for (size_t i = 0; i < pk.n; i++) {
    s[i] = NULL;
    z[i] = NULL;
    u[i] = NULL;
    for (size_t j = 0; j < pk.n; j++) {
      z_s[i][j] = NULL;
      u_s[i][j] = NULL;
    }
  }

  private_key_t pk_prime; /* r_i, u_i, r */
  if (jf_dkg(pk.group, pk.t, pk.n, pk.qual, pk.index, &pk_prime) == BN_FAILURE) goto err;
  if (!pk_prime.qual[pk.index]) return SIGN_FAILURE;

  sleep(1);

  c = BN_new();
  if (c == NULL) goto err;

  {
  unsigned char num_bits[BN_num_bytes(pk_prime.y)];
  size_t num_bits_len = BN_bn2bin(pk_prime.y, num_bits);
  if (hash(message, message_len, num_bits, num_bits_len, &c) != BN_SUCCESS) goto err;
  }

  ctx = BN_CTX_new();
  if (ctx == NULL) goto err;

  s_i = BN_new();
  if (s_i == NULL) goto err;
  if (BN_mod_mul(s_i, c, pk.z_i, pk.group.q, ctx) != BN_SUCCESS) goto err;
  if (BN_mod_add(s_i, pk_prime.z_i, s_i, pk.group.q, ctx) != BN_SUCCESS) goto err;

  if (rand() % HONESTY_FACTOR != 0) {
    if (send_pub((data_t) { SHARE, pk.index, 0, s_i }) != SEND_SUCCESS) goto err;
  } else {
    if (send_pub((data_t) { SHARE, pk.index, 0, randnum(pk.group.q) }) != SEND_SUCCESS) goto err;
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
    if (send_pub((data_t) { REVEAL, i, pk.index, pk.s_j[i] }) != SEND_SUCCESS) goto err;
  }
  for (size_t i = 0 ; i < pk.n; i++) {
    if (!pk_prime.qual[i]) continue;
    /* QUAL' */
    if (qual[i]) continue;
    /* QUAL' \ QUAL'' */
    if (!(pk_prime.qual[i] && !qual[i])) goto err;
    if (send_pub((data_t) { REVEAL, i, pk.index, pk.s_j[i] }) != SEND_SUCCESS) goto err;
    if (send_pub((data_t) { REVEAL, i, pk.index, pk_prime.s_j[i] }) != SEND_SUCCESS) goto err;
  }

  /* Ensure everyone has finished broadcasting. */
  sleep(1);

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
    /* s_i pas bon, reconstruire z_i */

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
    /* s_i pas bon et on a un u_i, reconstruire u_i */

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

  sign = BN_new();
  if (sign == NULL) goto err;
  for (size_t i = 0 ; i < pk.n; i++) {
    if (!pk.qual[i]) continue;
    if (BN_mod_add(sign, sign, s[i], pk.group.q, ctx) != BN_SUCCESS) goto err;
  }

  *signature = (signature_t) { c, sign };

  for (size_t i = 0; i < pk.n; i++) {
    BN_free(s[i]);
    BN_free(z[i]);
    BN_free(u[i]);
    for (size_t j = 0; j < pk.n; j++) {
      BN_free(z_s[i][j]);
      BN_free(u_s[i][j]);
    }
  }
  BN_CTX_free(ctx);
  BN_free(s_i);

  return BN_SUCCESS;

  err:
  for (size_t i = 0; i < pk.n; i++) {
    BN_free(s[i]);
    BN_free(z[i]);
    BN_free(u[i]);
    for (size_t j = 0; j < pk.n; j++) {
      BN_free(z_s[i][j]);
      BN_free(u_s[i][j]);
    }
  }
  BN_CTX_free(ctx);
  BN_free(s_i);

  return BN_FAILURE;
}


int ec_schnorr_sign(ec_private_key_t pk, const unsigned char* message, size_t message_len, signature_t* signature) {
  BIGNUM* s[pk.n];
  bool qual[pk.n];

  unsigned char* r_buff = NULL;

  BIGNUM* z_s[pk.n][pk.n];
  BIGNUM* u_s[pk.n][pk.n];

  BIGNUM* z[pk.n];
  BIGNUM* u[pk.n];

  BN_CTX* ctx = BN_CTX_new();

  for (size_t i = 0; i < pk.n; i++)
    s[i] = NULL;

  ec_private_key_t pk_prime; /* r_i, u_i, r */
  if (ec_jf_dkg(pk.group, pk.t, pk.n, pk.qual, pk.index, &pk_prime) == BN_FAILURE) goto err;
  if (!pk_prime.qual[pk.index]) return SIGN_FAILURE;

  sleep(1);

  BIGNUM* c = BN_new();

  size_t r_buff_len = EC_POINT_point2buf(pk.group.real_group, pk_prime.y, POINT_CONVERSION_COMPRESSED, &r_buff, ctx);
  if (r_buff == NULL) goto err;
  if (hash(message, message_len, r_buff, r_buff_len, &c) != BN_SUCCESS) goto err;

  BIGNUM* s_i = BN_new();
  BN_mod_mul(s_i, c, pk.z_i, pk.group.q, ctx);
  BN_mod_add(s_i, pk_prime.z_i, s_i, pk.group.q, ctx);

  if (rand() % HONESTY_FACTOR != 0) {
    if (send_pub((data_t) { SHARE, pk.index, 0, s_i }) != SEND_SUCCESS) goto err;
  } else {
    if (send_pub((data_t) { SHARE, pk.index, 0, randnum(pk.group.q) }) != SEND_SUCCESS) goto err;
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
    if (ec_verify_equality(pk.group, s[i], pk.y_shares[i], pk_prime.y_shares[i], c, &equal) != BN_SUCCESS) goto err;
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

  BN_CTX_free(ctx);
  OPENSSL_free(r_buff);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);
  OPENSSL_free(r_buff);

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

  {
  unsigned char num_bits[BN_num_bytes(r)];
  size_t num_bits_len = BN_bn2bin(r, num_bits);
  if (hash(message, message_len, num_bits, num_bits_len, &c) != BN_SUCCESS) goto err;
  }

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


int ec_schnorr_verify(ec_public_key_t pk, const unsigned char* message, size_t message_len, signature_t sign, bool* valid) {
  BN_CTX* ctx = BN_CTX_new();
  EC_POINT* r = EC_POINT_new(pk.group.real_group);
  EC_POINT* y_inv_c = EC_POINT_new(pk.group.real_group);
  unsigned char* r_buff = NULL;

  /* Using the special functionality of EC_POINT_mul, this can be reduced to
   * r = g*s + y*(-c) */
  if (EC_POINT_mul(pk.group.real_group, r, sign.s, NULL, NULL, ctx) != BN_SUCCESS) goto err;

  if (EC_POINT_mul(pk.group.real_group, y_inv_c, NULL, pk.y, sign.c, ctx) != BN_SUCCESS) goto err;
  if (EC_POINT_invert(pk.group.real_group, y_inv_c, ctx) != BN_SUCCESS) goto err;

  if (EC_POINT_add(pk.group.real_group, r, r, y_inv_c, ctx) != BN_SUCCESS) goto err;

  BIGNUM* c = BN_new();

  size_t r_buff_len = EC_POINT_point2buf(pk.group.real_group, r, POINT_CONVERSION_COMPRESSED, &r_buff, ctx);
  if (r_buff == NULL) goto err;
  if (hash(message, message_len, r_buff, r_buff_len, &c) != BN_SUCCESS) goto err;

  *valid = BN_cmp(c, sign.c) == 0;

  BN_CTX_free(ctx);
  EC_POINT_free(r);
  EC_POINT_free(y_inv_c);
  OPENSSL_free(r_buff);

  return BN_SUCCESS;

  err:
  BN_CTX_free(ctx);
  EC_POINT_free(r);
  EC_POINT_free(y_inv_c);
  OPENSSL_free(r_buff);

  return BN_FAILURE;
}
