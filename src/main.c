#include <stdio.h>
#include <unistd.h>

#include <err.h>
#include <getopt.h>
#include <openssl/bn.h>
#include <string.h>

#include "dkg.h"
#include "network.h"
#include "schnorr.h"
#include "structures.h"


#define BN_SUCCESS 1
#define BN_FAILURE 0
#define SIGN_FAILURE -1

#define NOT_IMPLEMENTED() {err(EXIT_FAILURE, "not implemented");}


typedef enum {
  GENERATE,
  SIGN,
  VERIFY
} protocol_mode_t;


typedef struct params_t {
  size_t n;
  size_t t;
  group_t group;
} params_t;


typedef struct ec_params_t {
  size_t n;
  size_t t;
  ec_group_t group;
} ec_params_t;


static int params_load(params_t* params, const char* filename) {
  FILE* fp = fopen(filename, "r");
  if (fp == NULL) goto err;

  char* line = NULL;
  size_t len = 0;

  params->group.p = BN_new();
  if(params->group.p == NULL) goto err;
  if (getline(&line, &len, fp) == -1) goto err;
  if (BN_hex2bn(&params->group.p, line) == BN_FAILURE) goto err;

  params->group.q = BN_new();
  if(params->group.q == NULL) goto err;
  if (getline(&line, &len, fp) == -1) goto err;
  if (BN_hex2bn(&params->group.q, line) == BN_FAILURE) goto err;

  params->group.g = BN_new();
  if(params->group.g == NULL) goto err;
  if (getline(&line, &len, fp) == -1) goto err;
  if (BN_hex2bn(&params->group.g, line) == BN_FAILURE) goto err;

  fscanf(fp, "%ld\n", &params->n);

  fscanf(fp, "%ld\n", &params->t);

  free(line);
  fclose(fp);

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int ec_params_load(ec_params_t* params, const char* filename) {
  BN_CTX* ctx = BN_CTX_new();

  FILE* fp = fopen(filename, "r");
  if (fp == NULL) goto err;

  fscanf(fp, "%d\n", &params->group.nid);
  params->group.real_group = EC_GROUP_new_by_curve_name(params->group.nid);
  params->group.g = EC_GROUP_get0_generator(params->group.real_group);
  params->group.q = BN_new();
  EC_GROUP_get_order(params->group.real_group, params->group.q, ctx);

  fscanf(fp, "%ld\n", &params->n);
  fscanf(fp, "%ld\n", &params->t);

  fclose(fp);

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int priv_key_save(private_key_t pk, const char* filename) {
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


static int ec_priv_key_save(ec_private_key_t pk, const char* filename) {
  BN_CTX* ctx = BN_CTX_new();

  FILE* fp = fopen(filename, "w");
  if (fp == NULL) goto err;

  fprintf(fp, "%d\n", pk.group.nid);
  fprintf(fp, "%ld\n", pk.n);
  fprintf(fp, "%ld\n", pk.t);
  {
  char* buff = EC_POINT_point2hex(pk.group.real_group, pk.y, POINT_CONVERSION_COMPRESSED, ctx);
  fprintf(fp, "%s\n", buff);
  OPENSSL_free(buff);
  }
  for (size_t i = 0; i < pk.n; i++)
    fprintf(fp, "%d ", pk.qual[i]);
  fprintf(fp, "\n");
  for (size_t i = 0; i < pk.n; i++)
    if (pk.qual[i]) {
      char* buff = EC_POINT_point2hex(pk.group.real_group, pk.y_shares[i], POINT_CONVERSION_COMPRESSED, ctx);
      fprintf(fp, "%s\n", buff);
      OPENSSL_free(buff);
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


static int priv_key_load(private_key_t* pk, const char* filename) {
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


static int ec_priv_key_load(ec_private_key_t* pk, const char* filename) {
  BN_CTX* ctx = BN_CTX_new();
  char line[4096];

  FILE* fp = fopen(filename, "r");
  if (fp == NULL) goto err;

  fscanf(fp, "%d\n", &pk->group.nid);
  pk->group.real_group = EC_GROUP_new_by_curve_name(pk->group.nid);
  pk->group.g = EC_GROUP_get0_generator(pk->group.real_group);
  pk->group.q = BN_new();
  EC_GROUP_get_order(pk->group.real_group, pk->group.q, ctx);

  fscanf(fp, "%ld\n", &pk->n);
  fscanf(fp, "%ld\n", &pk->t);

  pk->y = EC_POINT_new(pk->group.real_group);
  fgets(line, 4096, fp);
  size_t len = strlen(line);
  if (line[len-1] == '\n') line[len-1] = '\0';
  EC_POINT_hex2point(pk->group.real_group, line, pk->y, ctx);

  pk->qual = malloc(sizeof(bool) * pk->n);
  for (size_t i = 0; i < pk->n; i++) {
    int b_int;
    fscanf(fp, "%d ", &b_int);
    pk->qual[i] = b_int;
  }

  pk->y_shares = malloc(sizeof(EC_POINT*) * pk->n);
  for (size_t i = 0; i < pk->n; i++)
    if (pk->qual[i]) {
      pk->y_shares[i] = EC_POINT_new(pk->group.real_group);
      fgets(line, 4096, fp);
      size_t len = strlen(line);
      if (line[len-1] == '\n') line[len-1] = '\0';
      EC_POINT_hex2point(pk->group.real_group, line, pk->y_shares[i], ctx);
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


static int pub_key_save(private_key_t pk, const char* filename) {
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

  fclose(fp);

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int ec_pub_key_save(ec_private_key_t pk, const char* filename) {
  BN_CTX* ctx = BN_CTX_new();

  FILE* fp = fopen(filename, "w");
  if (fp == NULL) goto err;

  fprintf(fp, "%d\n", pk.group.nid);
  fprintf(fp, "%ld\n", pk.n);
  fprintf(fp, "%ld\n", pk.t);
  {
  char* buff = EC_POINT_point2hex(pk.group.real_group, pk.y, POINT_CONVERSION_COMPRESSED, ctx);
  fprintf(fp, "%s\n", buff);
  OPENSSL_free(buff);
  }
  fprintf(fp, "\n");
  for (size_t i = 0; i < pk.n; i++)
    fprintf(fp, "%d ", pk.qual[i]);
  fprintf(fp, "\n");

  fclose(fp);

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int pub_key_load(public_key_t* pk, const char* filename) {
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

  fclose(fp);

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int ec_pub_key_load(ec_public_key_t* pk, const char* filename) {
  BN_CTX* ctx = BN_CTX_new();

  FILE* fp = fopen(filename, "r");
  if (fp == NULL) goto err;

  char line[4096];

  fscanf(fp, "%d\n", &pk->group.nid);
  pk->group.real_group = EC_GROUP_new_by_curve_name(pk->group.nid);
  pk->group.g = EC_GROUP_get0_generator(pk->group.real_group);
  pk->group.q = BN_new();
  EC_GROUP_get_order(pk->group.real_group, pk->group.q, ctx);

  fscanf(fp, "%ld\n", &pk->n);
  fscanf(fp, "%ld\n", &pk->t);

  pk->y = EC_POINT_new(pk->group.real_group);
  fgets(line, 4096, fp);
  size_t len = strlen(line);
  if (line[len-1] == '\n') line[len-1] = '\0';
  EC_POINT_hex2point(pk->group.real_group, line, pk->y, ctx);

  pk->qual = malloc(sizeof(bool) * pk->n);
  for (size_t i = 0; i < pk->n; i++) {
    int b_int;
    fscanf(fp, "%d ", &b_int);
    pk->qual[i] = b_int;
  }

  fclose(fp);

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int signature_save(signature_t sign, const char* filename) {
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


static int signature_load(signature_t* sign, const char* filename) {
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


static unsigned char* file_read(const char filename[], size_t* numbytes) {
  FILE* fp = fopen(filename, "r");
  if (fp == NULL) return NULL;

  fseek(fp, 0, SEEK_END);
  *numbytes = ftell(fp);
  fseek(fp, 0, SEEK_SET);

  unsigned char* buff = malloc(*numbytes * sizeof(unsigned char));
  if (buff == NULL) {
    fclose(fp);
    return NULL;
  }

  fread(buff, sizeof(unsigned char), *numbytes, fp);
  fclose(fp);

  return buff;
}


static int generate(const char params_filename[], const char key_filename[]) {
  params_t params;
  if (params_load(&params, params_filename) != 1) return EXIT_FAILURE;

  bool qual[params.n];
  for (size_t i = 0; i < params.n; i++)
    qual[i] = true;

  size_t index;
  initialize(FF, &index, params.n, true, qual, NULL);

  private_key_t pk;
  if (jf_dkg(params.group, params.t, params.n, qual, index, &pk) == BN_FAILURE) return EXIT_FAILURE;

  if (priv_key_save(pk, key_filename) == BN_FAILURE) return EXIT_FAILURE;

  size_t len = strlen(key_filename) + 4 + 1;
  char pub_key_filename[len];
  snprintf(pub_key_filename, len, "%s.pub", key_filename);
  if (pub_key_save(pk, pub_key_filename) == BN_FAILURE) return EXIT_FAILURE;

  return EXIT_SUCCESS;
}


static int sign(const char key_filename[], const char signature_filename[], const char message_filename[]) {
  private_key_t pk;
  if (priv_key_load(&pk, key_filename) == BN_FAILURE) return EXIT_FAILURE;

  if (!pk.qual[pk.index]) return EXIT_FAILURE;

  size_t message_len;
  unsigned char* message = file_read(message_filename, &message_len);
  if (message == NULL) return EXIT_FAILURE;

  initialize(FF, &pk.index, pk.n, false, pk.qual, NULL);

  signature_t signature;
  int ret = schnorr_sign(pk, message, message_len, &signature);
  if (ret == BN_FAILURE) return EXIT_FAILURE;
  if (ret == SIGN_FAILURE) return EXIT_SUCCESS;

  printf("Signature: ");
  BN_print_fp(stdout, signature.c);
  printf(", ");
  BN_print_fp(stdout, signature.s);
  printf("\n");

  if (signature_save(signature, signature_filename) != BN_SUCCESS) return EXIT_FAILURE;

  return EXIT_SUCCESS;
}


static int verify(const char key_filename[], const char signature_filename[], const char message_filename[]) {
  public_key_t pub_key;
  if (pub_key_load(&pub_key, key_filename) == BN_FAILURE) return EXIT_FAILURE;

  size_t message_len;
  unsigned char* message = file_read(message_filename, &message_len);
  if (message == NULL) return EXIT_FAILURE;

  signature_t signature;
  if (signature_load(&signature, signature_filename) != BN_SUCCESS) return EXIT_FAILURE;

  bool valid;
  if(schnorr_verify(pub_key, message, message_len, signature, &valid) != BN_SUCCESS) return EXIT_FAILURE;

  if (valid)
    printf("Signature is valid!\n");
  else
    printf("Signature is NOT valid!\n");

  return EXIT_SUCCESS;
}


static int ec_generate(const char params_filename[], const char key_filename[]) {
  ec_params_t params;
  if (ec_params_load(&params, params_filename) != 1) return EXIT_FAILURE;

  bool qual[params.n];
  for (size_t i = 0; i < params.n; i++)
    qual[i] = true;

  size_t index;
  initialize(EC, &index, params.n, true, qual, params.group.real_group);

  ec_private_key_t pk;
  if (ec_jf_dkg(params.group, params.t, params.n, qual, index, &pk) == BN_FAILURE) return EXIT_FAILURE;

  if (ec_priv_key_save(pk, key_filename) == BN_FAILURE) return EXIT_FAILURE;

  size_t len = strlen(key_filename) + 4 + 1;
  char pub_key_filename[len];
  snprintf(pub_key_filename, len, "%s.pub", key_filename);
  if (ec_pub_key_save(pk, pub_key_filename) == BN_FAILURE) return EXIT_FAILURE;

  return EXIT_SUCCESS;
}


static int ec_sign(const char key_filename[], const char signature_filename[], const char message_filename[]) {
  ec_private_key_t pk;
  if (ec_priv_key_load(&pk, key_filename) == BN_FAILURE) return EXIT_FAILURE;

  if (!pk.qual[pk.index]) return EXIT_FAILURE;

  size_t message_len;
  unsigned char* message = file_read(message_filename, &message_len);
  if (message == NULL) return EXIT_FAILURE;

  initialize(EC, &pk.index, pk.n, false, pk.qual, pk.group.real_group);

  signature_t signature;
  int ret = ec_schnorr_sign(pk, message, message_len, &signature);
  if (ret == BN_FAILURE) return EXIT_FAILURE;
  if (ret == SIGN_FAILURE) return EXIT_SUCCESS;

  printf("Signature: ");
  BN_print_fp(stdout, signature.c);
  printf(", ");
  BN_print_fp(stdout, signature.s);
  printf("\n");

  if (signature_save(signature, signature_filename) != BN_SUCCESS) return EXIT_FAILURE;

  return EXIT_SUCCESS;
}


static int ec_verify(const char key_filename[], const char signature_filename[], const char message_filename[]) {
  ec_public_key_t pub_key;
  if (ec_pub_key_load(&pub_key, key_filename) == BN_FAILURE) return EXIT_FAILURE;

  size_t message_len;
  unsigned char* message = file_read(message_filename, &message_len);
  if (message == NULL) return EXIT_FAILURE;

  signature_t signature;
  if (signature_load(&signature, signature_filename) != BN_SUCCESS) return EXIT_FAILURE;

  bool valid;
  if(ec_schnorr_verify(pub_key, message, message_len, signature, &valid) != BN_SUCCESS) return EXIT_FAILURE;

  if (valid)
    printf("Signature is valid!\n");
  else
    printf("Signature is NOT valid!\n");

  return EXIT_SUCCESS;
}


int main(int argc, char* argv[]) {
  srand(time(NULL) ^ getpid());

  int optc;
  const char* opts = "T:M:p:k:s:m:";

  const struct option long_opts[] = {
    { "type",      required_argument, NULL, 'T' },
    { "mode",      required_argument, NULL, 'M' },
    { "params",    required_argument, NULL, 'p' },
    { "key",       required_argument, NULL, 'k' },
    { "signature", required_argument, NULL, 's' },
    { "message",   required_argument, NULL, 'm' },
    { NULL,        0,                 NULL,  0  }
  };

  group_type_t group_type = FF;
  protocol_mode_t mode;
  bool mode_set = false;
  char* params_filename = NULL;
  char* key_filename = NULL;
  char* signature_filename = NULL;
  char* message_filename = NULL;
  while ((optc = getopt_long (argc, argv, opts, long_opts, NULL)) != -1) {
    switch (optc) {
      case 'T':
        if (strlen(optarg) != 2)
          errx(EXIT_FAILURE, "invalid group type");

        if (optarg[0] == 'F' && optarg[1] == 'F')
          group_type = FF;
        else if (optarg[0] == 'E' && optarg[1] == 'C')
          group_type = EC;
        else
          errx(EXIT_FAILURE, "invalid group type");
        break;

      case 'M':
        if (strlen(optarg) != 1)
          errx(EXIT_FAILURE, "invalid mode");
        switch (optarg[0]) {
          case 'G':
            mode = GENERATE;
            break;

          case 'S':
            mode = SIGN;
            break;

          case 'V':
            mode = VERIFY;
            break;

          default:
            errx(EXIT_FAILURE, "invalid mode");
        }
        mode_set = true;
        break;

      case 'p':
        params_filename = optarg;
        break;

      case 'k':
        key_filename = optarg;
        break;

      case 's':
        signature_filename = optarg;
        break;

      case 'm':
        message_filename = optarg;
        break;

      default:
        fprintf(stderr, "Unrecognized argument.\n");
        return EXIT_FAILURE;
    }
  }

  if (!mode_set)
    errx(EXIT_FAILURE, "mode not set");

  switch (mode) {
    case GENERATE:
      if (params_filename == NULL || key_filename == NULL || signature_filename != NULL || message_filename != NULL)
        errx(EXIT_FAILURE, "bad arguments for chosen mode");
      switch (group_type) {
        case FF:
          return generate(params_filename, key_filename);

        case EC:
          return ec_generate(params_filename, key_filename);
      }
      break;

    case SIGN:
      if (params_filename != NULL || key_filename == NULL || signature_filename == NULL || message_filename == NULL)
        errx(EXIT_FAILURE, "bad arguments for chosen mode");
      switch (group_type) {
        case FF:
          return sign(key_filename, signature_filename, message_filename);

        case EC:
          return ec_sign(key_filename, signature_filename, message_filename);
      }
      break;

    case VERIFY:
      if (params_filename != NULL || key_filename == NULL || signature_filename == NULL || message_filename == NULL)
        errx(EXIT_FAILURE, "bad arguments for chosen mode");
      switch (group_type) {
        case FF:
          return verify(key_filename, signature_filename, message_filename);

        case EC:
          return ec_verify(key_filename, signature_filename, message_filename);
      }
      break;
  }
}
