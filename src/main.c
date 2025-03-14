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


group_t group_new() {
  group_t group;
  group.p = BN_new();
  group.q = BN_new();
  group.g = BN_new();

  return group;
}


int group_load(group_t* group, const char* filename) {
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


int priv_key_save(private_key_t pk, const char* filename) {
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


int pub_key_save(private_key_t pk, const char* filename) {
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


int priv_key_load(private_key_t* pk, const char* filename) {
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


int pub_key_load(public_key_t* pk, const char* filename) {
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


int signature_save(signature_t sign, const char* filename) {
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


int signature_load(signature_t* sign, const char* filename) {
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


typedef enum {
  GENERATE,
  SIGN,
  VERIFY
} protocol_mode_t;


int generate(const char params_filename[], const char key_filename[]) {
  group_t group = group_new();
  if (group_load(&group, params_filename) != 1) return EXIT_FAILURE;

  size_t t = 2;
  size_t n = 5;

  bool qual[n];
  for (size_t i = 0; i < n; i++)
    qual[i] = true;

  size_t index;
  initialize(&index, n, true, qual);

  private_key_t pk;
  if (jf_dkg(group, t, n, qual, index, &pk) == BN_FAILURE) return EXIT_FAILURE;

  if (priv_key_save(pk, key_filename) == BN_FAILURE) return EXIT_FAILURE;

  size_t len = strlen(key_filename) + 4 + 1;
  char pub_key_filename[len];
  snprintf(pub_key_filename, len, "%s.pub", key_filename);
  if (pub_key_save(pk, pub_key_filename) == BN_FAILURE) return EXIT_FAILURE;

  return EXIT_SUCCESS;
}


unsigned char* file_read(const char filename[], size_t* numbytes) {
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


int sign(const char key_filename[], const char signature_filename[], const char message_filename[]) {
  private_key_t pk;
  if (priv_key_load(&pk, key_filename) == BN_FAILURE) return EXIT_FAILURE;

  if (!pk.qual[pk.index]) return EXIT_FAILURE;

  size_t message_len;
  unsigned char* message = file_read(message_filename, &message_len);
  if (message == NULL) return EXIT_FAILURE;

  initialize(&pk.index, pk.n, false, pk.qual);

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


int main(int argc, char* argv[]) {
  int optc;
  const char* opts = "m:i:o:M:";

  const struct option long_opts[] = {
    { "mode",    required_argument, NULL, 'm' },
    { "input",   required_argument, NULL, 'i' },
    { "output",  required_argument, NULL, 'o' },
    { "message", required_argument, NULL, 'M' },
    { NULL,      0,                 NULL,  0  }
  };

  protocol_mode_t mode;
  bool mode_set = false;
  char* input_filename = NULL;
  char* output_filename = NULL;
  char* message_filename = NULL;
  while ((optc = getopt_long (argc, argv, opts, long_opts, NULL)) != -1) {
    switch (optc) {
      case 'm':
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

      case 'i':
        input_filename = optarg;
        break;

      case 'o':
        output_filename = optarg;
        break;

      case 'M':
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
      if (input_filename == NULL || output_filename == NULL || message_filename != NULL)
        errx(EXIT_FAILURE, "bad arguments for chosen mode");
      return generate(input_filename, output_filename);

    case SIGN:
      if (input_filename == NULL || output_filename == NULL || message_filename == NULL)
        errx(EXIT_FAILURE, "bad arguments for chosen mode");
      return sign(input_filename, output_filename, message_filename);

    case VERIFY:
      if (input_filename == NULL || output_filename != NULL || message_filename == NULL)
        errx(EXIT_FAILURE, "bad arguments for chosen mode");
      //return verify(input_filename, message_filename);
      break;
  }

  /*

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

  priv_key_save(pk, key_filename);

  char filename[100];
  snprintf(filename, 100, "priv-key_%ld", index);

  sleep(1);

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
  */

  return EXIT_SUCCESS;
}
