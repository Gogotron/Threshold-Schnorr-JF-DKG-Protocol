#include "network.h"

#include <stdio.h>
#include <stdlib.h>

#include <time.h>

#define BN_SUCCESS 1
#define BN_FAILURE 0


#define MAX_LINE_LENGTH 4096


typedef struct {
  long int position;
  const char name[];
} netfile_t;


netfile_t broadcast_file = { 0, "file.txt" };


static void filewrite(const char filename[], char line[]) {
  FILE* fp = fopen(filename, "a");
  if (fp == NULL) exit(1);

  fprintf(fp, line);

  fclose(fp);
}


static int fileread(netfile_t* netfile, char line[]) {
  FILE* fp = fopen(netfile->name, "r");
  if (fp == NULL) exit(1);

  if (netfile->position != 0)
    fseek(fp, netfile->position, SEEK_SET);

  char* ret = fgets(line, 100, fp);

  netfile->position = ftell(fp);

  fclose(fp);

  if (ret == NULL)
    return 0;
  return 1;
}


int send_pub(datatype_t type, data_t data) {
  char line[MAX_LINE_LENGTH];
  switch (type) {
    case VERIF:
      {
        char* digits = BN_bn2hex(data.n);
        if (digits == NULL) goto err;
        printf("P_%ld broadcasts: A_{%ld,%ld}=%s\n", data.x, data.x, data.y, digits);
        /* check return value */
        snprintf(line, MAX_LINE_LENGTH, "VERIF %ld %ld %s\n", data.x, data.y, digits);
        free(digits);
      }
      break;
    
    case SHARE:
      {
        char* digits = BN_bn2hex(data.n);
        if (digits == NULL) goto err;
        printf("P_%ld reveals: s_{%ld,%ld}=%s\n", data.x, data.x, data.y, digits);
        /* check return value */
        snprintf(line, MAX_LINE_LENGTH, "SHARE %ld %ld %s\n", data.x, data.y, digits);
        free(digits);
      }
      break;

    case COMPLAINT:
      printf("P_%ld complains against P_%ld\n", data.y, data.x);
      /* check return value */
      snprintf(line, MAX_LINE_LENGTH, "COMPLAINT %ld %ld\n", data.x, data.y);
      break;
  }
  filewrite(broadcast_file.name, line);

  return 1;

  err:
  return 0;
}


int send_priv(datatype_t type, data_t data) {
  return 1;
}


/* TODO */
int receive_pub(datatype_t* type, data_t* data) {
  char line[MAX_LINE_LENGTH];
  /* fileread(line); */
  /* scanf("%s %ld %ld %s"); */

  return 1;

  err:
  return 0;
}

int receive_priv(datatype_t* type, data_t* data) {
  return 1;
}
