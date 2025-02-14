#include "network.h"

#include <stdio.h>
#include <stdlib.h>

#include <time.h>

#define BN_SUCCESS 1
#define BN_FAILURE 0


#define MAX_LINE_LENGTH 4096


const char broadcast_filename[] = "file.txt";
long int file_position = 0;


static void filewrite(char line[]) {
  FILE* fp = fopen(broadcast_filename, "a");
  if (fp == NULL) exit(1);

  fprintf(fp, line);

  fclose(fp);
}


static int fileread(char line[]) {
  FILE* fp = fopen(broadcast_filename, "r");
  if (fp == NULL) exit(1);

  if (file_position != 0)
    fseek(fp, file_position, SEEK_SET);

  char* ret = fgets(line, 100, fp);

  file_position = ftell(fp);

  fclose(fp);

  if (ret == NULL)
    return 0;
  return 1;
}


int broadcast(datatype_t type, data_t data) {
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
  filewrite(line);

  return 1;

  err:
  return 0;
}


/* TODO */
int receive(datatype_t* type, data_t* data) {
  char line[MAX_LINE_LENGTH];
  fileread(line);
  /* scanf("%s %ld %ld %s"); */

  return 1;

  err:
  return 0;
}
