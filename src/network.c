#include "network.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <string.h>
#include <time.h>

#define BN_SUCCESS 1
#define BN_FAILURE 0

#define READ_STOP 0
#define READ_CONTINUE 1
#define FILE_ERR -1

#define MAX_LINE_LENGTH 4096

#define NETDATA_FOLDER "netdata"


typedef struct {
  long int position;
  const char* name;
} netfile_t;


netfile_t broadcast_file = { 0, NETDATA_FOLDER"/broadcasts.txt" };
netfile_t private_file;
size_t src;


static int data2line(data_t data, char line[MAX_LINE_LENGTH]) {
  switch (data.type) {
    case SYNC:
      printf("%ld connects\n", data.x);
      /* check return value */
      snprintf(line, MAX_LINE_LENGTH, "SYNC %ld\n", data.x);
      break;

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
        printf("P_%ld sends to P_%ld: s_{%ld,%ld}=%s\n", data.x, data.y, data.x, data.y, digits);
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

    case REVEAL:
      {
        char* digits = BN_bn2hex(data.n);
        if (digits == NULL) goto err;
        printf("P_%ld reveals: s_{%ld,%ld}=%s\n", data.x, data.x, data.y, digits);
        /* check return value */
        snprintf(line, MAX_LINE_LENGTH, "REVEAL %ld %ld %s\n", data.x, data.y, digits);
        free(digits);
      }
      break;
  }

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int line2data(char line[MAX_LINE_LENGTH], data_t* data) {
  /* Read type */
  char typename[10];
  sscanf(line, "%10s", typename);
  switch (typename[0]) {
    case 'V':
      data->type = VERIF;
      break;

    case 'S':
      switch (typename[1]) {
        case 'Y':
          data->type = SYNC;
          break;

        case 'H':
          data->type = SHARE;
          break;

        default:
          /* panic */
          goto err;
      }
      break;

    case 'C':
      data->type = COMPLAINT;
      break;

    case 'R':
      data->type = REVEAL;
      break;

    default:
      /* panic */
      goto err;
  }


  /* Read indices and number */
  data->n = NULL;
  switch (data->type) {
    case SYNC:
      sscanf(line, "%*s %zu", &data->x);
      data->y = 0;
      break;

    case COMPLAINT:
      sscanf(line, "%*s %zu %zu", &data->x, &data->y);
      break;

    default:
      int lead;
      sscanf(line, "%*s %zu %zu %n", &data->x, &data->y, &lead);
      if (BN_hex2bn(&data->n, line+lead) == BN_FAILURE) goto err;
  }

  return BN_SUCCESS;

  err:
  return BN_FAILURE;
}


static int filewrite(const char filename[], char line[]) {
  FILE* fp = fopen(filename, "a");
  if (fp == NULL) goto err;

  fprintf(fp, line);

  fclose(fp);

  return 1;

  err:
  return FILE_ERR;
}


static int fileread(netfile_t* netfile, char line[]) {
  FILE* fp = fopen(netfile->name, "r");
  if (fp == NULL) goto err;

  if (netfile->position != 0)
    if (fseek(fp, netfile->position, SEEK_SET) != 0) goto err;

  char* ret = fgets(line, MAX_LINE_LENGTH, fp);

  int pos = ftell(fp);
  if (pos == -1) goto err;
  netfile->position = pos;

  fclose(fp);

  return ret == NULL ? READ_STOP : READ_CONTINUE;

  err:
  fclose(fp);
  return FILE_ERR;
}


int initialize(size_t* index, size_t n, bool reset_index, bool qual[n]) {
  if (reset_index) {
    pid_t pid = getpid();
    {
      char line[MAX_LINE_LENGTH];
      data2line((data_t) { SYNC, pid, 0, NULL }, line);
      filewrite(broadcast_file.name, line);
    }

    for (size_t i = 0; i < n; i++) {
      char line[MAX_LINE_LENGTH];
      while (fileread(&broadcast_file, line) == READ_STOP);
      data_t data;
      line2data(line, &data);
      if (data.type != SYNC) goto err;
      pid_t other_pid = data.x;
      if (other_pid == pid)
        *index = i;
    }

    src = *index;
  } else {
    src = *index;

    {
      char line[MAX_LINE_LENGTH];
      data2line((data_t) { SYNC, *index, 0, NULL }, line);
      filewrite(broadcast_file.name, line);
    }

    for (size_t i = 0; i < n; i++) {
      if (!qual[i]) continue;
      char line[MAX_LINE_LENGTH];
      while (fileread(&broadcast_file, line) == READ_STOP);
      data_t data;
      line2data(line, &data);
      if (data.type != SYNC) goto err;
      if (!qual[data.x]) goto err;
    }
  }

  size_t len = strlen(NETDATA_FOLDER"/") + 3 + strlen(".txt") + 1;
  char* filename = malloc(sizeof(char) * len);
  if (filename == NULL) goto err;
  snprintf(filename, len, NETDATA_FOLDER"/%03ld.txt", src);
  private_file = (netfile_t) { 0, filename };

  return 1;

  err:
  return 0;
}


int resynchronize(size_t n, bool qual[n]) {
  {
    char line[MAX_LINE_LENGTH];
    data2line((data_t) { SYNC, src, 0, NULL }, line);
    filewrite(broadcast_file.name, line);
  }

  for (size_t i = 0; i < n; i++) {
    if (!qual[i]) continue;
    char line[MAX_LINE_LENGTH];
    while (fileread(&broadcast_file, line) == READ_STOP);
    data_t data;
    line2data(line, &data);
    if (data.type != SYNC) goto err;
    if (!qual[data.x]) goto err;
  }

  return 1;

  err:
  return 0;
}


int send_pub(data_t data) {
  char line[MAX_LINE_LENGTH];
  if (data2line(data, line) == BN_FAILURE) goto err;
  filewrite(broadcast_file.name, line);

  return SEND_OK;

  err:
  return SEND_ERR;
}


int send_priv(data_t data, size_t dest) {
  char line[MAX_LINE_LENGTH];
  if (data2line(data, line) == BN_FAILURE) goto err;

  size_t len = strlen(NETDATA_FOLDER"/") + 3 + strlen(".txt") + 1;
  {
  char filename[len];
  snprintf(filename, len, NETDATA_FOLDER"/%03ld.txt", dest);
  filewrite(filename, line);
  }

  return SEND_OK;

  err:
  return SEND_ERR;
}


int receive_pub(data_t* data) {
  char line[MAX_LINE_LENGTH];
  if (fileread(&broadcast_file, line) == READ_STOP)
    return RECEIVE_STOP;

  if (line2data(line, data) == BN_FAILURE) goto err;

  return RECEIVE_CONTINUE;

  err:
  return RECEIVE_ERR;
}


int receive_priv(data_t* data) {
  char line[MAX_LINE_LENGTH];
  if (fileread(&private_file, line) == READ_STOP)
    return RECEIVE_STOP;

  if (line2data(line, data) == BN_FAILURE) goto err;

  return RECEIVE_CONTINUE;

  err:
  return RECEIVE_ERR;
}
