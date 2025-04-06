#include "network.h"

#include <stdio.h>
#include <unistd.h>

#include <string.h>

#define BN_SUCCESS 1
#define BN_FAILURE 0

#define ERROR -1
#define SUCCESS 1
#define PARSE_ERROR -1
#define PARSE_SUCCESS 1
#define READ_ERROR -1
#define READ_END 0
#define READ_SUCCESS 1
#define FILE_ERROR -1
#define FILE_END 0
#define FILE_SUCCESS 1
#define WRITE_ERROR -1
#define WRITE_SUCCESS 1

#define MAX_LINE_LENGTH 4096

#define NETDATA_FOLDER "netdata"


typedef struct {
  long int position;
  const char* name;
} netfile_t;


netfile_t broadcast_file = { 0, NETDATA_FOLDER"/broadcasts.txt" };
netfile_t private_file;
size_t src;
group_type_t group_type;
EC_GROUP* ec_group;


void shortsleep() {
  static struct timespec ts = { 0, 500000 }; /* 500 milliseconds */
  nanosleep(&ts, &ts);
}


static int data2line(data_t data, char line[MAX_LINE_LENGTH]) {
  switch (data.type) {
    case SYNC:
      printf("%ld connects\n", data.x);
      /* check return value */
      if (snprintf(line, MAX_LINE_LENGTH, "SYNC %ld\n", data.x) >= MAX_LINE_LENGTH) goto err;
      break;

    case VERIF:
      {
        char* digits;
        switch (group_type) {
          case FF:
            digits = BN_bn2hex(data.n);
            break;

          case EC:
            BN_CTX* ctx = BN_CTX_new();
            digits = EC_POINT_point2hex(ec_group, data.n, POINT_CONVERSION_COMPRESSED, ctx);
            break;
        }
        if (digits == NULL) goto err;

        printf("P_%ld broadcasts: A_{%ld,%ld}=%s\n", data.x, data.x, data.y, digits);
        /* check return value */
        if (snprintf(line, MAX_LINE_LENGTH, "VERIF %ld %ld %s\n", data.x, data.y, digits) >= MAX_LINE_LENGTH) goto err;
        free(digits);
      }
      break;

    case SHARE:
      {
        char* digits = BN_bn2hex(data.n);
        if (digits == NULL) goto err;
        printf("P_%ld sends to P_%ld: s_{%ld,%ld}=%s\n", data.x, data.y, data.x, data.y, digits);
        /* check return value */
        if (snprintf(line, MAX_LINE_LENGTH, "SHARE %ld %ld %s\n", data.x, data.y, digits) >= MAX_LINE_LENGTH) goto err;
        free(digits);
      }
      break;

    case COMPLAINT:
      printf("P_%ld complains against P_%ld\n", data.y, data.x);
      /* check return value */
      if (snprintf(line, MAX_LINE_LENGTH, "COMPLAINT %ld %ld\n", data.x, data.y) >= MAX_LINE_LENGTH) goto err;
      break;

    case REVEAL:
      {
        char* digits = BN_bn2hex(data.n);
        if (digits == NULL) goto err;
        printf("P_%ld reveals: s_{%ld,%ld}=%s\n", data.x, data.x, data.y, digits);
        /* check return value */
        if (snprintf(line, MAX_LINE_LENGTH, "REVEAL %ld %ld %s\n", data.x, data.y, digits) >= MAX_LINE_LENGTH) goto err;
        free(digits);
      }
      break;
  }

  return PARSE_SUCCESS;

  err:
  return PARSE_ERROR;
}


static int line2data(char line[MAX_LINE_LENGTH], data_t* data) {
  /* This function mostly assumes that the line to parse is a valid line.
   * Therefore, the full typename and the sscanf return values are not checked. */
  /* Read type */
  switch (line[0]) {
    case 'V':
      data->type = VERIF;
      break;

    case 'S':
      switch (line[1]) {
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

    case VERIF:
      {
      int lead;
      sscanf(line, "%*s %zu %zu %n", &data->x, &data->y, &lead);

      switch (group_type) {
        case FF:
          if (BN_hex2bn((BIGNUM**) &data->n, line+lead) == BN_FAILURE) goto err;
          break;

        case EC:
          size_t len = strlen(line+lead);
          if ((line+lead)[len-1] == '\n')
            (line+lead)[len-1] = '\0';

          BN_CTX* ctx = BN_CTX_new();
          data->n = EC_POINT_new(ec_group);
          if (data->n == NULL) goto err;
          if (EC_POINT_hex2point(ec_group, line+lead, data->n, ctx) == NULL) goto err;
          break;
      }
      }
      break;

    default:
      {
      int lead;
      sscanf(line, "%*s %zu %zu %n", &data->x, &data->y, &lead);

      if (BN_hex2bn((BIGNUM**) &data->n, line+lead) == BN_FAILURE) goto err;
      }
  }

  return PARSE_SUCCESS;

  err:
  return PARSE_ERROR;
}


static int filewrite(const char filename[], char line[]) {
  FILE* fp = fopen(filename, "a");
  if (fp == NULL) goto err;

  if (fprintf(fp, "%s", line) < 0) goto err;

  if (fclose(fp) == EOF) goto err;

  return FILE_SUCCESS;

  err:
  if (fp != NULL)
    fclose(fp);
  return FILE_ERROR;
}


static int fileread(netfile_t* netfile, char line[]) {
  FILE* fp = fopen(netfile->name, "r");
  if (fp == NULL) goto err;

  if (netfile->position != 0)
    if (fseek(fp, netfile->position, SEEK_SET) != 0) goto err;

  char* ret = fgets(line, MAX_LINE_LENGTH, fp);

  long int pos = ftell(fp);
  if (pos == -1) goto err;
  netfile->position = pos;

  if (fclose(fp) == EOF) goto err;

  return ret == NULL ? FILE_END : FILE_SUCCESS;

  err:
  if (fp != NULL)
    fclose(fp);
  return FILE_ERROR;
}


static int write_data(const char filename[], data_t data) {
  char line[MAX_LINE_LENGTH];
  if (data2line(data, line) == PARSE_ERROR) goto err;
  if (filewrite(filename, line) == FILE_ERROR) goto err;

  return WRITE_SUCCESS;

  err:
  return WRITE_ERROR;
}


static int read_data(netfile_t* netfile, data_t* data) {
  char line[MAX_LINE_LENGTH];
  switch (fileread(netfile, line)) {
    case FILE_ERROR:
      goto err;

    case FILE_END:
      return READ_END;

    case FILE_SUCCESS:
      break;
  }

  if (line2data(line, data) == PARSE_ERROR) goto err;

  return READ_SUCCESS;

  err:
  return READ_ERROR;
}


int initialize(group_type_t gt, size_t* index, size_t n, bool reset_index, bool qual[n], EC_GROUP* ecg) {
  char* filename = NULL;

  group_type = gt;
  if (group_type == EC)
    ec_group = ecg;

  if (reset_index) {
    pid_t pid = getpid();
    if (write_data(broadcast_file.name, (data_t) { SYNC, pid, 0, NULL }) == WRITE_ERROR) goto err;

    for (size_t i = 0; i < n; i++) {
      data_t data;
      int ret;
      while ((ret = read_data(&broadcast_file, &data)) == READ_END)
        shortsleep();
      if (ret == READ_ERROR) goto err;
      if (data.type != SYNC) goto err;
      pid_t other_pid = data.x;
      if (other_pid == pid)
        *index = i;
    }

    src = *index;
  } else {
    src = *index;
    if (resynchronize(n, qual) == ERROR) goto err;
  }

  size_t len = strlen(NETDATA_FOLDER"/") + 3 + strlen(".txt") + 1;
  filename = malloc(sizeof(char) * len);
  if (filename == NULL) goto err;
  if ((size_t) snprintf(filename, len, NETDATA_FOLDER"/%03ld.txt", src) >= len) goto err;
  private_file = (netfile_t) { 0, filename };

  return SUCCESS;

  err:
  free(filename);
  return ERROR;
}


int resynchronize(size_t n, bool qual[n]) {
  if (write_data(broadcast_file.name, (data_t) { SYNC, src, 0, NULL }) == WRITE_ERROR) goto err;

  for (size_t i = 0; i < n; i++) {
    if (!qual[i]) continue;
    data_t data;
    int ret;
    while ((ret = read_data(&broadcast_file, &data)) == READ_END)
      shortsleep();
    if (ret == READ_ERROR) goto err;
    if (data.type != SYNC) goto err;
    if (!qual[data.x]) goto err;
  }

  return SUCCESS;

  err:
  return ERROR;
}


int send_pub(data_t data) {
  if (write_data(broadcast_file.name, data) == WRITE_ERROR) goto err;

  return SEND_SUCCESS;

  err:
  return SEND_ERROR;
}


int send_priv(data_t data, size_t dest) {
  size_t len = strlen(NETDATA_FOLDER"/") + 3 + strlen(".txt") + 1;
  {
  char filename[len];
  if ((size_t) snprintf(filename, len, NETDATA_FOLDER"/%03ld.txt", dest) >= len) goto err;
  if (write_data(filename, data) == WRITE_ERROR) goto err;
  }

  return SEND_SUCCESS;

  err:
  return SEND_ERROR;
}


int receive_pub(data_t* data) {
  switch (read_data(&broadcast_file, data)) {
    case READ_SUCCESS:
      return RECEIVE_SUCCESS;

    case READ_END:
      return RECEIVE_END;

    default:
      return RECEIVE_ERROR;
  }
}


int receive_priv(data_t* data) {
  switch (read_data(&private_file, data)) {
    case READ_SUCCESS:
      return RECEIVE_SUCCESS;

    case READ_END:
      return RECEIVE_END;

    default:
      return RECEIVE_ERROR;
  }
}
