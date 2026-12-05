#include "lab.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(FILE *f)
{
  fprintf(f, "Usage: myapp [-s] <capture>\n"
             "\n"
             "  -s         print only the flow summary\n"
             "  <capture>  a pcap file of Ethernet frames\n");
}

/* Read the whole file into a malloc'd buffer. Returns NULL on failure. */
static uint8_t *read_file(const char *path, size_t *len_out)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    return NULL;
  }
  size_t cap = 1 << 16, len = 0;
  uint8_t *buf = malloc(cap);
  while (buf != NULL)
  {
    if (len == cap)
    {
      uint8_t *nb = realloc(buf, cap * 2);
      if (nb == NULL)
      {
        break;
      }
      buf = nb;
      cap *= 2;
    }
    size_t n = fread(buf + len, 1, cap - len, f);
    len += n;
    if (n == 0)
    {
      if (ferror(f))
      {
        break;
      }
      fclose(f);
      *len_out = len;
      return buf;
    }
  }
  free(buf);
  fclose(f);
  return NULL;
}

int main(int argc, char *argv[])
{
  if (argc == 1)
  {
    usage(stdout);
    return 0;
  }
  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    if (opt == 's')
    {
      summary_only = true;
    }
    else
    {
      usage(stderr);
      return 1;
    }
  }
  if (argc - optind != 1)
  {
    usage(stderr);
    return 1;
  }
  size_t len = 0;
  uint8_t *buf = read_file(argv[optind], &len);
  if (buf == NULL)
  {
    fprintf(stderr, "myapp: cannot read %s\n", argv[optind]);
    return 2;
  }
  int rc = report_run(buf, len, summary_only, stdout, stderr);
  free(buf);
  return rc;
}
