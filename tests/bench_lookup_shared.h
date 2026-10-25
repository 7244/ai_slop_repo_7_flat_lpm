#pragma once

#include <linux/types.h>

#define LOOKUP_BENCH_MAX_QUERIES 65536u
#define LOOKUP_BENCH_BATCH 256u

struct LookupKey{
  __u32 prefixlen;
  __u32 data;
};

struct LookupQuery{
  struct LookupKey key;
  __u32 expected;
};

struct LookupWorkload{
  __u32 mask;
  struct LookupQuery queries[LOOKUP_BENCH_MAX_QUERIES];
};

struct LookupState{
  __u64 checksum;
  __u64 hits;
  __u32 cursor;
};
