#include <algorithm>
#include <bit>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <random>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unordered_map>
#include <vector>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <sched.h>
#include <sys/utsname.h>
#include <flat_lpm.h>
#include "bench_lookup_shared.h"

static_assert(sizeof(LookupKey) == 8 && sizeof(LookupQuery) == 12);

struct Config{
  unsigned samples = 9;
  unsigned repeat = 4096;
  bool flat_only = false;
  std::string object_path;
};

struct Prefix{
  LookupKey key;
  uint32_t value;
};

struct Expected{
  uint64_t checksum;
  uint64_t hits;
  unsigned queries;
};

enum class Traffic{ exact_hit, prefix_hit, fallback, miss };
static constexpr const char* TrafficNames[] = {"exact-hit", "prefix-hit", "fallback", "miss"};

static void require(bool condition, const char* message){
  if(!condition){
    throw std::runtime_error(message);
  }
}

static void check(int result, const char* operation){
  if(result < 0){
    throw std::system_error(-result, std::generic_category(), operation);
  }
}

static unsigned number(const char* text){
  unsigned value;
  const char* end = text + std::strlen(text);
  auto parsed = std::from_chars(text, end, value);
  require(parsed.ec == std::errc{} && parsed.ptr == end && value > 0,
    "options require a positive integer");
  return value;
}

static void usage(const char* executable){
  std::printf("usage: %s [--flat-only] [--samples N] [--repeat N] [--bpf-object FILE]\n"
    "  repeat must be a positive multiple of 256, at most INT_MAX\n"
    "  default: 9 samples, 4096 batches of 256 lookups per sample\n"
    "  IPv4 exact hits, prefix hits, fallback hits, and misses\n"
    "  BPF objects are test-run only, never attached or pinned\n", executable);
}

static Config config_from(int argc, char** argv){
  Config config;
  config.object_path = (std::filesystem::read_symlink("/proc/self/exe").parent_path() /
    "bench_lookup.bpf.o").string();
  for(int i = 1; i < argc; ++i){
    if(std::strcmp(argv[i], "--flat-only") == 0){
      config.flat_only = true;
    }else if(std::strcmp(argv[i], "--samples") == 0 || std::strcmp(argv[i], "--repeat") == 0 ||
        std::strcmp(argv[i], "--bpf-object") == 0){
      require(i + 1 < argc, "missing option argument");
      if(std::strcmp(argv[i], "--samples") == 0){
        config.samples = number(argv[++i]);
      }else if(std::strcmp(argv[i], "--repeat") == 0){
        config.repeat = number(argv[++i]);
      }else{
        config.object_path = argv[++i];
      }
    }else{
      throw std::runtime_error("unknown option (see --help)");
    }
  }
  require(config.repeat <= INT_MAX && config.repeat % (LOOKUP_BENCH_MAX_QUERIES / LOOKUP_BENCH_BATCH) == 0,
    "repeat must be a positive multiple of 256, at most INT_MAX");
  return config;
}

static int pin_cpu(){
  cpu_set_t available;
  if(sched_getaffinity(0, sizeof(available), &available) != 0){
    check(-errno, "sched_getaffinity");
  }
  for(int cpu = 0; cpu < CPU_SETSIZE; ++cpu){
    if(CPU_ISSET(cpu, &available)){
      cpu_set_t selected;
      CPU_ZERO(&selected);
      CPU_SET(cpu, &selected);
      if(sched_setaffinity(0, sizeof(selected), &selected) != 0){
        check(-errno, "sched_setaffinity");
      }
      return cpu;
    }
  }
  throw std::runtime_error("no available CPU");
}

// A 16-bit bijection distributes /16 groups and keeps absent groups disjoint.
static uint32_t parent_network(uint32_t index){
  index = ((index ^ (index >> 7)) * UINT32_C(0x9e37)) & UINT32_C(0xffff);
  return (index ^ (index >> 9)) << 16;
}

static LookupKey key(uint32_t length, uint32_t address){
  return {length, htonl(address)};
}

static std::vector<Prefix> prefixes_for(unsigned entries){
  std::vector<Prefix> prefixes;
  prefixes.reserve(entries);
  for(uint32_t group = 0; group < entries / 4; ++group){
    uint32_t parent = parent_network(group);
    uint32_t subnet = parent | (((group * 73 + 19) & 255) << 8);
    uint32_t host = (group * 29 + 7) & 127;
    prefixes.push_back({key(16, parent), group * 4 + 1});
    prefixes.push_back({key(24, subnet), group * 4 + 2});
    prefixes.push_back({key(25, subnet), group * 4 + 3});
    prefixes.push_back({key(32, subnet | host), group * 4 + 4});
  }
  return prefixes;
}

static void make_workload(LookupWorkload& workload, unsigned entries, Traffic traffic){
  workload.mask = entries - 1;
  for(uint32_t i = 0; i < entries; ++i){
    uint32_t group = i / 4;
    uint32_t offset = i % 4;
    uint32_t subnet = parent_network(group) | (((group * 73 + 19) & 255) << 8);
    uint32_t host = (group * 29 + 7) & 127;
    uint32_t address = subnet | host;
    uint32_t expected = group * 4 + 4;
    switch(traffic){
      case Traffic::exact_hit:
        break;
      case Traffic::prefix_hit:
        address = subnet | ((host + offset + 1) & 127);
        expected = group * 4 + 3;
        break;
      case Traffic::fallback:
        if(offset & 1){
          address = parent_network(group) | (((group * 73 + 20) & 255) << 8) |
            ((group * 19 + offset * 13) & 255);
          expected = group * 4 + 1;
        }else{
          address = subnet | 128 | ((group * 19 + offset * 13) & 127);
          expected = group * 4 + 2;
        }
        break;
      case Traffic::miss:
        address = parent_network(entries / 4 + group) | (((group * 37 + offset * 17) & 255) << 8) |
          ((group * 13 + offset * 29) & 255);
        expected = 0;
        break;
    }
    workload.queries[i] = {key(32, address), expected};
  }
  std::mt19937 random(1);
  std::shuffle(workload.queries, workload.queries + entries, random);
}

static uint64_t prefix_id(uint32_t length, uint32_t address){
  return (uint64_t{length} << 32) | (length ? address & (UINT32_MAX << (32 - length)) : 0);
}

static Expected verify_workload(const std::vector<Prefix>& prefixes, const LookupWorkload& workload){
  std::unordered_map<uint64_t, uint32_t> reference;
  reference.reserve(prefixes.size());
  for(const auto& prefix : prefixes){
    require(reference.emplace(prefix_id(prefix.key.prefixlen, ntohl(prefix.key.data)), prefix.value).second,
      "duplicate prefix in benchmark table");
  }
  Expected expected{0, 0, workload.mask + 1};
  for(unsigned i = 0; i < expected.queries; ++i){
    const auto& query = workload.queries[i];
    uint32_t address = ntohl(query.key.data);
    uint32_t value = 0;
    for(unsigned length = query.key.prefixlen + 1; length--;){
      auto found = reference.find(prefix_id(length, address));
      if(found != reference.end()){
        value = found->second;
        break;
      }
    }
    require(value == query.expected, "generated query disagrees with independent prefix reference");
    expected.checksum += value;
    expected.hits += value != 0;
  }
  return expected;
}

static void validate(const LookupState& state, uint64_t operations, const Expected& expected){
  uint64_t cycles = operations / expected.queries;
  require(state.cursor == 0 && state.hits == cycles * expected.hits && state.checksum == cycles * expected.checksum,
    "lookup checksum, hit count, or query cursor mismatch");
}

template <bool Lookup, typename M>
__attribute__((noinline)) static void flat_batch(const M& map, const volatile LookupWorkload& workload,
    LookupState& state){
  uint32_t cursor = state.cursor;
  uint32_t mask = workload.mask & (LOOKUP_BENCH_MAX_QUERIES - 1);
  uint64_t checksum = 0;
  uint64_t hits = 0;
  for(unsigned i = 0; i < LOOKUP_BENCH_BATCH; ++i){
    uint32_t index = (cursor + i) & mask;
    LookupKey query{workload.queries[index].key.prefixlen, workload.queries[index].key.data};
    if constexpr(Lookup){
      const uint32_t* value = map.lookup(query);
      if(value){
        checksum += *value;
        ++hits;
      }
    }else{
      __asm__ volatile("" : "+r"(query.prefixlen), "+r"(query.data));
      uint32_t value = workload.queries[index].expected;
      checksum += value;
      hits += value != 0;
    }
  }
  state.cursor = (cursor + LOOKUP_BENCH_BATCH) & mask;
  state.checksum += checksum;
  state.hits += hits;
}

template <bool Lookup, typename M>
static double measure_flat(const M& map, const LookupWorkload& workload, const Config& config, const Expected& expected){
  LookupState state{};
  auto begin = std::chrono::steady_clock::now();
  for(unsigned i = 0; i < config.repeat; ++i){
    flat_batch<Lookup>(map, workload, state);
  }
  double ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - begin).count();
  uint64_t operations = uint64_t{config.repeat} * LOOKUP_BENCH_BATCH;
  validate(state, operations, expected);
  return ns / operations;
}

using BpfObject = std::unique_ptr<bpf_object, decltype(&bpf_object__close)>;

static BpfObject open_object(const char* path){
  bpf_object* object = bpf_object__open_file(path, nullptr);
  if(object == nullptr){
    check(-errno, "open BPF object");
  }
  return BpfObject(object, bpf_object__close);
}

struct KernelMap{
  BpfObject object;
  int state_fd;
  int lookup_fd;
  int control_fd;

  KernelMap(const Config& config, const LookupWorkload& workload, unsigned capacity,
      const std::vector<Prefix>& prefixes) : object(open_object(config.object_path.c_str())){
    bpf_map* table = bpf_object__find_map_by_name(object.get(), "table");
    bpf_map* rodata = bpf_object__find_map_by_name(object.get(), ".rodata");
    bpf_map* bss = bpf_object__find_map_by_name(object.get(), ".bss");
    require(table && rodata && bss, "BPF object is missing benchmark maps");
    require(bpf_map__type(table) == BPF_MAP_TYPE_LPM_TRIE && bpf_map__map_flags(table) == BPF_F_NO_PREALLOC &&
      bpf_map__key_size(table) == sizeof(LookupKey) && bpf_map__value_size(table) == sizeof(uint32_t),
      "BPF table must be an IPv4 LPM trie with BPF_F_NO_PREALLOC and 4-byte values");
    require(bpf_map__value_size(rodata) == sizeof(LookupWorkload) &&
      bpf_map__value_size(bss) == sizeof(LookupState), "BPF and host workload/state layouts differ");
    check(bpf_map__set_max_entries(table, capacity), "set BPF capacity");
    check(bpf_map__set_initial_value(rodata, &workload, sizeof(workload)), "initialize BPF queries");
    check(bpf_object__load(object.get()), "load unattached BPF benchmark");
    state_fd = bpf_map__fd(bss);
    lookup_fd = program_fd("lookup_bench");
    control_fd = program_fd("lookup_control");
    std::printf("  bpf map=LPM_TRIE no_prealloc=1 lookup_jit_bytes=%u control_jit_bytes=%u\n",
      jit_size(lookup_fd), jit_size(control_fd));
    for(const auto& prefix : prefixes){
      check(bpf_map_update_elem(bpf_map__fd(table), &prefix.key, &prefix.value, BPF_NOEXIST), "populate BPF LPM trie");
    }
    for(unsigned i = 0; i <= workload.mask; ++i){
      const auto& query = workload.queries[i];
      uint32_t value;
      int result = bpf_map_lookup_elem(bpf_map__fd(table), &query.key, &value);
      if(result == -ENOENT){
        require(query.expected == 0, "BPF preflight lookup missed an expected prefix");
      }else{
        check(result, "BPF preflight lookup");
        require(query.expected != 0 && value == query.expected, "BPF preflight lookup returned an incorrect value");
      }
    }
  }

  int program_fd(const char* name) const{
    bpf_program* program = bpf_object__find_program_by_name(object.get(), name);
    require(program != nullptr, "BPF object is missing a benchmark program");
    require(bpf_program__type(program) == BPF_PROG_TYPE_XDP, "benchmark program must be XDP");
    return bpf_program__fd(program);
  }

  static unsigned jit_size(int fd){
    bpf_prog_info info{};
    uint32_t size = sizeof(info);
    check(bpf_obj_get_info_by_fd(fd, &info, &size), "query BPF JIT status");
    require(info.jited_prog_len != 0, "BPF JIT is disabled or its status is inaccessible; refusing interpreter timings");
    return info.jited_prog_len;
  }

  double measure(bool lookup, const Config& config, const Expected& expected) const{
    uint32_t zero = 0;
    LookupState state{};
    check(bpf_map_update_elem(state_fd, &zero, &state, BPF_ANY), "reset BPF benchmark state");
    unsigned char packet[64]{};
    bpf_test_run_opts options{};
    options.sz = sizeof(options);
    options.data_in = packet;
    options.data_size_in = sizeof(packet);
    options.repeat = static_cast<int>(config.repeat);
    check(bpf_prog_test_run_opts(lookup ? lookup_fd : control_fd, &options), "test-run unattached BPF program");
    require(options.retval == XDP_PASS && options.duration > 0, "invalid BPF test-run result or duration");
    check(bpf_map_lookup_elem(state_fd, &zero, &state), "read BPF benchmark state");
    validate(state, uint64_t{config.repeat} * LOOKUP_BENCH_BATCH, expected);
    // duration is the average ns per program invocation, not the total.
    return double(options.duration) / LOOKUP_BENCH_BATCH;
  }
};

static double median(std::vector<double> values){
  std::sort(values.begin(), values.end());
  size_t middle = values.size() / 2;
  return values.size() % 2 ? values[middle] : (values[middle - 1] + values[middle]) / 2;
}

static double report(const char* name, const std::vector<double>& lookup, const std::vector<double>& control){
  double ns = median(lookup);
  auto range = std::minmax_element(lookup.begin(), lookup.end());
  std::printf("  %-4s lookup_ns/op=%.3f Mops/s=%.3f control_ns/op=%.3f min=%.3f max=%.3f\n",
    name, ns, 1000 / ns, median(control), *range.first, *range.second);
  return ns;
}

template <unsigned Capacity>
static void bench(const Config& config){
  using M = flat_lpm<LookupKey, uint32_t, Capacity, 1>;
  static_assert(Capacity >= 8 && Capacity <= LOOKUP_BENCH_MAX_QUERIES && std::has_single_bit(Capacity));
  for(unsigned occupancy : {50u, 100u}){
    unsigned entries = Capacity * occupancy / 100;
    auto prefixes = prefixes_for(entries);
    for(Traffic traffic : {Traffic::exact_hit, Traffic::prefix_hit, Traffic::fallback, Traffic::miss}){
      auto map = std::make_unique<M>();
      for(const auto& prefix : prefixes){
        require(map->insert(0, prefix.key, prefix.value) == M::Result::ok, "populate flat LPM trie failed");
      }
      require(map->size() == entries, "flat LPM trie prefix count mismatch");
      auto workload = std::make_unique<LookupWorkload>();
      make_workload(*workload, entries, traffic);
      Expected expected = verify_workload(prefixes, *workload);
      for(unsigned i = 0; i < expected.queries; ++i){
        const auto& query = workload->queries[i];
        const uint32_t* value = map->lookup(query.key);
        require((value != nullptr) == (query.expected != 0) && (!value || *value == query.expected),
          "flat preflight lookup returned an incorrect value");
      }
      std::printf("capacity=%u entries=%u occupancy=%u%% groups=%u queries=%u workload=%s flat_bytes=%zu flat_slots=%zu\n",
        Capacity, entries, occupancy, entries / 4, expected.queries, TrafficNames[static_cast<unsigned>(traffic)],
        sizeof(M), static_cast<size_t>(M::slot_capacity()));
      std::unique_ptr<KernelMap> kernel;
      if(!config.flat_only){
        kernel = std::make_unique<KernelMap>(config, *workload, Capacity, prefixes);
      }
      auto flat_lookup = [&]{ return measure_flat<true>(*map, *workload, config, expected); };
      auto flat_control = [&]{ return measure_flat<false>(*map, *workload, config, expected); };
      flat_control();
      flat_lookup();
      if(kernel){
        kernel->measure(false, config, expected);
        kernel->measure(true, config, expected);
      }
      std::vector<double> flat_times, flat_controls, bpf_times, bpf_controls;
      for(unsigned sample = 0; sample < config.samples; ++sample){
        auto flat_run = [&]{
          if(sample % 2){
            flat_times.push_back(flat_lookup());
            flat_controls.push_back(flat_control());
          }else{
            flat_controls.push_back(flat_control());
            flat_times.push_back(flat_lookup());
          }
        };
        auto bpf_run = [&]{
          if(sample % 2){
            bpf_times.push_back(kernel->measure(true, config, expected));
            bpf_controls.push_back(kernel->measure(false, config, expected));
          }else{
            bpf_controls.push_back(kernel->measure(false, config, expected));
            bpf_times.push_back(kernel->measure(true, config, expected));
          }
        };
        if(kernel && sample % 2){
          bpf_run();
          flat_run();
        }else{
          flat_run();
          if(kernel){
            bpf_run();
          }
        }
      }
      double flat_ns = report("flat", flat_times, flat_controls);
      if(kernel){
        double bpf_ns = report("bpf", bpf_times, bpf_controls);
        std::printf("  bpf/flat=%.3fx (>1 means flat is faster; raw medians, controls not subtracted)\n", bpf_ns / flat_ns);
      }
      std::printf("  per-query preflight, checksums, hit counts, and cursors verified; cycle_checksum=%llu cycle_hits=%llu\n",
        static_cast<unsigned long long>(expected.checksum), static_cast<unsigned long long>(expected.hits));
    }
  }
}

int main(int argc, char** argv){
  if(argc == 2 && std::strcmp(argv[1], "--help") == 0){
    usage(argv[0]);
    return 0;
  }
  std::setvbuf(stdout, nullptr, _IONBF, 0);
  try{
    Config config = config_from(argc, argv);
    if(!config.flat_only){
      check(libbpf_set_memlock_rlim(0), "disable libbpf memlock-limit adjustment");
    }
    int cpu = pin_cpu();
    utsname host;
    if(uname(&host) != 0){
      check(-errno, "uname");
    }
    std::printf("cpu=%d kernel=%s arch=%s compiler=%s libbpf=%s\n",
      cpu, host.release, host.machine, __VERSION__, libbpf_version_string());
    std::printf("address_bits=32 key_bytes=8 value_bytes=4 readers=1 writers=0 batch=%u repeat=%u samples=%u operations/sample=%llu\n",
      LOOKUP_BENCH_BATCH, config.repeat, config.samples, static_cast<unsigned long long>(config.repeat) * LOOKUP_BENCH_BATCH);
    std::puts("Prefixes=/16,/24,/25,/32; all queries=/32. Fallback hits are 50% /16 and 50% /24; no default route.");
    std::puts("Pointer lookup + value read; amortized throughput, not single-call latency. One warmup excluded.");
    if(config.flat_only){
      std::puts("mode=flat-only: no eBPF measurements or comparative speed ratios");
    }else{
      std::puts("mode=flat-vs-bpf: kernel test-run duration excludes syscall/setup; nothing attached or pinned");
    }
    bench<8192>(config);
    bench<65536>(config);
  }catch(const std::exception& error){
    std::fprintf(stderr, "Benchmark failed: %s\n"
      "No complete comparison was produced. BPF loading requires sufficient permissions and an enabled JIT.\n"
      "Use --flat-only for native-only results, or launch the benchmark with suitable privileges.\n", error.what());
    return 1;
  }
}
