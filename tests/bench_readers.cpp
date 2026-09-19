#include "common.h"
#include <array>
#include <atomic>
#include <barrier>
#include <chrono>
#include <memory>
#include <thread>
#include <pthread.h>
#include <sched.h>

static constexpr unsigned Entries = 32768;
static constexpr unsigned Queries = 16384;
static constexpr unsigned Operations = 1000000;

static void pin(int cpu){
  cpu_set_t selected;
  CPU_ZERO(&selected);
  CPU_SET(cpu, &selected);
  CHECK(pthread_setaffinity_np(pthread_self(), sizeof(selected), &selected) == 0);
}

template <size_t Bytes>
static Key<Bytes> route(unsigned index){
  Key<Bytes> k{Bytes * 8 - 8, {}};
  k.data[0] = index >> 16;
  k.data[1] = index >> 8;
  k.data[2] = index;
  uint32_t random = index;
  for(size_t i = 3; i < Bytes; ++i){
    random = random * 1664525 + 1013904223;
    k.data[i] = random >> 24;
  }
  return k;
}

struct alignas(64) Stats{
  std::atomic<uint64_t> completed{0};
  uint64_t checksum = 0;
  uint64_t misses = 0;
};

template <size_t Bytes>
static void measure(unsigned readers, bool occasional_updates, const std::vector<int>& cpus){
  using M = flat_lpm<Key<Bytes>, uint32_t, Entries, 1>;
  auto m = std::make_unique<M>();
  m->init_creator();
  for(unsigned i = 0; i < Entries; ++i){
    CHECK(m->insert(0, route<Bytes>(i), i) == M::Result::ok);
  }
  auto queries = std::make_unique<std::array<Key<Bytes>, Queries>>();
  for(unsigned i = 0; i < Queries; ++i){
    auto k = route<Bytes>((i * 40503) % Entries);
    k.prefixlen = Bytes * 8;
    k.data[Bytes - 1] ^= 0xff;
    if(i % 8 == 0){
      k.data[0] = 0x80;
    }
    (*queries)[i] = k;
  }
  Stats stats[8];
  std::barrier start(readers + 1 + unsigned(occasional_updates));
  std::atomic<bool> stop{false};
  uint64_t writes = 0;
  std::thread writer;
  if(occasional_updates){
    writer = std::thread([&]{
      pin(cpus[readers]);
      start.arrive_and_wait();
      while(!stop.load(std::memory_order_relaxed)){
        uint64_t completed = 0;
        for(unsigned i = 0; i < readers; ++i){
          completed += stats[i].completed.load(std::memory_order_relaxed);
        }
        if(writes < completed / 1000){
          unsigned index = (writes * 7919) % Entries;
          CHECK(m->replace(0, route<Bytes>(index), index) == M::Result::ok);
          ++writes;
        }else{
          std::this_thread::yield();
        }
      }
    });
  }
  std::vector<std::thread> workers;
  for(unsigned actor = 0; actor < readers; ++actor){
    workers.emplace_back([&, actor]{
      pin(cpus[actor]);
      start.arrive_and_wait();
      for(unsigned i = 0; i < Operations; ++i){
        uint32_t value;
        auto r = m->lookup_copy((*queries)[(i * 40503 + actor * 13) % Queries], value);
        if(r == M::Result::ok){
          stats[actor].checksum += value;
        }else{
          CHECK(r == M::Result::absent);
          ++stats[actor].misses;
        }
        if(i % 1024 == 1023){
          stats[actor].completed.store(i + 1, std::memory_order_relaxed);
        }
      }
      stats[actor].completed.store(Operations, std::memory_order_relaxed);
    });
  }
  auto begin = std::chrono::steady_clock::now();
  start.arrive_and_wait();
  for(auto& worker : workers){
    worker.join();
  }
  double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - begin).count();
  stop.store(true, std::memory_order_relaxed);
  if(writer.joinable()){
    writer.join();
  }
  uint64_t checksum = 0;
  uint64_t misses = 0;
  for(unsigned i = 0; i < readers; ++i){
    checksum += stats[i].checksum;
    misses += stats[i].misses;
  }
  CHECK(misses == uint64_t(Operations) * readers / 8);
  double lookups = double(Operations) * readers;
  std::printf("bytes=%zu readers=%u traffic=%-10s MiB=%.2f ns/lookup=%.2f Mlookups/s=%.2f writes=%llu read%%=%.3f checksum=%llu\n",
    Bytes, readers, occasional_updates ? "99.9% read" : "read only", sizeof(M) / 1048576.0,
    seconds * 1e9 / lookups, lookups / seconds / 1e6, static_cast<unsigned long long>(writes),
    100 * lookups / (lookups + writes), static_cast<unsigned long long>(checksum));
}

int main(){
  cpu_set_t available;
  CHECK(sched_getaffinity(0, sizeof(available), &available) == 0);
  std::vector<int> cpus;
  for(int cpu = 0; cpu < CPU_SETSIZE; ++cpu){
    if(CPU_ISSET(cpu, &available)){
      cpus.push_back(cpu);
    }
  }
  std::printf("entries=%u queries=%u lookups/reader=%u miss-rate=12.5%% CPUs:", Entries, Queries, Operations);
  for(size_t i = 0; i < cpus.size() && i < 9; ++i){
    std::printf(" %d", cpus[i]);
  }
  std::puts("");
  for(unsigned readers : {1u, 4u, 8u}){
    for(bool updates : {false, true}){
      if(readers + unsigned(updates) <= cpus.size()){
        measure<4>(readers, updates, cpus);
        measure<8>(readers, updates, cpus);
        measure<16>(readers, updates, cpus);
      }
    }
  }
}
