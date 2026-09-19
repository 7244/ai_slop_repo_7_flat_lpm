#include "common.h"
#include <barrier>
#include <thread>

template <uintptr_t C, uintptr_t T, uintptr_t D>
static void idle_caches(){
  using M = flat_lpm<Key<4>, uint32_t, C, T, D>;
  M m{};
  m.init_creator();
  for(uintptr_t actor = 0; actor < T; ++actor){
    for(unsigned round = 0; round < 8; ++round){
      // Full-length, distinct prefixes require exactly 2*C-1 nodes.
      for(uint32_t i = 0; i < C; ++i){
        CHECK(m.insert(actor, key<4>(32, i * 7919), i) == M::Result::ok);
      }
      CHECK(m.size() == C);
      CHECK(m.insert(actor, key<4>(32, UINT32_MAX), 0) == M::Result::full);
      validate_storage(m);
      for(unsigned pass = 0; pass < 4; ++pass){
        for(uint32_t i = 0; i < C; ++i){
          CHECK(m.replace(actor, key<4>(32, i * 7919), i + pass) == M::Result::ok);
          CHECK(*m.lookup(key<4>(32, i * 7919)) == i + pass);
        }
      }
      for(uint32_t i = 0; i < C; ++i){
        CHECK(m.erase((actor + round + 1) % T, key<4>(32, i * 7919)) == M::Result::ok);
      }
      CHECK(m.size() == 0);
      validate_storage(m);
    }
  }
}

template <uintptr_t C, uintptr_t T, uintptr_t D>
static void concurrent_recycling(){
  using M = flat_lpm<Key<4>, uint32_t, C, T, D>;
  M m{};
  m.init_creator();
  std::barrier phase(T);
  std::thread writers[T];
  for(uintptr_t actor = 0; actor < T; ++actor){
    writers[actor] = std::thread([&, actor]{
      for(unsigned round = 0; round < 32; ++round){
        for(uint32_t i = actor; i < C; i += T){
          CHECK(retry<M>([&]{ return m.insert(actor, key<4>(32, i), i); }) == M::Result::ok);
        }
        phase.arrive_and_wait();
        CHECK(m.size() == C);
        phase.arrive_and_wait();
        for(uint32_t i = (actor + round + 1) % T; i < C; i += T){
          CHECK(retry<M>([&]{ return m.erase(actor, key<4>(32, i)); }) == M::Result::ok);
        }
        phase.arrive_and_wait();
        CHECK(m.size() == 0);
        phase.arrive_and_wait();
      }
    });
  }
  for(auto& writer : writers){
    writer.join();
  }
  validate_storage(m);
}

int main(){
  idle_caches<1, 1, 4>();
  idle_caches<1, 8, 4>();
  idle_caches<4, 2, 1>();
  idle_caches<17, 4, 4>();
  idle_caches<65, 8, 1>();
  idle_caches<257, 4, 8>();
  concurrent_recycling<1, 8, 4>();
  concurrent_recycling<31, 4, 4>();
  concurrent_recycling<65, 8, 1>();
  concurrent_recycling<257, 4, 8>();
  std::puts("CAPACITY PASS");
}
