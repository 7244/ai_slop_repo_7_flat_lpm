#pragma once
#include <cstdio>
#include <cstdlib>
#include <vector>
#include <flat_lpm.h>

#define CHECK(c) do{ if(!(c)){ std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); std::abort(); } }while(0)

template <size_t Bytes>
struct __attribute__((packed)) Key{
  uint32_t prefixlen;
  unsigned char data[Bytes];
};

template <size_t Bytes>
static Key<Bytes> key(uint32_t length, uint64_t data){
  static_assert(Bytes <= 8);
  Key<Bytes> k{length, {}};
  for(size_t i = 0; i < Bytes; ++i){
    k.data[i] = static_cast<unsigned char>(data >> ((Bytes - 1 - i) * 8));
  }
  return k;
}

template <typename M, typename Fn>
static typename M::Result retry(Fn&& fn){
  for(;;){
    auto r = fn();
    if(r != M::Result::contention){
      return r;
    }
    M::spin_pause();
  }
}

// Account for every ID, including free blocks and idle actors' two caches.
template <typename M>
static void validate_storage(const M& m){
  std::vector<bool> seen(M::slot_capacity());
  auto take = [&](uint32_t id){
    CHECK(id < seen.size());
    CHECK(!seen[id]);
    seen[id] = true;
  };
  uint64_t live = 0;
  uint64_t nodes = 0;
  auto walk = [&](auto&& self, uint32_t id) -> void{
    if(id == M::EMPTY){
      return;
    }
    take(id);
    ++nodes;
    const auto& n = m.flwb.datas[id];
    auto length = M::prefix_of(n.prefix);
    CHECK(length <= M::max_prefixlen);
    if(n.prefix & M::INTERMEDIATE){
      CHECK(n.child[0] != M::EMPTY && n.child[1] != M::EMPTY);
    }else{
      ++live;
    }
    for(unsigned side = 0; side < 2; ++side){
      if(n.child[side] == M::EMPTY){
        continue;
      }
      const auto& child = m.flwb.datas[n.child[side]];
      CHECK(M::prefix_of(child.prefix) > length);
      for(uint32_t b = 0; b < length; ++b){
        CHECK(((n.data.bytes[b / 8] ^ child.data.bytes[b / 8]) & (128 >> (b % 8))) == 0);
      }
      CHECK(((child.data.bytes[length / 8] >> (7 - length % 8)) & 1u) == side);
      self(self, n.child[side]);
    }
  };
  walk(walk, m.root);
  CHECK(live == m.size());
  CHECK(nodes <= (live ? 2 * live - 1 : 0));
  for(const auto& spare : m.spares){
    take(spare.id);
  }
  for(const auto& td : m.flwb.thread_data){
    for(auto p = td.current_block_ptr; p != td.block_size_ptr; ++p){
      take(*p);
    }
    if(td.current_block_ptr != td.block_index_ptr[0]){
      for(uintptr_t i = 0; i < M::storage_t::data_per_block; ++i){
        take(td.block_index_ptr[0][i]);
      }
    }
  }
  for(auto block : m.flwb.ring_full_cold_data.data){
    if(block != UINT32_MAX){
      for(auto id : m.flwb.blocks[block]){
        take(id);
      }
    }
  }
  for(bool present : seen){
    CHECK(present);
  }
}
