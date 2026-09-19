#include "common.h"
#include <algorithm>
#include <random>

template <size_t Bytes>
static bool matches(const Key<Bytes>& prefix, const Key<Bytes>& query){
  if(prefix.prefixlen > query.prefixlen){
    return false;
  }
  for(uint32_t i = 0; i < prefix.prefixlen; ++i){
    if((prefix.data[i / 8] ^ query.data[i / 8]) & (128 >> (i % 8))){
      return false;
    }
  }
  return true;
}

template <size_t Bytes>
struct Record{
  Key<Bytes> key;
  uint64_t value;
};

template <size_t Bytes, typename M>
static void lookup_check(const M& m, const std::vector<Record<Bytes>>& records, const Key<Bytes>& query){
  const Record<Bytes>* best = nullptr;
  for(const auto& r : records){
    if(matches(r.key, query) && (!best || r.key.prefixlen > best->key.prefixlen)){
      best = &r;
    }
  }
  uint64_t out = UINT64_MAX;
  auto result = m.lookup_copy(query, out);
  if(best){
    CHECK(result == M::Result::ok && out == best->value);
    CHECK(m.lookup(query) && *m.lookup(query) == best->value);
  }else{
    CHECK(result == M::Result::absent && out == UINT64_MAX);
    CHECK(m.lookup(query) == nullptr);
  }
}

template <size_t Bytes, typename M>
static void enumeration_check(const M& m, const std::vector<Record<Bytes>>& records){
  std::vector<bool> seen(records.size());
  unsigned visited = 0;
  m.iterate([&](const auto& k, uint64_t& value){
    auto p = std::find_if(records.begin(), records.end(), [&](const auto& r){
      return std::memcmp(&k, &r.key, sizeof(k)) == 0;
    });
    CHECK(p != records.end());
    CHECK(p->value == value);
    auto index = p - records.begin();
    CHECK(!seen[index]);
    seen[index] = true;
    ++visited;
  });
  CHECK(visited == records.size() && m.size() == records.size());
  validate_storage(m);
}

template <size_t Bytes>
static void randomized(unsigned rounds){
  using M = flat_lpm<Key<Bytes>, uint64_t, 31, 4>;
  M m{};
  m.init_creator();
  std::vector<Record<Bytes>> records;
  std::mt19937_64 random(727 + Bytes);
  for(unsigned step = 0; step < rounds; ++step){
    Key<Bytes> k;
    for(auto& byte : k.data){
      byte = random();
    }
    k.prefixlen = random() % (M::max_prefixlen + 1);
    if(!records.empty() && random() % 3 != 0){
      k = records[random() % records.size()].key;
      switch(random() % 3){
        case 0: k.prefixlen = random() % (M::max_prefixlen + 1); break;
        case 1: k.data[random() % Bytes] ^= 1 << (random() % 8); break;
        default: break;
      }
    }
    auto exact = std::find_if(records.begin(), records.end(), [&](const auto& r){
      return r.key.prefixlen == k.prefixlen && matches(r.key, k);
    });
    bool exists = exact != records.end();
    if(random() % 4 == 0){
      auto r = m.erase(step % 4, k);
      CHECK(r == (exists ? M::Result::ok : M::Result::absent));
      if(exists){
        records.erase(exact);
      }
    }else{
      uint64_t value = random();
      unsigned flags = random() % 3;
      auto expected = M::Result::ok;
      if(exists && flags == 1){
        expected = M::Result::exists;
      }else if(!exists && flags == 2){
        expected = M::Result::absent;
      }else if(!exists && records.size() == M::max_entries){
        expected = M::Result::full;
      }
      bool inserted = exists;
      CHECK(m.update(step % 4, k, value, flags, &inserted) == expected);
      if(expected == M::Result::ok){
        CHECK(inserted == !exists);
        if(exists){
          *exact = {k, value};
        }else{
          records.push_back({k, value});
        }
      }else{
        CHECK(inserted == exists);
      }
    }
    lookup_check(m, records, k);
    k.prefixlen = M::max_prefixlen;
    lookup_check(m, records, k);
    k.data[0] ^= 0xff;
    lookup_check(m, records, k);
    if(step % 64 == 0){
      enumeration_check(m, records);
    }
  }
  enumeration_check(m, records);
  std::printf("randomized bytes=%zu rounds=%u\n", Bytes, rounds);
}

static void exhaustive(){
  using M = flat_lpm<Key<1>, uint64_t, 15, 1>;
  std::vector<Key<1>> keys;
  for(unsigned bits = 0; bits <= 3; ++bits){
    for(unsigned data = 0; data < (1u << bits); ++data){
      keys.push_back(key<1>(bits, data << (8 - bits)));
    }
  }
  M m{};
  m.init_creator();
  for(unsigned mask = 0; mask < (1u << keys.size()); ++mask){
    std::vector<Record<1>> records;
    for(size_t i = 0; i < keys.size(); ++i){
      if(mask & (1u << i)){
        CHECK(m.insert(0, keys[i], i) == M::Result::ok);
        records.push_back({keys[i], i});
      }
    }
    for(unsigned data = 0; data < 8; ++data){
      for(unsigned bits = 0; bits <= 3; ++bits){
        lookup_check(m, records, key<1>(bits, data << 5));
      }
    }
    enumeration_check(m, records);
    if(mask & 1){
      std::reverse(records.begin(), records.end());
    }
    for(const auto& r : records){
      CHECK(m.erase(0, r.key) == M::Result::ok);
    }
    CHECK(m.size() == 0);
    validate_storage(m);
  }
  std::puts("exhaustive 3-bit prefix sets=32768");
}

static void every_prefix_length(){
  using M = flat_lpm<Key<256>, uint64_t, 2049, 2>;
  auto* m = new M;
  m->init_creator();
  Key<256> k{};
  for(auto& byte : k.data){
    byte = 0xa5;
  }
  for(uint32_t bits = 0; bits <= M::max_prefixlen; ++bits){
    k.prefixlen = bits;
    CHECK(m->insert(0, k, bits) == M::Result::ok);
  }
  CHECK(m->size() == 2049);
  unsigned visits = 0;
  m->iterate([&](const auto& p, uint64_t& value){
    CHECK(p.prefixlen == M::max_prefixlen - visits && value == p.prefixlen);
    ++visits;
  });
  CHECK(visits == 2049);
  for(uint32_t bits = M::max_prefixlen + 1; bits--;){
    uint64_t value = UINT64_MAX;
    CHECK(m->lookup_copy(k, value) == M::Result::ok && value == bits);
    auto exact = k;
    exact.prefixlen = bits;
    CHECK(m->erase(1, exact) == M::Result::ok);
  }
  CHECK(m->lookup(k) == nullptr);
  validate_storage(*m);
  delete m;
}

int main(){
  exhaustive();
  randomized<1>(20000);
  randomized<2>(8000);
  randomized<3>(8000);
  randomized<4>(20000);
  randomized<8>(20000);
  randomized<16>(8000);
  randomized<256>(2000);
  every_prefix_length();
  std::puts("MODEL PASS");
}
