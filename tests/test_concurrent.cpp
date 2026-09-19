#include "common.h"
#include <atomic>
#include <barrier>
#include <thread>

struct Value{
  uint32_t address;
  uint32_t length;
  uint64_t generation;
  uint64_t inverse;
};

template <size_t Bytes>
static Key<Bytes> route_key(uint32_t length, uint32_t address){
  Key<Bytes> k{length, {}};
  for(size_t i = 0; i < Bytes; ++i){
    k.data[i] = static_cast<unsigned char>(address >> ((3 - i % 4) * 8));
  }
  return k;
}

template <size_t Bytes>
static void churn(){
  using M = flat_lpm<Key<Bytes>, Value, 64, 3>;
  M m{};
  m.init_creator();
  auto make = [](uint32_t address, uint32_t length, uint64_t generation){
    return Value{address, length, generation, ~generation};
  };
  const auto fallback = route_key<Bytes>(0, 0);
  const auto a = route_key<Bytes>(M::max_prefixlen, 0x2a010001);
  const auto b = route_key<Bytes>(M::max_prefixlen, 0x81020304);
  auto changing = route_key<Bytes>(M::max_prefixlen, 0x11000001);
  auto ancestor = route_key<Bytes>(16, 0x2a010000);
  CHECK(m.insert(0, fallback, make(0, 0, 0)) == M::Result::ok);
  CHECK(m.insert(0, a, make(0x2a010001, M::max_prefixlen, 0)) == M::Result::ok);
  CHECK(m.insert(0, b, make(0x81020304, M::max_prefixlen, 0)) == M::Result::ok);
  CHECK(m.insert(1, changing, make(0x11000001, M::max_prefixlen, 0)) == M::Result::ok);
  CHECK(m.insert(2, ancestor, make(0x2a010000, 16, 0)) == M::Result::ok);
  std::barrier start(6);
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> reads{0};
  std::thread readers[2];
  for(auto& reader : readers){
    reader = std::thread([&]{
      start.arrive_and_wait();
      do{
        Value v;
        CHECK(m.lookup_copy(a, v) == M::Result::ok);
        CHECK(v.address == 0x2a010001 && v.length == M::max_prefixlen && v.inverse == ~v.generation);
        CHECK(m.lookup_copy(b, v) == M::Result::ok);
        CHECK(v.address == 0x81020304 && v.length == M::max_prefixlen && v.inverse == ~v.generation);
        CHECK(m.lookup(a) != nullptr && m.lookup(b) != nullptr);
        CHECK(m.lookup_copy(route_key<Bytes>(M::max_prefixlen, 0xffffffff), v) == M::Result::ok);
        CHECK(v.length == 0 && v.address == 0 && v.inverse == ~v.generation);
        CHECK(m.lookup_copy(route_key<Bytes>(M::max_prefixlen, 0x11000001), v) == M::Result::ok);
        CHECK(v.inverse == ~v.generation);
        CHECK(v.address == 0 || (v.address == 0x11000001 && v.length == M::max_prefixlen));
        unsigned callbacks = 0;
        m.iterate([&](const auto& k, Value& copy){
          CHECK(copy.inverse == ~copy.generation);
          auto expected = route_key<Bytes>(copy.length, copy.address);
          CHECK(std::memcmp(&k, &expected, sizeof(k)) == 0);
          ++callbacks;
        });
        CHECK(callbacks <= M::max_entries);
        reads.fetch_add(1, std::memory_order_relaxed);
      }while(!stop.load(std::memory_order_acquire));
    });
  }
  std::thread writers[3];
  writers[0] = std::thread([&]{
    start.arrive_and_wait();
    for(unsigned i = 1; i <= 20000; ++i){
      const auto& k = i % 2 ? a : b;
      auto v = make(i % 2 ? 0x2a010001 : 0x81020304, M::max_prefixlen, i);
      CHECK(retry<M>([&]{ return m.replace(0, k, v); }) == M::Result::ok);
      CHECK(retry<M>([&]{ return m.replace(0, fallback, make(0, 0, i)); }) == M::Result::ok);
    }
  });
  writers[1] = std::thread([&]{
    start.arrive_and_wait();
    for(unsigned i = 1; i <= 20000; ++i){
      CHECK(retry<M>([&]{ return m.erase(1, changing); }) == M::Result::ok);
      uint32_t address = i % 2 ? 0x11000001 : 0x11000002;
      changing = route_key<Bytes>(M::max_prefixlen, address);
      CHECK(retry<M>([&]{ return m.insert(1, changing, make(address, M::max_prefixlen, i)); }) == M::Result::ok);
    }
  });
  writers[2] = std::thread([&]{
    start.arrive_and_wait();
    for(unsigned i = 1; i <= 20000; ++i){
      CHECK(retry<M>([&]{ return m.erase(2, ancestor); }) == M::Result::ok);
      uint32_t length = i % 2 ? 16 : 8;
      ancestor = route_key<Bytes>(length, 0x2a010000);
      CHECK(retry<M>([&]{ return m.insert(2, ancestor, make(0x2a010000, length, i)); }) == M::Result::ok);
    }
  });
  start.arrive_and_wait();
  for(auto& writer : writers){
    writer.join();
  }
  stop.store(true, std::memory_order_release);
  for(auto& reader : readers){
    reader.join();
  }
  CHECK(reads > 0 && m.size() == 5);
  validate_storage(m);
  std::printf("churn bytes=%zu validated reads=%llu\n", Bytes, static_cast<unsigned long long>(reads.load()));
}

static void capacity_race(){
  using M = flat_lpm<Key<4>, uint32_t, 31, 4>;
  M m{};
  m.init_creator();
  std::barrier start(4);
  std::atomic<unsigned> inserted{0};
  std::thread writers[4];
  for(unsigned actor = 0; actor < 4; ++actor){
    writers[actor] = std::thread([&, actor]{
      start.arrive_and_wait();
      for(unsigned i = 0; i < 64; ++i){
        auto r = retry<M>([&]{ return m.insert(actor, key<4>(32, actor * 64 + i), i); });
        if(r == M::Result::full){
          return;
        }
        CHECK(r == M::Result::ok);
        ++inserted;
      }
      CHECK(false);
    });
  }
  for(auto& writer : writers){
    writer.join();
  }
  CHECK(inserted == M::max_entries && m.size() == M::max_entries);
  validate_storage(m);
}

template <typename T>
static void in_place_atomic(){
  struct Wrapped{ T data; };
  using M = flat_lpm<Key<4>, Wrapped, 1, 1>;
  M m{};
  m.init_creator();
  auto k = key<4>(0, 0);
  CHECK(m.insert(0, k, {0}) == M::Result::ok);
  auto* v = m.lookup(k);
  constexpr T high = static_cast<T>(~T{0});
  std::atomic<bool> stop{false};
  std::barrier start(2);
  std::thread writer([&]{
    start.arrive_and_wait();
    while(!stop.load(std::memory_order_relaxed)){
      __atomic_store_n(&v->data, high, __ATOMIC_RELEASE);
      __atomic_store_n(&v->data, T{0}, __ATOMIC_RELEASE);
    }
  });
  start.arrive_and_wait();
  for(unsigned i = 0; i < 20000; ++i){
    Wrapped out;
    CHECK(m.lookup_copy(k, out) == M::Result::ok);
    CHECK(out.data == 0 || out.data == high);
    m.iterate([&](const auto&, Wrapped& copy){ CHECK(copy.data == 0 || copy.data == high); });
  }
  stop.store(true, std::memory_order_relaxed);
  writer.join();
}

int main(){
  capacity_race();
  churn<4>();
  churn<8>();
  churn<16>();
  in_place_atomic<uint8_t>();
  in_place_atomic<uint16_t>();
  in_place_atomic<uint32_t>();
  in_place_atomic<uint64_t>();
  std::puts("CONCURRENT PASS");
}
