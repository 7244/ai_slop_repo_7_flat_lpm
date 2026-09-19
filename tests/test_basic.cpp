#include "common.h"
#include <array>
#include <stdexcept>
#include <utility>

static void semantics(){
  using M = flat_lpm<Key<4>, uint32_t, 8, 2>;
  M m{};
  m.init_creator();
  CHECK(m.is_initialized());
  CHECK(m.size() == 0);
  uint32_t out = 999;
  CHECK(m.lookup_copy(key<4>(32, 0), out) == M::Result::absent && out == 999);
  CHECK(m.insert(0, key<4>(0, 0xdeadbeef), 1) == M::Result::ok);
  CHECK(m.insert(0, key<4>(8, 0x0affffff), 2) == M::Result::ok);
  CHECK(m.insert(1, key<4>(16, 0x0a020000), 3) == M::Result::ok);
  CHECK(m.insert(1, key<4>(17, 0x0a028001), 4) == M::Result::ok);
  CHECK(m.insert(0, key<4>(32, 0x0a028009), 5) == M::Result::ok);
  CHECK(*m.lookup(key<4>(32, 0x0a028009)) == 5);
  CHECK(*m.lookup(key<4>(32, 0x0a02800a)) == 4);
  CHECK(*m.lookup(key<4>(32, 0x0a020001)) == 3);
  CHECK(*m.lookup(key<4>(32, 0x0a030001)) == 2);
  CHECK(*m.lookup(key<4>(32, 0x0b000000)) == 1);
  CHECK(*m.lookup(key<4>(16, 0x0a028009)) == 3);
  CHECK(*m.lookup(key<4>(7, 0x0a028009)) == 1);
  CHECK(*m.lookup(key<4>(0, 0)) == 1);
  CHECK(m.insert(0, key<4>(8, 0x0a000001), 88) == M::Result::exists);
  CHECK(m.erase(0, key<4>(32, 0x0a030001)) == M::Result::absent);
  CHECK(m.replace(0, key<4>(32, 0x0a030001), 88) == M::Result::absent);
  CHECK(m.erase(0, key<4>(32, 0x0a028009)) == M::Result::ok);
  CHECK(*m.lookup(key<4>(32, 0x0a028009)) == 4);
  CHECK(m.erase(0, key<4>(17, 0x0a02ffff)) == M::Result::ok);
  CHECK(*m.lookup(key<4>(32, 0x0a028009)) == 3);
  bool inserted = true;
  CHECK(m.upsert(0, key<4>(8, 0x0a123456), 6, &inserted) == M::Result::ok && !inserted);
  bool preserved = false;
  m.iterate([&](const Key<4>& k, uint32_t& v){
    if(k.prefixlen == 8){
      auto expected = key<4>(8, 0x0a123456);
      preserved = std::memcmp(&k, &expected, sizeof(k)) == 0 && v == 6;
    }
  });
  CHECK(preserved);
  CHECK(m.erase(1, key<4>(0, 0)) == M::Result::ok);
  CHECK(!m.lookup(key<4>(32, 0x0b000000)));
  CHECK(m.erase(1, key<4>(8, 0x0a000000)) == M::Result::ok);
  CHECK(m.erase(1, key<4>(16, 0x0a02abcd)) == M::Result::ok);
  CHECK(m.size() == 0);
  validate_storage(m);
}

static void flags_and_errors(){
  using M = flat_lpm<Key<1>, uint32_t, 2, 2>;
  M m{};
  m.init_creator();
  auto a = key<1>(8, 0);
  auto b = key<1>(8, 128);
  auto missing = key<1>(8, 64);
  auto invalid = key<1>(9, 0);
  bool inserted = false;
  CHECK(m.update(0, a, 10, 0, &inserted) == M::Result::ok && inserted);
  CHECK(m.update(0, b, 20, 1) == M::Result::ok);
  CHECK(m.update(0, a, 30, 1, &inserted) == M::Result::exists && inserted);
  CHECK(m.update(0, missing, 30, 2, &inserted) == M::Result::absent && inserted);
  CHECK(m.upsert(0, missing, 30, &inserted) == M::Result::full && inserted);
  CHECK(m.insert(0, key<1>(0, 0), 30) == M::Result::full);
  CHECK(m.replace(1, a, 40) == M::Result::ok);
  CHECK(m.upsert(0, b, 50, &inserted) == M::Result::ok && !inserted);
  CHECK(m.update(0, a, 99, 3) == M::Result::invalid);
  CHECK(m.update(0, a, 99, UINT64_C(1) << 32) == M::Result::invalid);
  CHECK(m.insert(2, a, 99) == M::Result::invalid);
  CHECK(m.erase(2, a) == M::Result::invalid);
  CHECK(m.insert(0, invalid, 99) == M::Result::invalid);
  CHECK(m.erase(0, invalid) == M::Result::invalid);
  CHECK(m.lookup(invalid) == nullptr);
  uint32_t out = 123;
  CHECK(m.lookup_copy(invalid, out) == M::Result::invalid && out == 123);
  CHECK(m.lookup_copy(missing, out) == M::Result::absent && out == 123);
  CHECK(M::try_lock(m.writer_lock));
  CHECK(m.insert(0, missing, 99) == M::Result::contention);
  CHECK(m.replace(0, a, 99) == M::Result::contention);
  CHECK(m.upsert(0, a, 99, &inserted) == M::Result::contention && !inserted);
  CHECK(m.erase(0, a) == M::Result::contention);
  CHECK(m.lookup_copy(a, out) == M::Result::ok && out == 40);
  unsigned visited = 0;
  m.iterate([&](const auto&, auto&){ ++visited; });
  CHECK(visited == 2);
  M::unlock(m.writer_lock);
  errno = EDOM;
  CHECK(M::error_number(M::Result::ok) == 0);
  CHECK(M::error_number(M::Result::exists) == EEXIST);
  CHECK(M::error_number(M::Result::absent) == ENOENT);
  CHECK(M::error_number(M::Result::full) == ENOSPC);
  CHECK(M::error_number(M::Result::contention) == EAGAIN);
  CHECK(M::error_number(M::Result::invalid) == EINVAL);
  CHECK(errno == EDOM);
  validate_storage(m);
}

static void enumeration(){
  using M = flat_lpm<Key<1>, int, 8, 1>;
  M m{};
  m.init_creator();
  std::array keys{key<1>(0, 0), key<1>(1, 0), key<1>(1, 128), key<1>(2, 0), key<1>(2, 64)};
  for(size_t i = 0; i < keys.size(); ++i){
    CHECK(m.insert(0, keys[i], static_cast<int>(i)) == M::Result::ok);
  }
  std::vector<int> order;
  m.iterate([&](const auto&, int& v){ order.push_back(v); });
  CHECK(order == std::vector<int>({3, 4, 1, 2, 0}));
  CHECK(m.erase(0, keys[1]) == M::Result::ok);
  CHECK(m.replace(0, keys[1], 1) == M::Result::absent);
  CHECK(m.insert(0, keys[1], 1) == M::Result::ok);
  CHECK(m.erase(0, keys[0]) == M::Result::ok);
  CHECK(m.insert(0, keys[0], 0) == M::Result::ok);
  validate_storage(m);
  try{
    m.iterate([](const auto&, int&){ throw std::runtime_error("callback"); });
    CHECK(false);
  }catch(const std::runtime_error&){
  }
  unsigned visited = 0;
  m.iterate([&](const auto& k, int& v){
    CHECK(m.lookup(k));
    v = 999;
    CHECK(*m.lookup(k) != v);
    CHECK(m.erase(0, k) == M::Result::ok);
    ++visited;
  });
  CHECK(visited == 5 && m.size() == 0);
  CHECK(m.insert(0, keys[0], 1) == M::Result::ok);
  visited = 0;
  m.iterate([&](const auto& k, int& v){
    CHECK(m.erase(0, k) == M::Result::ok);
    CHECK(m.insert(0, key<1>(8, ++visited), v) == M::Result::ok);
  });
  CHECK(visited == M::max_entries);
  validate_storage(m);
}

struct __attribute__((packed)) ScalarKey{
  uint32_t prefixlen;
  uint64_t data;
};
struct __attribute__((packed)) PackedValue{
  unsigned char byte;
  uint32_t number;
};

static void backend_and_value_types(){
  using M = flat_lpm<ScalarKey, PackedValue, 4, 1>;
  M m{};
  m.init_creator();
  ScalarKey k{64, 0};
  const unsigned char bytes[]{0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef};
  std::memcpy(reinterpret_cast<unsigned char*>(&k) + 4, bytes, 8);
  alignas(8) unsigned char unaligned[sizeof(k) + 7];
  for(size_t offset = 0; offset < 8; ++offset){
    auto* p = new (unaligned + offset) ScalarKey(k);
    CHECK(m.upsert(0, *p, {7, 0x12345678}) == M::Result::ok);
    PackedValue v{};
    CHECK(m.lookup_copy(*p, v) == M::Result::ok && v.byte == 7 && v.number == 0x12345678);
  }
  static_assert(std::is_same_v<decltype(std::as_const(m).lookup(k)), const PackedValue*>);
  using A = flat_lpm<Key<2>, uint32_t[2], 1, 1>;
  A a{};
  a.init_creator();
  uint32_t value[]{1, 2};
  uint32_t out[2];
  CHECK(a.insert(0, key<2>(15, 0xfffe), value) == A::Result::ok);
  CHECK(a.lookup_copy(key<2>(16, 0xffff), out) == A::Result::ok);
  CHECK(std::memcmp(value, out, sizeof(value)) == 0);
  a.iterate([&](const auto&, auto& copy){ CHECK(std::memcmp(value, copy, sizeof(value)) == 0); });
}

int main(){
  semantics();
  flags_and_errors();
  enumeration();
  backend_and_value_types();
  std::puts("BASIC PASS");
}
