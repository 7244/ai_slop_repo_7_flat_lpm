#pragma once

// Fixed-capacity, shared-memory LPM trie. See README.md for key layout,
// synchronization, allocator accounting, and returned-pointer contracts.
#include <bit>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <type_traits>
#include <flwb.h>

template<
  typename K,
  typename V,
  uintptr_t Capacity,
  uintptr_t MaxThreads,
  uintptr_t BlockDivisor = 4
>
struct flat_lpm{
  static_assert(!std::is_const_v<K> && !std::is_volatile_v<K>);
  static_assert(!std::is_const_v<V> && !std::is_volatile_v<V>);
  static_assert(std::is_standard_layout_v<K> && std::is_trivially_copyable_v<K>);
  static_assert(std::is_trivially_copyable_v<V>);
  static_assert(std::is_default_constructible_v<K> && std::is_default_constructible_v<V>);
  static_assert(std::is_same_v<decltype(K::prefixlen), uint32_t>);
  static_assert(offsetof(K, prefixlen) == 0 && offsetof(K, data) == 4);
  static_assert(sizeof(K) == 4 + sizeof(K::data), "use a padding-free BPF key layout");
  static_assert(sizeof(K::data) >= 1 && sizeof(K::data) <= 256);
  static_assert(Capacity > 0 && Capacity <= (UINT32_MAX - 1) / 2);
  static_assert(MaxThreads > 0 && MaxThreads <= UINT32_MAX - (2 * Capacity - 1));
  static_assert(BlockDivisor > 0 && MaxThreads <= UINTPTR_MAX / BlockDivisor);
  static_assert(__atomic_always_lock_free(1, nullptr));
  static_assert(__atomic_always_lock_free(4, nullptr));
  static_assert(__atomic_always_lock_free(8, nullptr));

  static constexpr uint32_t EMPTY = UINT32_MAX;
  static constexpr uint32_t INTERMEDIATE = UINT32_C(1) << 31;
  static constexpr uintptr_t max_entries = Capacity;
  static constexpr size_t data_bytes = sizeof(K::data);
  static constexpr uint32_t max_prefixlen = data_bytes * 8;
  static constexpr uintptr_t max_nodes = 2 * Capacity - 1;
  static constexpr uint64_t Magic = UINT64_C(0x01464c57424c504d);

  enum class Result : uint8_t{
    ok,
    exists,
    absent,
    full,
    contention,
    invalid
  };

  struct alignas(data_bytes <= 8 && std::has_single_bit(data_bytes) ? data_bytes : 1) Data{
    unsigned char bytes[data_bytes];
  };
  struct Node{
    uint32_t child[2];
    uint32_t prefix;
    Data data;
    V value;
  };
  using storage_t = flwb_t<Node, MaxThreads, max_nodes + MaxThreads, BlockDivisor>;
  static_assert(storage_t::data_amount < EMPTY);

  storage_t flwb;
  struct alignas(storage_t) Spare{
    uintptr_t blocks_base;
    uint32_t id;
  }spares[MaxThreads];
  alignas(storage_t) uint64_t sequence;
  uint64_t live_count;
  uint64_t magic;
  uint32_t root;
  alignas(storage_t) uint32_t writer_lock;

  static void spin_pause() noexcept{
#if defined(__i386__) || defined(__x86_64__)
    __builtin_ia32_pause();
#elif defined(__aarch64__)
    __asm__ volatile("yield");
#endif
  }
  static bool try_lock(uint32_t& word) noexcept{
    uint32_t expected = 0;
    return __atomic_compare_exchange_n(&word, &expected, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
  }
  static void unlock(uint32_t& word) noexcept{
    __atomic_store_n(&word, 0, __ATOMIC_RELEASE);
  }
  struct LockGuard{
    uint32_t& word;
    explicit LockGuard(uint32_t& w) noexcept : word(w){}
    ~LockGuard(){ unlock(word); }
    LockGuard(const LockGuard&) = delete;
    LockGuard& operator=(const LockGuard&) = delete;
  };
  struct WriteGuard{
    uint64_t& word;
    uint64_t before;
    explicit WriteGuard(uint64_t& w) noexcept : word(w), before(__atomic_load_n(&w, __ATOMIC_RELAXED)){
      __atomic_store_n(&word, before + 1, __ATOMIC_RELEASE);
    }
    ~WriteGuard(){ __atomic_store_n(&word, before + 2, __ATOMIC_RELEASE); }
    WriteGuard(const WriteGuard&) = delete;
    WriteGuard& operator=(const WriteGuard&) = delete;
  };

  template <typename T>
  static constexpr bool whole_atomic_copy =
    (sizeof(T) == 1 || sizeof(T) == 2 || sizeof(T) == 4 || sizeof(T) == 8) &&
    alignof(T) >= sizeof(T) && __atomic_always_lock_free(sizeof(T), nullptr);

  template <typename T>
  static void load_shared(T& dst, const T& src) noexcept{
    if constexpr(whole_atomic_copy<T>){
      __atomic_load(&src, &dst, __ATOMIC_ACQUIRE);
    }else{
      auto* d = reinterpret_cast<unsigned char*>(&dst);
      const auto* s = reinterpret_cast<const unsigned char*>(&src);
      for(size_t i = 0; i < sizeof(T); ++i){
        d[i] = __atomic_load_n(&s[i], __ATOMIC_ACQUIRE);
      }
    }
  }
  template <typename T>
  static void store_shared(T& dst, const T& src) noexcept{
    if constexpr(whole_atomic_copy<T>){
      // Clang requires a non-const pointer for this read-only operand.
      __atomic_store(&dst, const_cast<T*>(&src), __ATOMIC_RELEASE);
    }else{
      auto* d = reinterpret_cast<unsigned char*>(&dst);
      const auto* s = reinterpret_cast<const unsigned char*>(&src);
      for(size_t i = 0; i < sizeof(T); ++i){
        __atomic_store_n(&d[i], s[i], __ATOMIC_RELEASE);
      }
    }
  }
  template <typename T>
  static void copy_local(T& dst, const T& src) noexcept{
    __builtin_memcpy(&dst, &src, sizeof(T));
  }
  static uint32_t key_length(const K& key) noexcept{
    uint32_t length;
    __builtin_memcpy(&length, &key, sizeof(length));
    return length;
  }
  static Data key_data(const K& key) noexcept{
    Data data;
    __builtin_memcpy(&data, reinterpret_cast<const unsigned char*>(&key) + 4, data_bytes);
    return data;
  }
  static unsigned bit(const Data& data, uint32_t index) noexcept{
    return (data.bytes[index / 8] >> (7 - index % 8)) & 1;
  }
  static uint32_t common_prefix(const Data& a, const Data& b, uint32_t limit) noexcept{
    if constexpr(whole_atomic_copy<Data>){
      using Word = std::conditional_t<data_bytes == 1, uint8_t,
        std::conditional_t<data_bytes == 2, uint16_t,
        std::conditional_t<data_bytes == 4, uint32_t, uint64_t>>>;
      Word x;
      Word y;
      __builtin_memcpy(&x, &a, sizeof(x));
      __builtin_memcpy(&y, &b, sizeof(y));
      Word diff = x ^ y;
      if constexpr(std::endian::native == std::endian::little){
        diff = std::byteswap(diff);
      }
      uint32_t length = std::countl_zero(diff);
      return length < limit ? length : limit;
    }else{
      for(uint32_t i = 0; i * 8 < limit; ++i){
        auto diff = static_cast<unsigned char>(a.bytes[i] ^ b.bytes[i]);
        if(diff){
          uint32_t length = i * 8 + std::countl_zero(diff);
          return length < limit ? length : limit;
        }
      }
      return limit;
    }
  }
  static uint32_t match(const Data& a, uint32_t length, const Data& b, uint32_t query_length) noexcept{
    return common_prefix(a, b, length < query_length ? length : query_length);
  }
  static uint32_t prefix_of(uint32_t p) noexcept{
    return p & ~INTERMEDIATE;
  }

  uint64_t read_begin() const noexcept{
    for(;;){
      uint64_t s = __atomic_load_n(&sequence, __ATOMIC_ACQUIRE);
      if(!(s & 1)){
        return s;
      }
      spin_pause();
    }
  }
  bool read_valid(uint64_t s) const noexcept{
    return __atomic_load_n(&sequence, __ATOMIC_ACQUIRE) == s;
  }

  // Recycled indexes can temporarily form a stale path. Retry it, never miss.
  bool find_read(const Data& data, uint32_t length, uint64_t s, uint32_t& found) const noexcept{
    found = EMPTY;
    uint32_t id = __atomic_load_n(&root, __ATOMIC_ACQUIRE);
    for(uint32_t steps = 0; id != EMPTY && steps <= max_prefixlen; ++steps){
      if(!read_valid(s)){
        return false;
      }
      const Node& n = flwb.datas[id];
      uint32_t p = __atomic_load_n(&n.prefix, __ATOMIC_ACQUIRE);
      uint32_t bits = prefix_of(p);
      Data snapshot;
      load_shared(snapshot, n.data);
      if(match(snapshot, bits, data, length) != bits){
        return true;
      }
      if(!(p & INTERMEDIATE)){
        found = id;
      }
      if(bits == length){
        return true;
      }
      id = __atomic_load_n(&n.child[bit(data, bits)], __ATOMIC_ACQUIRE);
    }
    return id == EMPTY;
  }
  V* lookup(const K& key) noexcept{
    return const_cast<V*>(static_cast<const flat_lpm&>(*this).lookup(key));
  }
  const V* lookup(const K& key) const noexcept{
    uint32_t length = key_length(key);
    if(length > max_prefixlen){
      return nullptr;
    }
    Data data = key_data(key);
    for(;;){
      uint64_t s = read_begin();
      uint32_t id;
      if(find_read(data, length, s, id) && read_valid(s)){
        return id == EMPTY ? nullptr : &flwb.datas[id].value;
      }
    }
  }
  Result lookup_copy(const K& key, V& out) const noexcept{
    uint32_t length = key_length(key);
    if(length > max_prefixlen){
      return Result::invalid;
    }
    Data data = key_data(key);
    for(;;){
      uint64_t s = read_begin();
      uint32_t id;
      if(!find_read(data, length, s, id)){
        continue;
      }
      if(id == EMPTY){
        if(read_valid(s)){
          return Result::absent;
        }
        continue;
      }
      V snapshot;
      load_shared(snapshot, flwb.datas[id].value);
      if(!read_valid(s)){
        continue;
      }
      copy_local(out, snapshot);
      return Result::ok;
    }
  }

  struct Position{
    uint32_t id;
    uint32_t parent;
    uint32_t* slot;
    uint32_t* parent_slot;
    uint32_t matched;
  };
  Position find_locked(const Data& data, uint32_t length) noexcept{
    Position p{root, EMPTY, &root, &root, 0};
    while(p.id != EMPTY){
      Node& n = flwb.datas[p.id];
      uint32_t bits = prefix_of(n.prefix);
      p.matched = match(n.data, bits, data, length);
      if(p.matched != bits || bits == length){
        break;
      }
      p.parent = p.id;
      p.parent_slot = p.slot;
      p.slot = &n.child[bit(data, bits)];
      p.id = *p.slot;
    }
    return p;
  }
  void bind_writer(uintptr_t actor) noexcept{
    uintptr_t base = reinterpret_cast<uintptr_t>(&flwb.blocks);
    uintptr_t old_base = spares[actor].blocks_base;
    if(base == old_base){
      return;
    }
    auto rebase = [base, old_base](uint32_t*& p){
      p = reinterpret_cast<uint32_t*>(base + (reinterpret_cast<uintptr_t>(p) - old_base));
    };
    auto& td = flwb.thread_data[actor];
    rebase(td.current_block_ptr);
    rebase(td.block_index_ptr[0]);
    rebase(td.block_index_ptr[1]);
    rebase(td.block_size_ptr);
    spares[actor].blocks_base = base;
  }
  void prepare_node(uint32_t id, uint32_t prefix, const Data& data, const V* value,
                    uint32_t left = EMPTY, uint32_t right = EMPTY) noexcept{
    Node& n = flwb.datas[id];
    __atomic_store_n(&n.prefix, prefix, __ATOMIC_RELEASE);
    store_shared(n.data, data);
    if(value){
      store_shared(n.value, *value);
    }
    __atomic_store_n(&n.child[0], left, __ATOMIC_RELEASE);
    __atomic_store_n(&n.child[1], right, __ATOMIC_RELEASE);
  }

  Result insert(uintptr_t actor, const K& key, const V& value) noexcept{
    return update(actor, key, value, 1);
  }
  Result replace(uintptr_t actor, const K& key, const V& value) noexcept{
    return update(actor, key, value, 2);
  }
  Result upsert(uintptr_t actor, const K& key, const V& value, bool* inserted = nullptr) noexcept{
    return update(actor, key, value, 0, inserted);
  }
  Result update(uintptr_t actor, const K& key, const V& value, uint64_t flags, bool* inserted = nullptr) noexcept{
    uint32_t length = key_length(key);
    if(actor >= MaxThreads || flags > 2 || length > max_prefixlen){
      return Result::invalid;
    }
    if(!try_lock(writer_lock)){
      return Result::contention;
    }
    LockGuard lock(writer_lock);
    Data data = key_data(key);
    Position p = find_locked(data, length);
    bool same_prefix = p.id != EMPTY && p.matched == length && prefix_of(flwb.datas[p.id].prefix) == length;
    bool exists = same_prefix && !(flwb.datas[p.id].prefix & INTERMEDIATE);
    if(exists && flags == 1){
      return Result::exists;
    }
    if(!exists && flags == 2){
      return Result::absent;
    }
    uint64_t count = __atomic_load_n(&live_count, __ATOMIC_RELAXED);
    if(!exists && count == Capacity){
      return Result::full;
    }

    uint32_t published;
    if(same_prefix){
      published = spares[actor].id;
      const Node& old = flwb.datas[p.id];
      prepare_node(published, length, data, &value, old.child[0], old.child[1]);
    }else{
      bind_writer(actor);
      uint32_t id = flwb.consume_unsafe(actor);
      published = id;
      if(p.id == EMPTY){
        prepare_node(id, length, data, &value);
      }else if(p.matched == length){
        unsigned side = bit(flwb.datas[p.id].data, length);
        prepare_node(id, length, data, &value, side == 0 ? p.id : EMPTY, side == 1 ? p.id : EMPTY);
      }else{
        prepare_node(id, length, data, &value);
        published = flwb.consume_unsafe(actor);
        unsigned side = bit(data, p.matched);
        prepare_node(published, p.matched | INTERMEDIATE, data, nullptr,
          side == 0 ? id : p.id, side == 1 ? id : p.id);
      }
    }
    {
      WriteGuard write(sequence);
      __atomic_store_n(p.slot, published, __ATOMIC_RELEASE);
      if(!exists){
        __atomic_store_n(&live_count, count + 1, __ATOMIC_RELEASE);
      }
    }
    if(same_prefix){
      spares[actor].id = p.id;
    }
    if(inserted){
      *inserted = !exists;
    }
    return Result::ok;
  }

  Result erase(uintptr_t actor, const K& key) noexcept{
    uint32_t length = key_length(key);
    if(actor >= MaxThreads || length > max_prefixlen){
      return Result::invalid;
    }
    if(!try_lock(writer_lock)){
      return Result::contention;
    }
    LockGuard lock(writer_lock);
    Position p = find_locked(key_data(key), length);
    if(p.id == EMPTY || p.matched != length || flwb.datas[p.id].prefix != length){
      return Result::absent;
    }
    Node& n = flwb.datas[p.id];
    bool keep = n.child[0] != EMPTY && n.child[1] != EMPTY;
    bool trim_parent = !keep && n.child[0] == EMPTY && n.child[1] == EMPTY &&
      p.parent != EMPTY && (flwb.datas[p.parent].prefix & INTERMEDIATE);
    if(!keep){
      bind_writer(actor);
    }
    {
      WriteGuard write(sequence);
      if(keep){
        __atomic_store_n(&n.prefix, length | INTERMEDIATE, __ATOMIC_RELEASE);
      }else if(trim_parent){
        const Node& parent = flwb.datas[p.parent];
        __atomic_store_n(p.parent_slot, parent.child[parent.child[0] == p.id ? 1 : 0], __ATOMIC_RELEASE);
      }else{
        __atomic_store_n(p.slot, n.child[0] != EMPTY ? n.child[0] : n.child[1], __ATOMIC_RELEASE);
      }
      __atomic_store_n(&live_count, __atomic_load_n(&live_count, __ATOMIC_RELAXED) - 1, __ATOMIC_RELEASE);
    }
    if(!keep){
      flwb.produce_unsafe(actor, p.id);
      if(trim_parent){
        flwb.produce_unsafe(actor, p.parent);
      }
    }
    return Result::ok;
  }

  bool first_read(uint32_t id, uint64_t s, uint32_t& found) const noexcept{
    for(uint32_t steps = 0; id != EMPTY && steps <= max_prefixlen; ++steps){
      if(!read_valid(s)){
        return false;
      }
      const Node& n = flwb.datas[id];
      uint32_t left = __atomic_load_n(&n.child[0], __ATOMIC_ACQUIRE);
      uint32_t right = __atomic_load_n(&n.child[1], __ATOMIC_ACQUIRE);
      if(left == EMPTY && right == EMPTY){
        found = id;
        return !(__atomic_load_n(&n.prefix, __ATOMIC_ACQUIRE) & INTERMEDIATE);
      }
      id = left != EMPTY ? left : right;
    }
    found = EMPTY;
    return id == EMPTY;
  }
  bool next_read(const K* previous, uint64_t s, uint32_t& found) const noexcept{
    uint32_t start = __atomic_load_n(&root, __ATOMIC_ACQUIRE);
    if(!previous || key_length(*previous) > max_prefixlen){
      return first_read(start, s, found);
    }
    uint32_t stack[max_prefixlen + 1];
    uint32_t depth = 0;
    uint32_t id = start;
    uint32_t length = key_length(*previous);
    Data data = key_data(*previous);
    while(id != EMPTY){
      if(depth == max_prefixlen + 1 || !read_valid(s)){
        return false;
      }
      stack[depth++] = id;
      const Node& n = flwb.datas[id];
      uint32_t p = __atomic_load_n(&n.prefix, __ATOMIC_ACQUIRE);
      uint32_t bits = prefix_of(p);
      Data snapshot;
      load_shared(snapshot, n.data);
      if(match(snapshot, bits, data, length) != bits){
        break;
      }
      if(bits == length){
        if(p & INTERMEDIATE){
          break;
        }
        while(depth > 1){
          if(!read_valid(s)){
            return false;
          }
          const Node& parent = flwb.datas[stack[depth - 2]];
          uint32_t left = __atomic_load_n(&parent.child[0], __ATOMIC_ACQUIRE);
          uint32_t right = __atomic_load_n(&parent.child[1], __ATOMIC_ACQUIRE);
          if(left == stack[depth - 1] && right != EMPTY){
            return first_read(right, s, found);
          }
          if(!(__atomic_load_n(&parent.prefix, __ATOMIC_ACQUIRE) & INTERMEDIATE)){
            found = stack[depth - 2];
            return true;
          }
          --depth;
        }
        found = EMPTY;
        return true;
      }
      id = __atomic_load_n(&n.child[bit(data, bits)], __ATOMIC_ACQUIRE);
    }
    return first_read(start, s, found);
  }
  bool next_copy(const K* previous, K& key, V& value) const noexcept{
    for(;;){
      uint64_t s = read_begin();
      uint32_t id;
      if(!next_read(previous, s, id)){
        continue;
      }
      if(id == EMPTY){
        if(read_valid(s)){
          return false;
        }
        continue;
      }
      const Node& n = flwb.datas[id];
      uint32_t p = __atomic_load_n(&n.prefix, __ATOMIC_ACQUIRE);
      if(p & INTERMEDIATE){
        continue;
      }
      K key_snapshot;
      V value_snapshot;
      Data data;
      load_shared(data, n.data);
      __builtin_memcpy(&key_snapshot, &p, sizeof(p));
      __builtin_memcpy(reinterpret_cast<unsigned char*>(&key_snapshot) + 4, &data, data_bytes);
      load_shared(value_snapshot, n.value);
      if(!read_valid(s)){
        continue;
      }
      copy_local(key, key_snapshot);
      copy_local(value, value_snapshot);
      return true;
    }
  }
  template <typename Fn>
  void iterate(Fn&& fn) const{
    K previous;
    const K* previous_ptr = nullptr;
    for(uintptr_t budget = Capacity; budget; --budget){
      K key;
      V value;
      if(!next_copy(previous_ptr, key, value)){
        break;
      }
      copy_local(previous, key);
      previous_ptr = &previous;
      fn(static_cast<const K&>(key), value);
    }
  }

  uint64_t size() const noexcept{
    return __atomic_load_n(&live_count, __ATOMIC_ACQUIRE);
  }
  static constexpr uintptr_t slot_capacity() noexcept{
    return storage_t::data_amount;
  }
  static constexpr int error_number(Result r) noexcept{
    switch(r){
      case Result::ok: return 0;
      case Result::exists: return EEXIST;
      case Result::absent: return ENOENT;
      case Result::full: return ENOSPC;
      case Result::contention: return EAGAIN;
      case Result::invalid: return EINVAL;
    }
    return EINVAL;
  }
  void init_creator() noexcept{
    new (&flwb) storage_t();
    for(uintptr_t i = 0; i < MaxThreads; ++i){
      spares[i].blocks_base = reinterpret_cast<uintptr_t>(&flwb.blocks);
      spares[i].id = flwb.consume_unsafe(i);
    }
    root = EMPTY;
    sequence = 0;
    live_count = 0;
    writer_lock = 0;
    __atomic_store_n(&magic, Magic, __ATOMIC_RELEASE);
  }
  bool is_initialized() const noexcept{
    return __atomic_load_n(&magic, __ATOMIC_ACQUIRE) == Magic;
  }
};
