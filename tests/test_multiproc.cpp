#include "common.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static void remapping(){
  using M = flat_lpm<Key<4>, uint32_t, 65, 4>;
  char path[] = "/tmp/opencode/flat_lpm_views_XXXXXX";
  int fd = mkstemp(path);
  CHECK(fd >= 0);
  CHECK(unlink(path) == 0);
  CHECK(ftruncate(fd, sizeof(M)) == 0);
  M* views[2];
  for(auto& view : views){
    view = static_cast<M*>(mmap(nullptr, sizeof(M), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
    CHECK(view != MAP_FAILED);
  }
  const auto* ro = static_cast<const M*>(mmap(nullptr, sizeof(M), PROT_READ, MAP_SHARED, fd, 0));
  CHECK(ro != MAP_FAILED);
  CHECK(close(fd) == 0);
  CHECK(views[0] != views[1]);
  CHECK(!ro->is_initialized());
  views[0]->init_creator();
  CHECK(ro->is_initialized());
  unsigned current = 0;
  auto activate = [&]{
    CHECK(mprotect(views[current], sizeof(M), PROT_NONE) == 0);
    current ^= 1;
    CHECK(mprotect(views[current], sizeof(M), PROT_READ | PROT_WRITE) == 0);
    return views[current];
  };
  for(unsigned actor = 0; actor < 4; ++actor){
    for(uint32_t i = 0; i < M::max_entries; ++i){
      CHECK(activate()->insert(actor, key<4>(32, i), i) == M::Result::ok);
    }
    for(uint32_t i = 0; i < M::max_entries; ++i){
      CHECK(activate()->replace(actor, key<4>(32, i), i + 1) == M::Result::ok);
    }
    CHECK(M::try_lock(views[current]->writer_lock));
    CHECK(ro->size() == M::max_entries);
    for(uint32_t i = 0; i < M::max_entries; ++i){
      uint32_t value;
      CHECK(ro->lookup_copy(key<4>(32, i), value) == M::Result::ok && value == i + 1);
      CHECK(ro->lookup(key<4>(32, i)) && *ro->lookup(key<4>(32, i)) == i + 1);
    }
    CHECK(!ro->lookup(key<4>(32, 1000)));
    unsigned count = 0;
    ro->iterate([&](const auto&, uint32_t&){ ++count; });
    CHECK(count == M::max_entries);
    M::unlock(views[current]->writer_lock);
    for(uint32_t i = 0; i < M::max_entries; ++i){
      CHECK(activate()->erase((actor + 1) % 4, key<4>(32, i)) == M::Result::ok);
    }
    CHECK(ro->size() == 0);
  }
  CHECK(munmap(const_cast<M*>(ro), sizeof(M)) == 0);
  for(auto* view : views){
    CHECK(munmap(view, sizeof(M)) == 0);
  }
}

static constexpr unsigned Writers = 4;
static constexpr unsigned PerWriter = 256;
struct Value{
  uint32_t key;
  uint32_t generation;
  uint64_t inverse;
};
using Map = flat_lpm<Key<4>, Value, Writers * PerWriter + 1, Writers>;
struct Shared{
  Map map;
  uint32_t ready;
  uint32_t go;
  uint32_t done;
  uint32_t race_winners;
  uint64_t reader_copies;
};

static int child_main(const char* path, unsigned actor, const char* forbidden){
  uintptr_t old_base = std::strtoull(forbidden, nullptr, 16);
  void* reservation = mmap(reinterpret_cast<void*>(old_base), sizeof(Shared), PROT_NONE,
    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  CHECK(reservation != MAP_FAILED || errno == EEXIST);
  int fd = open(path, actor < Writers ? O_RDWR : O_RDONLY);
  CHECK(fd >= 0);
  int prot = actor < Writers ? PROT_READ | PROT_WRITE : PROT_READ;
  auto* s = static_cast<Shared*>(mmap(nullptr, sizeof(Shared), prot, MAP_SHARED, fd, 0));
  CHECK(s != MAP_FAILED && reinterpret_cast<uintptr_t>(s) != old_base);
  CHECK(close(fd) == 0);
  CHECK(s->map.is_initialized());
  std::printf("child=%u mapping=%p\n", actor, static_cast<void*>(s));
  std::fflush(stdout);
  if(actor == Writers){
    // The reader's map stays PROT_READ; only its separate test counters are writable.
    int counter_fd = open(path, O_RDWR);
    CHECK(counter_fd >= 0);
    auto* counters = static_cast<Shared*>(mmap(nullptr, sizeof(Shared), PROT_READ | PROT_WRITE,
      MAP_SHARED, counter_fd, 0));
    CHECK(counters != MAP_FAILED);
    CHECK(close(counter_fd) == 0);
    __atomic_fetch_add(&counters->ready, 1u, __ATOMIC_RELEASE);
    while(!__atomic_load_n(&s->go, __ATOMIC_ACQUIRE)){
      Map::spin_pause();
    }
    uint64_t copies = 0;
    do{
      for(uint32_t i = 0; i < Writers * PerWriter; i += 17){
        Value value;
        auto r = s->map.lookup_copy(key<4>(32, i), value);
        CHECK(r == Map::Result::absent || (r == Map::Result::ok && value.key == i && value.inverse == ~uint64_t(value.generation)));
        ++copies;
      }
      s->map.iterate([](const auto& k, Value& value){
        CHECK(value.inverse == ~uint64_t(value.generation));
        auto expected = key<4>(32, value.key);
        CHECK(std::memcmp(&k, &expected, sizeof(k)) == 0);
      });
    }while(__atomic_load_n(&s->done, __ATOMIC_ACQUIRE) != Writers);
    __atomic_store_n(&counters->reader_copies, copies, __ATOMIC_RELEASE);
    CHECK(munmap(counters, sizeof(Shared)) == 0);
  }else{
    __atomic_fetch_add(&s->ready, 1u, __ATOMIC_RELEASE);
    while(!__atomic_load_n(&s->go, __ATOMIC_ACQUIRE)){
      Map::spin_pause();
    }
    auto race = retry<Map>([&]{ return s->map.insert(actor, key<4>(32, UINT32_MAX), {UINT32_MAX, 0, UINT64_MAX}); });
    CHECK(race == Map::Result::ok || race == Map::Result::exists);
    if(race == Map::Result::ok){
      __atomic_fetch_add(&s->race_winners, 1u, __ATOMIC_RELAXED);
    }
    for(uint32_t i = 0; i < PerWriter; ++i){
      uint32_t id = actor * PerWriter + i;
      CHECK(retry<Map>([&]{ return s->map.insert(actor, key<4>(32, id), {id, 0, UINT64_MAX}); }) == Map::Result::ok);
    }
    for(uint32_t round = 1; round <= 16; ++round){
      for(uint32_t i = 0; i < PerWriter; ++i){
        uint32_t id = actor * PerWriter + i;
        auto k = key<4>(32, id);
        if(i % 2){
          CHECK(retry<Map>([&]{ return s->map.replace(actor, k, {id, round, ~uint64_t(round)}); }) == Map::Result::ok);
        }else{
          CHECK(retry<Map>([&]{ return s->map.erase(actor, k); }) == Map::Result::ok);
          CHECK(retry<Map>([&]{ return s->map.insert(actor, k, {id, round, ~uint64_t(round)}); }) == Map::Result::ok);
        }
      }
    }
    __atomic_fetch_add(&s->done, 1u, __ATOMIC_RELEASE);
  }
  CHECK(munmap(s, sizeof(Shared)) == 0);
  if(reservation != MAP_FAILED){
    CHECK(munmap(reservation, sizeof(Shared)) == 0);
  }
  return 0;
}

int main(int argc, char** argv){
  if(argc == 5){
    return child_main(argv[2], std::strtoul(argv[3], nullptr, 10), argv[4]);
  }
  remapping();
  char path[] = "/tmp/opencode/flat_lpm_processes_XXXXXX";
  int fd = mkstemp(path);
  CHECK(fd >= 0);
  CHECK(ftruncate(fd, sizeof(Shared)) == 0);
  auto* s = static_cast<Shared*>(mmap(nullptr, sizeof(Shared), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
  CHECK(s != MAP_FAILED);
  CHECK(close(fd) == 0);
  s->map.init_creator();
  s->ready = 0;
  s->go = 0;
  s->done = 0;
  s->race_winners = 0;
  s->reader_copies = 0;
  std::printf("parent mapping=%p\n", static_cast<void*>(s));
  std::fflush(stdout);
  pid_t children[Writers + 1];
  for(unsigned actor = 0; actor <= Writers; ++actor){
    children[actor] = fork();
    CHECK(children[actor] >= 0);
    if(children[actor] == 0){
      char number[16];
      char forbidden[32];
      std::snprintf(number, sizeof(number), "%u", actor);
      std::snprintf(forbidden, sizeof(forbidden), "%llx", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(s)));
      execl(argv[0], argv[0], "child", path, number, forbidden, static_cast<char*>(nullptr));
      _exit(127);
    }
  }
  while(__atomic_load_n(&s->ready, __ATOMIC_ACQUIRE) != Writers + 1){
    Map::spin_pause();
  }
  __atomic_store_n(&s->go, 1u, __ATOMIC_RELEASE);
  for(auto child : children){
    int status;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
  CHECK(s->race_winners == 1 && s->reader_copies > 0);
  CHECK(s->map.size() == Map::max_entries);
  for(uint32_t id = 0; id < Writers * PerWriter; ++id){
    Value value;
    CHECK(s->map.lookup_copy(key<4>(32, id), value) == Map::Result::ok);
    CHECK(value.key == id && value.generation == 16 && value.inverse == ~uint64_t(16));
  }
  // Rebind all caches to the parent's mapping before examining free-ID ownership.
  for(unsigned actor = 0; actor < Writers; ++actor){
    s->map.bind_writer(actor);
  }
  validate_storage(s->map);
  CHECK(munmap(s, sizeof(Shared)) == 0);
  CHECK(unlink(path) == 0);
  std::puts("MULTIPROC PASS");
}
