# flat LPM

Fixed-capacity, shared-memory longest-prefix-match trie, header-only GNU++23.
Designed for read-heavy workloads, with BPF-style keys and the API conventions
of the companion `flat_hash_map` library.

- Embedded storage, 32-bit node indexes, and no heap allocation by the library.
- Path-compressed binary trie with one writer try-lock per map.
- Lockless optimistic readers that perform no shared-memory writes.
- Different mapping addresses, read-only readers, and multiple writer processes.
- Exact live-prefix capacity; replacement continues working at full capacity.

## Dependency and building

`flat_lpm.h` includes the unmodified external
[`flwb.h`](https://github.com/7244/flwb) allocator. The tested revision is
`2d2663d23bf2ff1c969e11b098470bd469a0f330`, also used by the hash-map library.
The dependency is ignored by Git; all LPM-specific adaptation is in `flat_lpm.h`.

```sh
curl -fL https://raw.githubusercontent.com/7244/flwb/2d2663d23bf2ff1c969e11b098470bd469a0f330/flwb.h -o flwb.h
make -C tests test
```

Add this directory and the directory containing `flwb.h` to your include path,
and compile with `-std=gnu++23`. The library has no DPDK, libbpf, or Boost
dependency. The tests use Linux shared-memory/process APIs and pthreads.

## Usage

```cpp
#include <arpa/inet.h>
#include <flat_lpm.h>
#include <memory>

struct __attribute__((packed)) IPv4Key{
  uint32_t prefixlen;
  uint32_t data;
};

using Routes = flat_lpm<IPv4Key, uint32_t,
  /*Capacity*/ 65536, /*MaxThreads*/ 8, /*BlockDivisor*/ 4>;

// The creator constructs the map once on fresh, suitably aligned shared
// storage, before publishing it to participants. There is no hash seed.
std::construct_at(routes);

// Attachers use the same template instantiation/build/layout. They map the
// storage and never construct or reinitialize an existing live map.

IPv4Key prefix{24, htonl(0xc0000200)}; // 192.0.2.0/24
auto r = routes->update(actor, prefix, uint32_t{7}, /*BPF_ANY*/ 0);

IPv4Key query{32, htonl(0xc0000201)};  // 192.0.2.1
uint32_t next_hop;
r = routes->lookup_copy(query, next_hop);
uint32_t* p = routes->lookup(query);

routes->iterate([](const IPv4Key& key, uint32_t& copied_value) {
  // The callback sees a validated copy, outside the writer lock.
});
```

### Types and key identity

`K` must be standard-layout, trivially copyable, and default constructible.
It contains a `uint32_t prefixlen` at offset zero and a fixed-size `data` member
at offset four, with no additional bytes or padding. Packed structs support
scalar `uint64_t` data and odd-sized byte arrays without layout padding.
Packed and unaligned keys are read with bounded `memcpy` operations.

`data` occupies 1–256 bytes, giving a maximum prefix length of 8–2048 bits.
For example, IPv6 keys can use `unsigned char data[16]`. `prefixlen` is a
host-order bit count. Data is a network-order byte string: byte zero's top bit
is the first bit, regardless of the host's endianness. Convert scalar address
values to network order before using them as data.

Prefix identity consists of its length and its first `prefixlen` bits. Suffix
bits are ignored for matching, replacement, existence checks, and deletion.
The full data representation from the most recent successful update is kept
for enumeration, including its ignored suffix. All `/0` keys identify the same
default prefix. Initialize all key data bytes, including the ignored suffix.
Every bit length up to `max_prefixlen` is supported.

`V` must be trivially copyable and default constructible; fixed arrays and
packed values are supported. Key/value inputs must remain stable for the
duration of an operation. Pointers inside values are the caller's responsibility
when mapping at different addresses. Stored keys are immutable while published.

### Operations and results

| Operation | Behavior |
| --- | --- |
| `insert(actor, key, value)` | Add an exact prefix only when absent. |
| `replace(actor, key, value)` | Replace an exact prefix only when present. |
| `upsert(actor, key, value, bool* inserted = nullptr)` | Insert or replace. |
| `update(actor, key, value, uint64_t flags, bool* inserted = nullptr)` | `BPF_ANY=0`, `BPF_NOEXIST=1`, `BPF_EXIST=2`. |
| `erase(actor, key)` | Delete the exact prefix; never delete a shorter matching prefix. |
| `lookup(key)` | Pointer to the longest matching value, or `nullptr`; const overload returns `const V*`. |
| `lookup_copy(key, out)` | Validated copy; returns `ok`, `absent`, or `invalid`. |
| `iterate(callback)` | Weakly consistent enumeration of copied key/value pairs. |
| `size()` | Number of live prefixes, exact when quiescent. |
| `slot_capacity()` | Physical node slots, including intermediate nodes, spares, and allocator overhead. |

Lookup only considers stored prefixes at most as long as the query's
`prefixlen`. Set the query to `max_prefixlen` for a full-address lookup. A query
with an excessive length returns `nullptr` from `lookup` and `invalid` from
`lookup_copy`. Invalid actor IDs, update flags, and mutation prefix lengths
return `invalid`.

| Result | `error_number(result)` |
| --- | --- |
| `ok` | `0` |
| `exists` | `EEXIST` |
| `absent` | `ENOENT` |
| `full` | `ENOSPC` |
| `contention` | `EAGAIN` |
| `invalid` | `EINVAL` |

`error_number` does not modify `errno`. Failed operations leave membership,
values, and output arguments unchanged. `inserted` is written only on success.
An existing prefix can be replaced at full capacity. For a present prefix,
`BPF_NOEXIST` reports `exists`; for a missing prefix, `BPF_EXIST` reports
`absent`, even at full capacity. A held writer lock reports `contention` before
checking membership or capacity.

These update-flag semantics match
[Linux v6.16's LPM implementation](https://github.com/torvalds/linux/blob/v6.16/kernel/bpf/lpm_trie.c).
The [kernel documentation](https://docs.kernel.org/bpf/map_lpm_trie.html) still
contains an older statement that all three flag values behave as `BPF_ANY`.
This library preallocates its embedded storage; the kernel's map-creation flag
`BPF_F_NO_PREALLOC` is not a library option.

## Synchronization and lifetime

One writer owns the trie at a time. Mutations try the writer lock once and
return `contention` if busy. The caller may retry, queue, or surface that result.
Writers initialize unpublished nodes before bracketing publication with an odd
then even 64-bit mutation sequence. Merely holding the writer lock without
starting publication does not stop readers.

Lookup and iteration acquire no locks and write no shared memory. They read
atomic metadata and accept results only if the same even sequence brackets
the read. A changed sequence or an overlong stale traversal causes a retry,
never a false miss. A reader can retry indefinitely during continuous mutation
or wait for a paused writer's odd sequence. This is optimistic lockless reading,
not a wait-free or formal lock-free progress guarantee. A read must not span
the sequence counter's complete wrap, or 2^63 publications.

Metadata is published with release stores and read with acquire loads. For
aligned, native lock-free 1/2/4/8-byte objects, shared copies use a whole-object
atomic operation. Other copies use bytewise atomics. Internally aligned key
data gives 32- and 64-bit keys whole-word copies and XOR/leading-zero prefix
comparison, even when the caller's key is packed. Shared copies never use plain
concurrent `memcpy`; it is used only for local or caller-owned representations.

Unlinking a node precedes recycling and reinitializing its index. A stale
reader that observes a reinitialized field also observes an intervening
publication through release/acquire ordering, invalidating its old sequence.
The backing node array remains allocated for the entire attached lifetime.
No reader registration, retirement queue, or grace-period tracking is needed
for traversal. Each traversal attempt is bounded, including during index reuse.

**Returned pointers have the same lifetime contract as `flat_hash_map`.** Their
addresses remain allocated, but replacement/deletion/reuse can change their
contents to another entry. Unsynchronized dereferencing can race with slot
initialization. Use `lookup_copy` for a snapshot validated against map mutations.

In-place pointer writes bypass the mutation sequence. Whole-value atomic writes
of the same width as a `whole_atomic_copy<V>` load cannot tear, including a
single-field scalar wrapper. The caller must keep that entry present and
unreplaced while using its pointer. Smaller field writes within a whole-copied
value, wider field writes within bytewise-copied values, and multi-field
snapshots require caller-owned synchronization. Bytewise copies do not provide
an atomic snapshot of arbitrary in-place writes.

### Iteration

Iteration follows left-child-first postorder, visiting descendants before
their ancestors. It does not globally sort by prefix length. Intermediate
branch-only nodes are omitted. A quiescent traversal visits each live prefix
exactly once.

Each step finds the previous exact prefix and copies the next key/value under
sequence validation. If the previous prefix was deleted, it restarts from the
first key. Under mutation, entries may repeat or be missed. There are at most
`Capacity` callback invocations; retries have the progress limits described
above. The local traversal stack holds at most `max_prefixlen + 1` indexes,
about 8 KiB for 2048-bit keys. Enumeration takes O(entries * key_bits) node
visits in the worst case.

Callbacks can reenter the map or throw. Changes to the copied value do not
modify the map. References to callback arguments must not escape; copying
their contents to caller-owned storage is allowed.

## Capacity and allocator accounting

```text
root                    -> node ID or UINT32_MAX
sequence                -> even = stable, odd = publication in progress
writer_lock             -> one mutation actor at a time
flwb<Node>              -> embedded nodes and per-actor free-ID caches
spares[MaxThreads]      -> replacement ID and allocator mapping base
live_count              -> live prefixes

Node = { child[2], prefix/branch flag, aligned key data, value }
```

With `N` live prefixes, there are at most `N-1` intermediate nodes because
every intermediate has two children. Published nodes therefore total at most
`2*N-1`. Deletion removes unnecessary branch nodes; a two-child real node
becomes intermediate when its prefix is deleted.

For `C=Capacity` and `T=MaxThreads`, storage requests
`R = 2*C - 1 + T` slots from `flwb_t<Node,T,R,BlockDivisor>`. `T` IDs are held
as replacement spares. Upstream chooses block size `B` and supplies
`D = round_up(R,B) + 2*B*(T-1)` physical slots. ID bounds are checked at compile
time. Values occupy space in intermediate nodes as well as real nodes.

- Inserting a distinct prefix adds at most two nodes. With `N < C`, its peak
  allocation is at most `2*C-1+T` IDs, including the actor spares.
- Replacing a real node or promoting an intermediate uses the actor's spare,
  then retains the old node as the new spare. Full-map replacement allocates
  no additional ID.
- Deletion recycles up to two nodes with `produce_unsafe` before unlocking.
- All allocator calls are serialized by the trie writer lock. Other actors
  can retain at most `2*B*(T-1)` free IDs in idle caches. The physical storage
  bound leaves enough IDs outside those caches for every permitted allocation;
  the allocator exchanges whole blocks.

The extra upstream free-block descriptors cover producer exchanges. There is
no independently concurrent allocator exchange in this design. Do not access
or mutate the embedded allocator outside the map's implementation.

Each concurrently active writer actor needs an ID below `MaxThreads`, unique
across all attached processes. IDs may be handed to a new owner after the
previous owner has finished, with synchronization between owners. Before
allocator access through a different mapping, the map rebases that actor's
four upstream cache pointers using its recorded base. This does not dereference
the previous mapping.

## Shared-memory lifecycle

The creator constructs the map in place exactly once on fresh storage, then
publishes readiness through its own mechanism. Attachers map the storage and
never construct or reinitialize the object. The map carries no in-band
readiness or version marker, so segment lifetime, publication ordering, and
layout/build validation belong to the backend. All participants must agree on
template parameters, key/value layout, compiler ABI, allocator revision, and
cache-line alignment.

Only writers require read/write mappings. Read-only participants may use
`PROT_READ`. Supported targets have native lock-free 8-, 32-, and 64-bit
atomics. Process-death recovery belongs to the backend; lock ownership is not
recoverable by resetting a lock after a timeout. Keep the mapping alive while
any participant uses the map or a returned pointer.

## Verification and benchmarks

The default test compiler is Clang. For GCC, pin upstream's
`std::hardware_destructive_interference_size` to the tested 64-byte alignment.
Use separate build directories for compiler/sanitizer configurations:

```sh
make -C tests test CXX=g++ BUILD=build-gcc CXXFLAGS='--param destructive-interference-size=64'
make -C tests test BUILD=build-asan CXXFLAGS='-g -fsanitize=address,undefined'
make -C tests test BUILD=build-tsan CXXFLAGS='-g -fsanitize=thread'
```

Shared-memory tests create and remove temporary files in `/tmp/opencode`.
Create that directory first when running on another machine.

Tests cover exhaustive small-prefix sets, randomized differential checks
against a linear-scan reference, all lengths through `/2048`, packed backend
keys, suffix identity, default routes, bounded-length queries, postorder and
reentrant iteration, invalid inputs, capacity/error precedence, full-map
replacement, allocator ID conservation, idle caches, concurrent capacity
races, structure churn, copied-value integrity, in-place matching-width atomic
writes, mapping rebasing with the old view inaccessible, and independently
executed reader/writer processes.

```sh
make -C tests bench
```

The opt-in benchmark uses 32,768 prefixes, 32/64/128-bit keys, 32-bit values,
1/4/8 pinned readers, and a 12.5% miss rate. Matching queries differ in their
ignored final byte, exercising prefix rather than exact-key lookup. It reports
map footprint, aggregate throughput, wall-time nanoseconds per lookup,
checksums, and completed writes. Update runs target one full-capacity
replacement per 1,000 completed reads on a separate pinned CPU; actual ratios
are printed. Configurations exceeding the available CPU count are skipped.
Multi-reader nanoseconds per lookup describe aggregate throughput, not
single-request latency. Run benchmarks separately from tests and other heavy
workloads; compare repeated sequential runs on the same machine.

## IPv4 lookup comparison with kernel eBPF

`make -C tests bench-lookup` compares `flat_lpm::lookup()` plus a 4-byte
value read with `bpf_map_lookup_elem()` **inside a JIT-compiled BPF program**,
not a userspace map-lookup syscall. Both use IPv4 keys: a host-order 4-byte
prefix length followed by 4 network-order address bytes, giving an 8-byte key.
The kernel map is `BPF_MAP_TYPE_LPM_TRIE` with its required `BPF_F_NO_PREALLOC`
flag; the native map uses its normal embedded storage.

This opt-in target requires libbpf 1.0 or newer, its development headers and
libraries, `pkg-config`, Clang with a BPF target, and permission to load BPF
programs. Ordinary tests and the existing reader benchmark are unchanged.
Build without running, then launch only the benchmark with suitable privileges:

```sh
make -C tests build/bench_lookup build/bench_lookup.bpf.o
sudo tests/build/bench_lookup
# Short comparison/smoke run:
sudo tests/build/bench_lookup --samples 3 --repeat 256
```

The `.bpf.o` file defaults to the executable's directory; override it with
`--bpf-object FILE`. Without BPF loading permissions, use the native-only
baseline (libbpf is still a build dependency, but no BPF object is needed):

```sh
make -C tests bench-lookup-flat
make -C tests bench-lookup-flat BENCH_LOOKUP_ARGS='--samples 3 --repeat 256'
```

The benchmark has one pinned reader, no writers, 4-byte values, capacities of
8,192 and 65,536 live prefixes, and 50%/100% occupancy. Each synthetic routing
group contains nested `/16`, `/24`, `/25`, and `/32` prefixes with distinct,
nonzero values. A bijective 16-bit mixer distributes the `/16` networks and
keeps miss networks disjoint. Separate deterministic, shuffled `/32` query
streams measure:

- **exact-hit:** the stored `/32` routes, with four repetitions per group;
- **prefix-hit:** different host addresses that match `/25`, not `/32`;
- **fallback:** equal numbers of `/24` and `/16` matches after diverging from
  more-specific prefixes;
- **miss:** networks without any matching prefix. There is no default route.

Both maps receive identical prefix insertion order and query streams. Each
stream contains as many queries as live prefixes. An independent masked-prefix
reference verifies every expected result; native and kernel per-query
preflight checks happen outside timing. Kernel preflight uses userspace
lookups only for correctness, never for benchmark measurements. These are
controlled synthetic hierarchies, not a real-world IPv4 routing-table trace.

The measurement protocol follows the companion hash-map benchmark: batches
of 256 queries, one excluded warmup, and nine samples of 1,048,576 lookups per
path/case. `--samples N` changes the sample count; `--repeat N` changes the
number of batches (a positive multiple of 256, at most `INT_MAX`). The cursor
advances between invocations so every sample covers complete query-stream
cycles. Native/BPF order and lookup/control order alternate. Checksums, hit
counts, and cursor positions are verified after every measurement, outside
timing.

Output includes median ns/op, Mops/s, lookup minimum/maximum, no-lookup control
medians, native footprint/slot count, CPU ID, kernel/architecture/compiler/libbpf
versions, and JIT code sizes. The `bpf/flat` ratio uses **raw** medians; greater
than one means the native map is faster. Controls read the same keys and
expected values, but are diagnostics, not an exactly subtractable lookup
latency. Native timing uses elapsed `steady_clock` time; BPF timing uses the
kernel's average program-invocation duration divided by 256, excluding
syscall/setup and kernel rescheduling gaps. These are warmed, amortized
throughput measurements, not single-call latency or concurrent-mutation tests.

Programs and maps are never attached or pinned, and no network traffic is
sent. Closing the object releases its FDs. No sysctls or resource limits are
changed; libbpf's automatic memlock-limit adjustment is disabled. Permission
errors and unavailable/unverifiable JIT execution fail explicitly rather than
producing comparative results. Run benchmarks sequentially, without other
heavy workloads, and compare repeated runs on the same machine.
