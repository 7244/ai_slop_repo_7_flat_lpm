CXX ?= clang++
ifeq ($(origin CXX),default)
CXX = clang++
endif
BUILD = build
FLAGS = -std=gnu++23 -Wall -Wextra -Wshadow -Werror -O2 -I.. -pthread
BPF_CC ?= clang
BPF_CFLAGS ?= -O2 -g -std=gnu11 -target bpf -mcpu=v3
PKG_CONFIG ?= pkg-config
BENCH_LOOKUP_ARGS ?=
TESTS = test_basic test_model test_capacity test_concurrent test_multiproc

.PHONY: all test bench bench-lookup bench-lookup-flat clean
all: $(addprefix $(BUILD)/,$(TESTS))

$(BUILD)/%: %.cpp common.h ../flat_lpm.h ../flwb.h | $(BUILD)
	$(CXX) $(FLAGS) $(CXXFLAGS) $< -o $@ $(LDFLAGS)

$(BUILD):
	mkdir -p $(BUILD)

test: all
	$(BUILD)/test_basic
	$(BUILD)/test_model
	$(BUILD)/test_capacity
	$(BUILD)/test_concurrent
	$(BUILD)/test_multiproc

bench: $(BUILD)/bench_readers
	$(BUILD)/bench_readers

$(BUILD)/bench_lookup: bench_lookup.cpp bench_lookup_shared.h ../flat_lpm.h ../flwb.h | $(BUILD)
	$(CXX) $(FLAGS) $(CXXFLAGS) $$($(PKG_CONFIG) --cflags libbpf) $< -o $@ $(LDFLAGS) $$($(PKG_CONFIG) --libs libbpf)

$(BUILD)/bench_lookup.bpf.o: bench_lookup.bpf.c bench_lookup_shared.h | $(BUILD)
	$(BPF_CC) $(BPF_CFLAGS) -Wall -Wextra -Wshadow -Werror $$($(PKG_CONFIG) --cflags libbpf) -c $< -o $@

bench-lookup: $(BUILD)/bench_lookup $(BUILD)/bench_lookup.bpf.o
	$(BUILD)/bench_lookup --bpf-object $(BUILD)/bench_lookup.bpf.o $(BENCH_LOOKUP_ARGS)

bench-lookup-flat: $(BUILD)/bench_lookup
	$(BUILD)/bench_lookup --flat-only $(BENCH_LOOKUP_ARGS)

clean:
	rm -rf $(BUILD)
