CXX ?= clang++
ifeq ($(origin CXX),default)
CXX = clang++
endif
BUILD = build
FLAGS = -std=gnu++23 -Wall -Wextra -Wshadow -Werror -O2 -I.. -pthread
TESTS = test_basic test_model test_capacity test_concurrent test_multiproc

.PHONY: all test bench clean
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

clean:
	rm -rf $(BUILD)
