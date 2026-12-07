# Invoke from the containing P3CDA_Ground or P3CDA_Drone directory.
.DEFAULT_GOAL := benchmark-runtime
include Makefile

.PHONY: benchmark-runtime
benchmark-runtime: build/benchmark_runtime

build/benchmark_runtime: benchmarks/benchmark_runtime.c build/libp3cda.a $(MIRACL_LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< build/libp3cda.a $(MIRACL_LIB) $(LDLIBS) -o $@
