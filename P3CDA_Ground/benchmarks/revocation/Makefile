CC ?= gcc
MIRACL_DIR ?= $(HOME)/c
MIRACL_LIB ?= $(MIRACL_DIR)/core.a
CFLAGS ?= -O2 -std=c11 -Wall -Wextra
B := build/revocation
MOD := crypto merkle chameleon accumulator p3cda wire
HEADERS := $(wildcard include/*.h)
SRC := $(addprefix src/,$(addsuffix .c,$(MOD)))
.PHONY: all clean
all: $(B)/benchmark
$(B)/include/.ready: $(HEADERS)
	mkdir -p $(B)/include
	cp include/*.h $(B)/include/
	sed -i 's/^#define MAX_DOMAINS 4$$/#define MAX_DOMAINS 16/' $(B)/include/p3cda.h
	grep -q '^#define MAX_DOMAINS 16$$' $(B)/include/p3cda.h
	touch $@
$(B)/benchmark: benchmarks/revocation/benchmark.c $(SRC) $(B)/include/.ready $(MIRACL_LIB) benchmarks/revocation/Makefile
	$(CC) -I$(B)/include -I$(MIRACL_DIR) $(CPPFLAGS) $(CFLAGS) -pthread $< $(SRC) $(MIRACL_LIB) $(LDFLAGS) $(LDLIBS) -o $@
clean:
	rm -rf $(B)
