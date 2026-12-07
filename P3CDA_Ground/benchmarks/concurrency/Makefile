# Isolated benchmark build. Run from P3CDA_Ground.
CC ?= gcc
MIRACL_DIR ?= $(HOME)/c
MIRACL_LIB ?= $(MIRACL_DIR)/core.a
CFLAGS ?= -O2 -std=c11 -Wall -Wextra
B := build/concurrency
HERE := benchmarks/concurrency
MODULES := crypto merkle chameleon accumulator p3cda wire
SOURCES := $(addprefix src/,$(addsuffix .c,$(MODULES)))
OBJECTS := $(addprefix $(B)/,$(addsuffix .o,$(MODULES)))
HEADERS := $(wildcard include/*.h)
INCLUDES := -I$(B)/include -I$(MIRACL_DIR)
.PHONY: all clean
all: $(B)/server $(B)/load
$(B)/include/.stamp: $(HEADERS) $(HERE)/Makefile
	mkdir -p $(B)/include
	cp include/*.h $(B)/include/
	grep -qx '#define MAX_DRONES 32' include/p3cda.h
	grep -qx '#define MAX_AUTH 1024' include/p3cda.h
	sed -i -e 's/^#define MAX_DRONES 32$$/#define MAX_DRONES 2048/' -e 's/^#define MAX_AUTH 1024$$/#define MAX_AUTH 32768/' $(B)/include/p3cda.h
	touch $@
$(B)/%.o: src/%.c $(B)/include/.stamp
	$(CC) $(CPPFLAGS) $(INCLUDES) $(CFLAGS) -MMD -MP -c $< -o $@
$(B)/server: $(HERE)/server.c app/main.c $(OBJECTS) $(MIRACL_LIB)
	$(CC) $(CPPFLAGS) $(INCLUDES) $(CFLAGS) $(LDFLAGS) $(HERE)/server.c $(OBJECTS) $(MIRACL_LIB) $(LDLIBS) -o $@
$(B)/load: $(HERE)/load.c $(OBJECTS) $(MIRACL_LIB)
	$(CC) $(CPPFLAGS) $(INCLUDES) $(CFLAGS) -pthread $(LDFLAGS) $(HERE)/load.c $(OBJECTS) $(MIRACL_LIB) $(LDLIBS) -o $@
clean:
	rm -rf $(B)
-include $(OBJECTS:.o=.d)
