CC ?= gcc
AR ?= ar
MIRACL_DIR ?= $(HOME)/c
MIRACL_LIB ?= $(MIRACL_DIR)/core.a
CFLAGS ?= -O2 -std=c11 -Wall -Wextra
CPPFLAGS += -Iinclude -I$(MIRACL_DIR)
MODULES = crypto merkle chameleon accumulator p3cda wire
OBJ = $(addprefix build/,$(addsuffix .o,$(MODULES)))
APP = build/ground_server
TESTS = build/test_modules build/test_p3cda build/test_wire build/test_offline_recovery
.PHONY: all check check-offline clean
all: $(APP)
build:
	mkdir -p $@
build/%.o: src/%.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) -ffunction-sections -fdata-sections -MMD -MP -c $< -o $@
build/libp3cda.a: $(OBJ)
	$(AR) rcs $@ $^
$(APP): app/main.c build/libp3cda.a $(MIRACL_LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -Wl,--gc-sections $< build/libp3cda.a $(MIRACL_LIB) $(LDLIBS) -o $@
build/test_%: tests/test_%.c build/libp3cda.a $(MIRACL_LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< build/libp3cda.a $(MIRACL_LIB) $(LDLIBS) -o $@
check: all $(TESTS)
	./build/test_modules
	./build/test_wire
	./build/test_p3cda 16 4
	./build/test_p3cda 6 2
	./build/test_offline_recovery
check-offline: build/test_offline_recovery
	./build/test_offline_recovery

clean:
	rm -rf build
-include $(OBJ:.o=.d)
