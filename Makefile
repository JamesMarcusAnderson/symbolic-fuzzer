# Sigil — deterministic symbolic execution + coverage-guided fuzzer.
# Pure C11, zero third-party code.
CC      ?= cc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -g
CPPFLAGS ?=

SRC := src/sg_expr.c src/sg_crc32.c src/sg_mem.c src/sg_emu.c \
       src/sg_riscv.c src/sg_arm.c src/sg_solver.c src/sg_fuzz.c
OBJ := $(SRC:.c=.o)
LIB := libsigil.a
BIN := sigil

all: $(BIN) $(LIB)

$(BIN): src/sg_main.o $(LIB)
	$(CC) $(CFLAGS) -o $@ src/sg_main.o $(LIB)

$(LIB): $(OBJ)
	$(AR) rcs $@ $(OBJ)

%.o: %.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

test: $(BIN)
	./tests/run_tests.sh

check: test

clean:
	rm -f $(OBJ) src/sg_main.o $(BIN) $(LIB)
	rm -rf tests/out

.PHONY: all test check clean
