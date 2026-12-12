CC      ?= cc
CFLAGS  ?= -std=gnu11 -O2 -Wall -Wextra -Wpedantic -Wformat=2 -Wno-format-nonliteral -Wno-misleading-indentation -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDFLAGS ?=
LDLIBS  ?= -lpcap -lpthread
TARGET  := packetguard2
WEB     := web/index.html web/styles.css web/app.js
PREFIX  ?= /opt/packetguard2

.PHONY: all clean run demo test test-sanitize install bench test-advanced eval
all: $(TARGET)

build/embed: tools/embed.c
	@mkdir -p build
	$(CC) -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -o $@ $<

build/assets.h: build/embed $(WEB)
	./build/embed $@ $(WEB)

$(TARGET): src/packetguard.c $(wildcard src/*.inc) src/advanced.c src/advanced.h build/assets.h
	@mkdir -p logs
	$(CC) $(CFLAGS) $(LDFLAGS) -Ibuild -o $@ src/packetguard.c src/advanced.c $(LDLIBS)

run: $(TARGET)
	sudo ./$(TARGET) -i $(IFACE)

demo: $(TARGET)
	./$(TARGET) --demo -d demo-data

test: $(TARGET) test-advanced
	sh tests/run.sh
	python3 tests/security.py
	python3 tests/parser.py
	python3 tests/ipv6.py

# Separate instrumented build; does not overwrite the normal release binary.
test-sanitize: build/assets.h
	@mkdir -p build
	$(CC) -std=gnu11 -O1 -g3 -Wall -Wextra -Wpedantic -Wformat=2 -Wno-format-nonliteral -Wno-misleading-indentation -fno-omit-frame-pointer -fsanitize=address,undefined -Ibuild -o build/packetguard2-asan src/packetguard.c src/advanced.c -lpcap -lpthread -fsanitize=address,undefined
	PACKETGUARD_BIN=./build/packetguard2-asan sh tests/run.sh
	PACKETGUARD_BIN=./build/packetguard2-asan python3 tests/parser.py
	PACKETGUARD_BIN=./build/packetguard2-asan python3 tests/ipv6.py
	$(CC) -std=c11 -O1 -g -Wall -Wextra -Wpedantic -Werror -fno-omit-frame-pointer -fsanitize=address,undefined -pthread -o build/test-advanced-asan tests/advanced.c src/advanced.c -fsanitize=address,undefined
	ASAN_OPTIONS=detect_leaks=0 ./build/test-advanced-asan
	ASAN_OPTIONS=detect_leaks=0 PACKETGUARD_BIN=./build/packetguard2-asan python3 tests/security.py

install: $(TARGET)
	install -d $(PREFIX)/config $(PREFIX)/logs
	install -m 0755 $(TARGET) $(PREFIX)/
	cp -n config/* $(PREFIX)/config/

bench: $(TARGET)
	python3 tests/bench.py

clean:
	rm -rf $(TARGET) build tests/gen_pcap demo-data

test-advanced:
	@mkdir -p build
	$(CC) -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -pthread -o build/test-advanced tests/advanced.c src/advanced.c
	./build/test-advanced

# Synthetic labelled smoke evaluation (NOT a real-world accuracy claim).
eval: $(TARGET)
	sh tests/make_eval_set.sh
