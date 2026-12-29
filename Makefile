CLANG ?= clang
BPFTOOL ?= bpftool
CARGO ?= cargo
YEET_BIN ?= $(shell command -v yeet 2>/dev/null || echo /usr/bin/yeet)
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BIN_DIR ?= $(HOME)/.local/bin
INSTALL_DIR ?= $(HOME)/.local/share/hurld
STATE_DIR ?= $(HOME)/.local/state/hurld
SYSTEMD_USER_DIR ?= $(HOME)/.config/systemd/user
UNIT_NAME := hurld.service

VMLINUX_H := bpf/vmlinux.h
BPF_OBJS := bin/host_perf.bpf.o bin/btrfs_perf.bpf.o bin/deep_probe.bpf.o
TARGET_DIR ?= $(shell $(CARGO) metadata --no-deps --format-version 1 2>/dev/null | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
HURLD_BIN := $(if $(TARGET_DIR),$(TARGET_DIR),target)/release/hurld

.PHONY: all bpf build test check-load install-user uninstall-user clean

all: bpf build

$(VMLINUX_H): /sys/kernel/btf/vmlinux
	@set -eu; \
	"$(BPFTOOL)" btf dump file /sys/kernel/btf/vmlinux format c > "$(VMLINUX_H).tmp" && \
	mv "$(VMLINUX_H).tmp" "$(VMLINUX_H)"

bin/%.bpf.o: bpf/%.bpf.c $(VMLINUX_H)
	@mkdir -p bin
	"$(CLANG)" -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I bpf -c $< -o $@

bpf: $(BPF_OBJS)

build:
	"$(CARGO)" build --release

test:
	"$(CARGO)" test
	node --test tests/*.test.js

# Verify compiled BPF passes kernel verifier and emits a live NDJSON sample via yeetd.
check-load: bpf
	@out=$$(timeout 4 $(YEET_BIN) run -T yeet/main.js --interval-ms 1500 2>&1 || [ $$? -eq 124 ]); \
	echo "$$out"; \
	echo "$$out" | grep -q 'attached host_perf.bpf.o' || (echo "check-load: attach failed" >&2; exit 1); \
	echo "$$out" | grep -q '"schema":"hurld/v1"' || (echo "check-load: no NDJSON sample emitted" >&2; exit 1)

install-user: bpf build
	@mkdir -p "$(BIN_DIR)" "$(INSTALL_DIR)/yeet" "$(INSTALL_DIR)/bin" "$(STATE_DIR)" "$(SYSTEMD_USER_DIR)"
	install -m 0755 "$(HURLD_BIN)" "$(BIN_DIR)/hurld"
	cp -f yeet/*.js "$(INSTALL_DIR)/yeet/"
	if [ ! -f "$(INSTALL_DIR)/rules.toml" ]; then \
		cp rules.toml "$(INSTALL_DIR)/rules.toml"; \
	else \
		echo "Keeping existing $(INSTALL_DIR)/rules.toml (compare with rules.toml for new defaults)"; \
	fi
	cp -f $(BPF_OBJS) "$(INSTALL_DIR)/bin/"
	sed -e 's|@BIN_DIR@|$(BIN_DIR)|g' \
	    -e 's|@YEET_BIN@|$(YEET_BIN)|g' \
	    -e 's|@INSTALL_DIR@|$(INSTALL_DIR)|g' \
	    -e 's|@STATE_DIR@|$(STATE_DIR)|g' \
	    hurld.service.in > "$(SYSTEMD_USER_DIR)/$(UNIT_NAME)"
	@echo "Installed hurld to $(BIN_DIR)/hurld, assets to $(INSTALL_DIR), and unit to $(SYSTEMD_USER_DIR)/$(UNIT_NAME)"
	@echo "Enable with: systemctl --user daemon-reload && systemctl --user enable --now $(UNIT_NAME)"

uninstall-user:
	rm -f "$(SYSTEMD_USER_DIR)/$(UNIT_NAME)"
	rm -f "$(BIN_DIR)/hurld"
	rm -rf "$(INSTALL_DIR)"

clean:
	rm -rf bin $(VMLINUX_H)
	"$(CARGO)" clean
