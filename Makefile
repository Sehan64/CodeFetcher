NDK ?= $(HOME)/android-sdk/ndk/android-ndk-r30
HOST_CC ?= cc
HOST_TAG ?= linux-x86_64
TOOLCHAIN ?= $(NDK)/toolchains/llvm/prebuilt/$(HOST_TAG)/bin
BUILDDIR ?= build

CC64 ?= $(TOOLCHAIN)/aarch64-linux-android24-clang
CC32 ?= $(TOOLCHAIN)/armv7a-linux-androideabi24-clang
WARNINGS ?= -Wall -Wextra -Werror -Wredundant-decls
CFLAGS ?= -O2
LDLIBS ?= -ldl

.PHONY: all clean test

all: $(BUILDDIR)/codefetcher64 $(BUILDDIR)/codefetcher32 $(BUILDDIR)/codefetcher32-legacy

$(BUILDDIR):
	mkdir -p $@

# arm64, kernel protocol 8.
$(BUILDDIR)/codefetcher64: src/codefetcher.c | $(BUILDDIR)
	$(CC64) $(WARNINGS) $(CFLAGS) -o $@ $< $(LDLIBS)

# Standard 32-bit userspace on a 64-bit kernel: protocol 8, no -D flag.
$(BUILDDIR)/codefetcher32: src/codefetcher.c | $(BUILDDIR)
	$(CC32) $(WARNINGS) $(CFLAGS) -o $@ $< $(LDLIBS)

# Legacy 32-bit kernel reporting protocol 7 only.
$(BUILDDIR)/codefetcher32-legacy: src/codefetcher.c | $(BUILDDIR)
	$(CC32) $(WARNINGS) $(CFLAGS) -DBINDER_IPC_32BIT -o $@ $< $(LDLIBS)

test: tests/test_codefetcher.c src/codefetcher.c | $(BUILDDIR)
	$(HOST_CC) -Dmain=cf_main $(WARNINGS) -O1 -g \
		-fsanitize=address,undefined -o $(BUILDDIR)/test_codefetcher \
		tests/test_codefetcher.c -lz -ldl
	$(BUILDDIR)/test_codefetcher

clean:
	rm -rf $(BUILDDIR)
