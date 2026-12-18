# SPDX-License-Identifier: GPL-2.0
KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build
M    ?= $(CURDIR)

KBUILD_EXTRA_ARGS ?=
HOST_CC           ?= cc
HOST_CFLAGS       ?= -std=c11 -Wall -Wextra -Werror -Wpedantic -O2

all: modules

modules:
	$(MAKE) -C $(KDIR) M=$(M) $(KBUILD_EXTRA_ARGS) modules

check:
	$(MAKE) -C $(KDIR) M=$(M) W=1 $(KBUILD_EXTRA_ARGS) modules

sparse:
	$(MAKE) -C $(KDIR) M=$(M) C=2 W=1 $(KBUILD_EXTRA_ARGS) modules

checkpatch:
	@if [ -x "$(KDIR)/scripts/checkpatch.pl" ]; then \
		"$(KDIR)/scripts/checkpatch.pl" --no-tree --file nf_preface.c nf_preface_logic.h tests/kunit/nf_preface_test.c; \
	else \
		echo "checkpatch.pl not found under $(KDIR)/scripts"; \
		exit 1; \
	fi

test-unit:
	$(HOST_CC) $(HOST_CFLAGS) -I$(CURDIR) tests/unit/test_logic.c -o tests/unit/test_logic
	./tests/unit/test_logic

clean:
	@if [ -d "$(KDIR)" ]; then \
		$(MAKE) -C $(KDIR) M=$(M) clean; \
	else \
		rm -f *.o *.ko *.mod *.mod.c *.mod.o *.symvers *.order .*.cmd .cache.mk; \
		rm -rf .tmp_versions; \
	fi
	rm -f tests/unit/test_logic

install: modules
	$(MAKE) -C $(KDIR) M=$(M) $(KBUILD_EXTRA_ARGS) modules_install
	@TARGET_KVER="$$(cat $(KDIR)/include/config/kernel.release 2>/dev/null || echo $(KVER))"; \
	depmod -a "$$TARGET_KVER"

load:
	sudo insmod ./nf_preface.ko

unload:
	sudo rmmod nf_preface

.PHONY: all modules check sparse checkpatch test-unit clean install load unload
