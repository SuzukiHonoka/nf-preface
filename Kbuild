# SPDX-License-Identifier: GPL-2.0
obj-m += nf_preface.o
ccflags-y += -Wall -Wmissing-prototypes -Wstrict-prototypes
ifeq ($(ACTIVE_TX),1)
ccflags-y += -DNF_PREFACE_EXPERIMENTAL_ACTIVE_TX
HAVE_HRTIMER_SETUP := $(shell grep -qsw hrtimer_setup $(srctree)/include/linux/hrtimer.h && echo 1)
ifeq ($(HAVE_HRTIMER_SETUP),1)
ccflags-y += -DNF_PREFACE_HAVE_HRTIMER_SETUP
endif
endif
