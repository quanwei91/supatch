# kbuild Makefile for the resident KPM loader agent (kpm_host) - 5.15 GKI
# Invoked via: make -C $KDIR ARCH=arm64 LLVM=1 M=$(PWD) modules
# (see ../build_515.sh for the full command line / toolchain).

KDIR ?= /root/kernel_common_5.15

obj-m += kpm_host.o
kpm_host-objs := kpm_host_core.o kpm_host_re.o kpm_ctl.o

ccflags-y += -fno-stack-protector -fno-plt -ffixed-x18

PWD := $(shell pwd)
CLANG_DIR ?= /home/suzhi/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin
export PATH := $(CLANG_DIR):$(PATH)

.PHONY: all clean
all:
	@$(MAKE) -C $(KDIR) ARCH=arm64 CC=clang HOSTCC=gcc LLVM=1 LLVM_IAS=1 \
		NM=llvm-nm AR=llvm-ar LD=ld.lld OBJCOPY=llvm-objcopy \
		KCFLAGS="-fsanitize-cfi-canonical-jump-tables -ffixed-x18" \
		M=$(PWD) modules

clean:
	@$(MAKE) -C $(KDIR) ARCH=arm64 LLVM=1 M=$(PWD) clean
	rm -f kpm_host.ko *.o *.mod module.mod module.mod.o modules.order Module.symvers
