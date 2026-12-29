# Favilla KEY signer for the STM32U375KGU6 (KEYPQ1 board), Dec 2026.
# The same sources as the G0 build (g0/src, g0/lib), compiled with -DFAV_U3.
#   sh vendor.sh      (once: ST's HAL and CMSIS at pinned commits)
#   make              -> build/favilla_u375.elf, .bin, .hex, .map, SHA256SUMS
#                        (runs from 0x08000000, no bootloader: bench only)
#   make BOOTED=1     -> build-booted/: the same app linked behind the locked
#                        bootloader (0x08008400), plus favilla_u375.slot and
#                        favilla_u375.digest (the hash the Forge signs)
#   make boot BOOT_PUB=key.pub [BOOT_KEY_KIND=1]
#                     -> build-boot/favilla_u375_boot.elf: the bootloader with
#                        that HSS public key (kind 0 = TEST, 1 = production)
#   EMBER=1           with Emberwill, which is parked and left out by default (docs/PARKED_FEATURES.md)
#   APP_VERSION=N     the image's version number (anti-rollback), default 1
#   FLOOR=N           with BOOTED=1: once this image boots, nothing below N boots again (default 0)
# Toolchain: arm-none-eabi-gcc (CI: Ubuntu's gcc-arm-none-eabi).

G0   := ..
V    := vendor
HAL  := $(V)/stm32u3xx-hal-driver
DEV  := $(V)/cmsis-device-u3
CORE := $(V)/cmsis_core/CMSIS/Core/Include
BOOTED ?= 0
ifeq ($(BOOTED),1)
B    := build-booted
else
B    := build
endif
BB   := build-boot
APP_VERSION ?= 1
FLOOR ?= 0          # the floor this image raises to once it has booted (0 = none)
BOOT_KEY_KIND ?= 0
EMBER ?= 0          # 1 = Emberwill in the image (parked, docs/PARKED_FEATURES.md)
T    := arm-none-eabi-

CPU  := -mcpu=cortex-m33 -mthumb -mfloat-abi=soft
DEFS := -DFAV_U3 -DFAV_PRESS -DSTM32U375xx -DUSE_HAL_DRIVER \
        -DECMULT_WINDOW_SIZE=2 -DCOMB_BLOCKS=2 -DCOMB_TEETH=5 \
        -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1 -DENABLE_MODULE_ECDH=1 -DENABLE_MODULE_RECOVERY=1 \
        -DUSE_EXTERNAL_DEFAULT_CALLBACKS=1 \
        -DFAVILLA_UNROLLED_SHA256   # libsecp256k1's own SHA-256: the G0's smaller loop is not needed here
ifneq ($(strip $(EMBER)),1)
DEFS += -DFAV_NO_EMBER
PARKED :=
else
PARKED := $(wildcard $(G0)/parked/ember*.c)
endif
INC  := -I. -I$(HAL)/Inc -I$(DEV)/Include -I$(CORE) \
        -I$(G0)/include -I$(G0)/src -I$(G0)/lib/secp256k1/include -I$(G0)/lib/g0crypto \
        -I$(G0)/lib/aes128 -I$(G0)/lib/tinyaes -I$(G0)/lib/scp03 -I$(G0)/lib/p256m -I$(G0)/boot
ifneq ($(PARKED),)
INC  += -I$(G0)/parked
endif
# Reproducible: no paths or dates in the image.
REPRO := -ffile-prefix-map=$(abspath $(G0))=g0 -ffile-prefix-map=$(abspath .)=u3
CFLAGS := $(CPU) $(DEFS) -DFAV_HCHK $(INC) $(REPRO) -Os -Wall -ffunction-sections -fdata-sections -fno-common
# FAV_HCHK: the breach check's hashes on the signer (g0/src/hchk.h)
ifeq ($(BOOTED),1)
CFLAGS += -DU3_BOOTED
endif
LIBFLAGS := $(CFLAGS) -Wno-unused-function -Wno-unused-parameter

APP := $(wildcard $(G0)/src/*.c) $(PARKED) u3_crt.c
LIB := $(G0)/lib/secp256k1/src/secp256k1.c $(G0)/lib/secp256k1/src/precomputed_ecmult.c \
       $(G0)/lib/secp256k1/src/precomputed_ecmult_gen.c \
       $(G0)/lib/g0crypto/sha256.c $(G0)/lib/g0crypto/sha512.c $(G0)/lib/g0crypto/ripemd160.c \
       $(G0)/lib/g0crypto/pbkdf2.c $(G0)/lib/aes128/aes128.c $(G0)/lib/tinyaes/aes.c \
       $(G0)/lib/scp03/scp03.c $(G0)/lib/p256m/p256-m.c
STHAL := $(addprefix $(HAL)/Src/stm32u3xx_hal, .c _cortex.c _rcc.c _rcc_ex.c _flash.c _flash_ex.c \
         _gpio.c _i2c.c _i2c_ex.c _pwr.c _pwr_ex.c _dma.c _dma_ex.c _exti.c _rng.c _rng_ex.c)
SYS  := $(DEV)/Source/Templates/system_stm32u3xx.c
ASM  := $(DEV)/Source/Templates/gcc/startup_stm32u375xx.s

obj = $(B)/$(1)/$(notdir $(2:.c=.o))
APP_O := $(foreach f,$(APP),$(call obj,app,$(f)))
LIB_O := $(foreach f,$(LIB),$(call obj,lib,$(f)))
HAL_O := $(foreach f,$(STHAL) $(SYS),$(call obj,hal,$(f)))
ASM_O := $(B)/hal/startup_stm32u375xx.o

ELF := $(B)/favilla_u375.elf
LD  := $(B)/app.ld
OUTS := $(ELF) $(B)/favilla_u375.bin $(B)/favilla_u375.hex
ifeq ($(BOOTED),1)
OUTS += $(B)/favilla_u375.slot
endif

all: $(OUTS) $(B)/SHA256SUMS
	@# every handler this chip relies on must be ours, not the startup file's endless loop
	@for h in NMI_Handler SysTick_Handler I2C1_EV_IRQHandler I2C1_ER_IRQHandler; do $(T)nm $(ELF) | grep -q " T $$h$$" || { echo "$$h is missing"; exit 1; }; done
	@$(T)size $(ELF)

# The app's linker script: favilla_u375.ld, with FLASH moved behind the
# bootloader when BOOTED=1 (the numbers are U3_IMAGE_BASE / U3_IMAGE_CAP).
$(LD): favilla_u375.ld Makefile | $(B)/app
ifeq ($(BOOTED),1)
	sed -e 's/^  FLASH    (rx)    : ORIGIN = 0x08000000,   LENGTH = 448K$$/  FLASH    (rx)    : ORIGIN = 0x08008400,   LENGTH = 0x63C00/' \
	    -e 's/^  RAM      (xrw)   : ORIGIN = 0x20000000,   LENGTH = 256K$$/  RAM      (xrw)   : ORIGIN = 0x20000000,   LENGTH = 252K/' $< > $@
	grep -q "LENGTH = 252K" $@
else
	cp $< $@
endif
	grep -q "ORIGIN = 0x0800" $@

define rule
$(call obj,$(1),$(2)): $(2) | $(B)/$(1)
	$(T)gcc $(3) -c $$< -o $$@
endef
$(foreach f,$(APP),$(eval $(call rule,app,$(f),$(CFLAGS))))
$(foreach f,$(LIB),$(eval $(call rule,lib,$(f),$(LIBFLAGS) -I$(G0)/lib/secp256k1/src)))
$(foreach f,$(STHAL) $(SYS),$(eval $(call rule,hal,$(f),$(CFLAGS) -Wno-unused-parameter)))
$(ASM_O): $(ASM) | $(B)/hal
	$(T)gcc $(CPU) -c $< -o $@

$(B)/app $(B)/lib $(B)/hal:
	mkdir -p $@

# The app's objects also depend on the headers here and in src (simple and safe).
$(APP_O): $(wildcard *.h *.inc $(G0)/src/*.h $(G0)/src/*.inc $(G0)/src/signer/*.inc $(G0)/parked/*.h $(G0)/parked/*.inc $(G0)/include/*.h)

$(ELF): $(APP_O) $(LIB_O) $(HAL_O) $(ASM_O) $(LD) Makefile
	$(T)gcc $(CPU) -T $(LD) -Wl,--gc-sections -Wl,-Map=$(B)/favilla_u375.map -Wl,--build-id=none \
	    -nostartfiles --specs=nano.specs --specs=nosys.specs $(APP_O) $(LIB_O) $(HAL_O) $(ASM_O) -o $@

$(B)/favilla_u375.bin: $(ELF)
	$(T)objcopy -O binary $< $@
$(B)/favilla_u375.hex: $(ELF)
	$(T)objcopy -O ihex $< $@
# The signed-image slot without its signature, and the hash to sign on the
# Forge (g0/boot/tools/fv_image.py). SIG_LEN: one level of LMS H10 with
# LM-OTS W8 unless set (fv_image.py siglen LEVELS LMS_TYPE OTS_TYPE).
SIG_LEN ?= $(shell python3 $(G0)/boot/tools/fv_image.py siglen 1 6 4)
# Made again on every build: the version and floor come from the command line.
$(B)/favilla_u375.slot: $(B)/favilla_u375.bin $(G0)/boot/tools/fv_image.py FORCE
	python3 $(G0)/boot/tools/fv_image.py prepare $< $(APP_VERSION) $(SIG_LEN) $@ $(B)/favilla_u375.digest $(FLOOR)

$(B)/SHA256SUMS: $(OUTS)
	cd $(B) && sha256sum $(notdir $(OUTS)) $(if $(filter 1,$(BOOTED)),favilla_u375.digest) > SHA256SUMS

# ---- the bootloader -------------------------------------------------------
BOOT_SRC := $(G0)/boot/boot_main.c $(G0)/boot/boot_check.c $(G0)/boot/boot_floor.c $(G0)/boot/boot_install.c $(G0)/boot/lms_verify.c $(G0)/lib/g0crypto/sha256.c
BOOT_HAL := $(addprefix $(HAL)/Src/stm32u3xx_hal, .c _cortex.c _rcc.c _rcc_ex.c _pwr.c _pwr_ex.c _flash.c _flash_ex.c) $(SYS)
BOOT_O   := $(foreach f,$(BOOT_SRC) $(BOOT_HAL),$(BB)/$(notdir $(f:.c=.o))) $(BB)/startup_stm32u375xx.o $(BB)/boot_stub.o
BOOT_ELF := $(BB)/favilla_u375_boot.elf
# The bootloader is the TrustZone SECURE half: -mcmse (CMSIS then uses the secure aliases).
BOOT_FLAGS := $(CPU) -mcmse -DSTM32U375xx -DUSE_HAL_DRIVER -I$(BB) -I. -I$(HAL)/Inc -I$(DEV)/Include -I$(CORE) \
              -I$(G0)/boot -I$(G0)/lib/g0crypto $(REPRO) -Os -Wall -ffunction-sections -fdata-sections -fno-common

boot: $(BOOT_ELF) $(BB)/favilla_u375_boot.bin $(BB)/favilla_u375_boot.hex
	cd $(BB) && sha256sum favilla_u375_boot.elf favilla_u375_boot.bin favilla_u375_boot.hex boot_pubkey.h > SHA256SUMS
	@$(T)size $(BOOT_ELF)

$(BB):
	mkdir -p $@
# Made again on every "make boot", so a key from an earlier build can never be used by mistake.
$(BB)/boot_pubkey.h: FORCE | $(BB)
	@test -n "$(BOOT_PUB)" || { echo "make boot needs BOOT_PUB=<60-byte HSS public key file>" >&2; exit 1; }
	python3 -c "import sys; k=open(sys.argv[1],'rb').read(); assert len(k)==60, 'HSS public key must be 60 bytes'; \
	print('/* generated by make boot from', sys.argv[1].split('/')[-1], '*/'); \
	print('static const uint8_t BOOT_PUBKEY[60] = {' + ','.join('0x%02x' % b for b in k) + '};'); \
	print('#define BOOT_KEY_KIND', int(sys.argv[2]), ' /* 0 TEST, 1 production */')" $(BOOT_PUB) $(BOOT_KEY_KIND) > $@
define brule
$(BB)/$(notdir $(1:.c=.o)): $(1) $(BB)/boot_pubkey.h $(wildcard $(G0)/boot/*.h) | $(BB)
	$(T)gcc $(BOOT_FLAGS) $(2) -c $$< -o $$@
endef
$(foreach f,$(BOOT_SRC),$(eval $(call brule,$(f),)))
$(foreach f,$(BOOT_HAL),$(eval $(call brule,$(f),-Wno-unused-parameter)))
$(BB)/startup_stm32u375xx.o: $(ASM) | $(BB)
	$(T)gcc $(CPU) -c $< -o $@
$(BB)/boot_stub.o: $(G0)/boot/boot_stub.s | $(BB)
	$(T)gcc $(CPU) -mcmse -c $< -o $@
$(BOOT_ELF): $(BOOT_O) $(G0)/boot/favilla_u375_boot.ld u3_crt.c
	$(T)gcc $(CPU) -mcmse -T $(G0)/boot/favilla_u375_boot.ld -Wl,--gc-sections -Wl,-Map=$(BB)/favilla_u375_boot.map -Wl,--build-id=none \
	    -nostartfiles --specs=nano.specs --specs=nosys.specs $(BOOT_O) u3_crt.c -o $@
$(BB)/favilla_u375_boot.bin: $(BOOT_ELF)
	$(T)objcopy -O binary --gap-fill 0xFF $< $@
	test $$(stat -c %s $@) -le 32768
$(BB)/favilla_u375_boot.hex: $(BOOT_ELF)
	$(T)objcopy -O ihex $< $@

clean:
	rm -rf build build-booted $(BB)
FORCE:
.DELETE_ON_ERROR:
.PHONY: all boot clean FORCE
