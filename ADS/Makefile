QMAKE ?= qmake
BUILD_DIR ?= build
QMAKE_ARGS ?=

project := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/ADS.pro)
build := $(abspath $(BUILD_DIR))

.PHONY: all clean
all:
	mkdir -p "$(build)"
	cd "$(build)" && "$(QMAKE)" "$(project)" $(QMAKE_ARGS)
	$(MAKE) -C "$(build)"

clean:
	if [ -f "$(build)/Makefile" ]; then $(MAKE) -C "$(build)" clean; fi
