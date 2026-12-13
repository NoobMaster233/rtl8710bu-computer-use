PYTHON ?= python3
MBEDTLS ?= deps/mbedtls-2.28.10
.PHONY: check
check:
	$(PYTHON) tools/check_portable.py --mbedtls "$(MBEDTLS)"
