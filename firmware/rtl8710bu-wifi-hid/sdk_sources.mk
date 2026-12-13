SDK_PATH ?= /opt/realtek/RTL0B_SDK/
WIFI_API_SDK=1
NO_SDK_NETAPP=1
NO_SDK_EXAMPLE=1
NO_SDK_SSL=1
NEW_CONSOLE=1
NEW_SNTP=1
include $(SDK_PATH)mkb/sdkset.mk
.PHONY: list
list:
	@$(foreach s,$(SRC_C),$(info SRC $(patsubst sdk/%,$(SDK_PATH)%,$(s))))
	@$(foreach s,$(INCLUDES),$(info INC $(patsubst sdk/%,$(SDK_PATH)%,$(s))))
	@:
