CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -O2 -g
LDFLAGS := -pthread

BUILD_DIR := build
OBJDIR := $(BUILD_DIR)/obj

COMMON_DIR := common
NM_DIR := nm
SS_DIR := ss
CLI_DIR := client

COMMON_SRCS := $(wildcard $(COMMON_DIR)/*.c)
NM_SRCS := \
	$(NM_DIR)/nm_main.c \
	$(NM_DIR)/nm_registry.c
SS_SRCS := \
	$(SS_DIR)/ss_main.c \
	$(SS_DIR)/ss_net_ctrl.c \
	$(SS_DIR)/ss_net_data.c \
	$(SS_DIR)/ss_store.c
CLI_SRCS := \
	$(CLI_DIR)/cli_main.c \
	$(CLI_DIR)/cli_render.c

INCLUDES := -I$(COMMON_DIR) -I$(NM_DIR) -I$(SS_DIR) -I$(CLI_DIR)

BIN_NM := $(BUILD_DIR)/nm
BIN_SS := $(BUILD_DIR)/ss
BIN_CLI := $(BUILD_DIR)/cli

OBJS_COMMON := $(COMMON_SRCS:%.c=$(OBJDIR)/%.o)
OBJS_NM := $(NM_SRCS:%.c=$(OBJDIR)/%.o)
OBJS_SS := $(SS_SRCS:%.c=$(OBJDIR)/%.o)
OBJS_CLI := $(CLI_SRCS:%.c=$(OBJDIR)/%.o)

.PHONY: all clean

all: $(BIN_NM) $(BIN_SS) $(BIN_CLI)

$(OBJDIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(BIN_NM): $(OBJS_COMMON) $(OBJS_NM)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BIN_SS): $(OBJS_COMMON) $(OBJS_SS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BIN_CLI): $(OBJS_COMMON) $(OBJS_CLI)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

clean:
	rm -rf $(BUILD_DIR)

# Convenience run targets
.PHONY: run-nm run-ss run-cli start stop
run-nm: $(BIN_NM)
	$(BIN_NM)

run-ss: $(BIN_SS)
	$(BIN_SS)

run-cli: $(BIN_CLI)
	$(BIN_CLI)

start: all
	@bash scripts/start.sh

stop:
	@bash scripts/stop.sh

