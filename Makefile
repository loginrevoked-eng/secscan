CC      := gcc
TARGET  := sniff.exe

SRCS    := main.c secscan.c builder.c enum.c worker.c pat.c list.c log.c bot.c cli.c rules.c crypto.c btc.c
OBJDIR  := build
OBJS    := $(SRCS:%.c=$(OBJDIR)/%.o)
DEPS    := $(OBJS:.o=.d)

PKG_CFLAGS := $(shell pkg-config --cflags --static libcurl libcjson libpcre2-8 libcrypto)
PKG_LIBS   := $(shell pkg-config --libs --static libcurl libcjson libpcre2-8 libcrypto)

CFLAGS  := -Wall -Wextra -O2 -std=c11 -DPCRE2_STATIC -DCURL_STATICLIB $(PKG_CFLAGS) -MMD -MP
LDFLAGS := -static
LDLIBS  := $(PKG_LIBS) -lws2_32 -lcrypt32 -lwldap32 -lbcrypt -liphlpapi -ladvapi32 -luser32 -lgdi32

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(OBJDIR)/%.o: %.c | $(OBJDIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(OBJDIR):
	mkdir -p $@

clean:
	rm -rf $(OBJDIR) $(TARGET)

-include $(DEPS)
