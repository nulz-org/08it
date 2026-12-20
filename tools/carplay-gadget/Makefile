CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Werror
LDFLAGS ?= -lm -lpthread

TARGET := cp08_test_streamer
CARLINKIT := cp08_carlinkit

HW_PKGS := libusb-1.0 gstreamer-1.0 gstreamer-app-1.0
HAS_HW := $(shell pkg-config --exists $(HW_PKGS) 2>/dev/null && echo 1 || echo 0)

.PHONY: all clean

all: $(TARGET) $(CARLINKIT)

$(TARGET): cp08_test_streamer.c cp08_proto.h
	$(CC) $(CFLAGS) -o $@ cp08_test_streamer.c $(LDFLAGS)

ifeq ($(HAS_HW),1)
$(CARLINKIT): cp08_carlinkit.c cp08_proto.h autokit_proto.h
	$(CC) $(CFLAGS) -DHAVE_CARLINKIT_HW $(shell pkg-config --cflags $(HW_PKGS)) -o $@ cp08_carlinkit.c $(shell pkg-config --libs $(HW_PKGS)) $(LDFLAGS)
else
$(CARLINKIT): cp08_carlinkit.c cp08_proto.h autokit_proto.h
	$(CC) $(CFLAGS) -o $@ cp08_carlinkit.c $(LDFLAGS)
endif

clean:
	rm -f $(TARGET) $(CARLINKIT)
