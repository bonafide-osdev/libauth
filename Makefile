# libauth: what programs that deal with auth need
C_CODE = auth.c lock.c start.c spawn.c shell.c vfork.c
CLEAN = libauth.a

all: libauth.a

LIB_NAME = libauth
SHARED_LIB = libauth
SHARED_DEPS = $(STAGING)/lib/libc.so

INSTALL_LIBS = libauth.a

# (auth/auth.h and loader/start.h are in lib)
CFLAGS += $(LIBC_CFLAGS)

include $(BUILD_HELPERS)/Makefile.common
