# libauth: what programs that deal with auth need
C_CODE = auth.c
CLEAN = libauth.a

all: libauth.a

LIB_NAME = libauth
SHARED_LIB = libauth
SHARED_DEPS = $(STAGING)/lib/libc.so

INSTALL_LIBS = libauth.a

# (auth/auth.h is in lib)
CFLAGS += $(LIBC_CFLAGS)

include $(BUILD_HELPERS)/Makefile.common
