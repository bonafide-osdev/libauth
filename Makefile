# libauth: what programs that deal with auth need
C_CODE = auth.c
CLEAN = libauth.a

all: libauth.a

# (svn made a shared library too, but nothing can load those yet)
LIB_NAME = libauth

INSTALL_LIBS = libauth.a

# (auth/auth.h is in lib)
CFLAGS += -I$(STAGING)/include

include $(BUILD_HELPERS)/Makefile.common
