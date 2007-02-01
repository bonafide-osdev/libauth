//              ---- auth.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "sys/os.h"
#include "auth/auth.h"

bool user_compare(user_t u1, user_t u2){
	return (u1.uid == u2.uid);
}
