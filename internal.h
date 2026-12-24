//              ---- internal.h ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006-2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#ifndef auth_internal_h
#define auth_internal_h

#include "extra/signals.h"
#include "loader/start.h"

// false: it's gone
bool send_signal(const program *p, int signal);
// Destroy its caps
void forget_program(program *p);

#endif
