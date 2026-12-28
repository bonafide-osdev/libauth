//              ---- internal.h ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006-2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#ifndef auth_internal_h
#define auth_internal_h

#include "extra/file_hooks.h"
#include "extra/signals.h"
#include "loader/start.h"

// false: it's gone
bool send_signal(const program *p, int signal);
// Destroy its caps
void forget_program(program *p);
// Look for one in PATH, from this directory
bool find_program(const char *directory, const char *name, char path[FILE_PATH_MAX]);
// (for vfork) One that waitpid finds, but that never was a process. (-1: there's no memory)
pid_t add_ended_child(int status);
// (for exec) Have a program take this one's place. If it returns, it's one of errno's, or -1 if this one can't be
// replaced (and nothing has changed)
int replace_this(const char *name, bool search, char *const argv[], char *const envp[]);

#endif
