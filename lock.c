//              ---- lock.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: LGPL-3.0-only

// Remembering how long a user's screens take to lock, in their home

#include "stdio.h"

#include "auth/auth.h"

#define LOCK_FILE "/home/.lock"

bool auth_save_lock_time(u32 seconds){
	FILE *f = fopen(LOCK_FILE, "w");
	if(f == NULL){
		return false;
	}
	const bool ok = fprintf(f, "%u\n", (unsigned)seconds) > 0;
	return fclose(f) == 0 && ok;
}

void auth_restore_lock_time(void){
	unsigned seconds;
	FILE *f = fopen(LOCK_FILE, "r");
	if(f != NULL && fscanf(f, "%u", &seconds) == 1){
		auth_set_lock_time(seconds);
	}
	if(f != NULL){
		fclose(f);
	}
}
