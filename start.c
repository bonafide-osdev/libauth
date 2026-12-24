//              ---- start.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006-2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "string.h"
#include "sys/os.h"
#include "auth/auth.h"
#include "loader/start.h"

static cap_id loader_cap = { CAP_ALL };

cap_id program_loader(void){
	return loader_cap;
}

bool program_ask(const char *name, u32 user){
	loader_start ls = { .type = LOADER_START, .data_length = sizeof(ls) - sizeof(auth_packet), .user = user };
	if(strlen(name) >= sizeof(ls.name)){
		return false;
	}
	strcpy(ls.name, name);
	if(loader_cap.id == CAP_ALL){
		loader_cap = auth_get_service("loader");
	}
	return loader_cap.id != CAP_ALL && ipc_reply(loader_cap, &ls, sizeof(ls), NULL, 0);
}

bool program_start(const char *name, u32 user){
	if(!program_ask(name, user)){
		return false;
	}
	loader_start ls;
	cap_id from = loader_cap;
	size_t size;
	while((size = ipc_recv(&from, &ls, sizeof(ls), NULL, 0, true)) == 0){
		yield(); // (NPM's doesn't wait)
	}
	return size == sizeof(ls) && ls.type == LOADER_START && ls.ok;
}
