//              ---- auth.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006-2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "sys/os.h"
#include "stdlib.h"
#include "string.h"
#include "auth/auth.h"

static cap_id auth_cap;

// auth's the first to say something (it's what loader told it about us)
bool auth_init_connect(void){
	char data[128] __attribute__((aligned(4)));
	const auth_packet *ap = (const auth_packet *)data;
	cap_id from;
	size_t s;
	do{
		from.id = CAP_ALL;
		s = ipc_recv(&from, data, sizeof(data), NULL, 0, true); // (NPM's doesn't wait)
	}while(s < sizeof(auth_packet) || ap->type != AUTH_ADD_SERV);
	auth_cap = from;
	return true;
}

cap_id auth_get_cap(void){
	return auth_cap;
}

bool auth_user_compare(user_t u1, user_t u2){
	return (u1.uid == u2.uid);
}

cap_id auth_get_service(const char *name){
	cap_id service = { CAP_ALL };
	size_t length = strlen(name);
	auth_packet *ap = malloc(sizeof(auth_packet) + length);
	if(ap == NULL){
		return service;
	}
	ap->type = AUTH_GET_SERVICE;
	ap->data_length = length;
	memcpy(ap->data, name, length);
	cap_id from = auth_cap;
	if(ipc_reply(auth_cap, ap, sizeof(auth_packet) + length, NULL, 0)){
		size_t s;
		while((s = ipc_recv(&from, ap, sizeof(auth_packet), &service, 1, true)) == 0){
			yield(); // (NPM's doesn't wait)
		}
		if(s != sizeof(auth_packet) || ap->type != AUTH_GET_SERVICE){
			service.id = CAP_ALL;
		}
	}
	free(ap);
	return service;
}
