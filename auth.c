//              ---- auth.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006-2007, 2027 Scott Parlane
// SPDX-License-Identifier: LGPL-3.0-only

#include "stdio.h"
#include "sys/os.h"
#include "stdlib.h"
#include "string.h"
#include "auth/auth.h"
#include "extra/signals.h"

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
	}while(__signal_message(from, data, s) || s < sizeof(auth_packet) || ap->type != AUTH_ADD_SERV);
	auth_cap = from;
	return true;
}

void auth_use(cap_id cap){
	auth_cap = cap;
}

cap_id auth_get_cap(void){
	return auth_cap;
}

bool auth_user_compare(user_t u1, user_t u2){
	return (u1.uid == u2.uid);
}

// The clients that came while we waited for something else
static auth_service_cap *kept;
static size_t kept_count = 0;

static void keep_client(const char *data){
	auth_service_cap *t = realloc(kept, sizeof(auth_service_cap) * (kept_count + 1));
	if(t == NULL){
		printf("libauth: no memory for a client\n");
		return;
	}
	kept = t;
	memcpy(&kept[kept_count++], data, sizeof(auth_service_cap));
}

bool auth_kept_client(auth_service_cap *client){
	if(kept_count == 0){
		return false;
	}
	*client = kept[0]; // (in the order that they came)
	memmove(kept, kept + 1, sizeof(auth_service_cap) * --kept_count);
	return true;
}

// Anything that auth sends us
union answer {
	auth_packet header;
	char user[sizeof(auth_packet) + sizeof(user_auth_t)];
	char mount[sizeof(auth_packet) + sizeof(auth_get_mount_t)];
	char name[sizeof(auth_packet) + sizeof(auth_user_name_t)];
	char lock[sizeof(auth_packet) + sizeof(auth_lock_time_t)];
	char client[sizeof(auth_packet) + sizeof(auth_service_cap)];
	auth_offered offered;
};

// Wait for auth's answer. The size of it (0: it's gone wrong)
static size_t wait_for(u32 type, union answer *a, cap_id *cap){
	while(1){
		cap_id from = auth_cap;
		size_t s = ipc_recv(&from, a, sizeof(*a), cap, (cap != NULL) ? 1 : 0, true);
		if(s == 0){
			yield(); // (NPM's doesn't wait)
		}else if(s == sizeof(a->client) && a->header.type == AUTH_SERVICE_CAP){
			keep_client(a->header.data);
		}else{
			return (s >= sizeof(auth_packet) && a->header.type == type) ? s : 0;
		}
	}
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
	union answer a;
	if(ipc_reply(auth_cap, ap, sizeof(auth_packet) + length, NULL, 0)
			&& wait_for(AUTH_GET_SERVICE, &a, &service) == 0){
		service.id = CAP_ALL;
	}
	free(ap);
	return service;
}

bool auth_offer_service(const char *name){
	const size_t length = strlen(name);
	union answer a;
	auth_packet *ap = malloc(sizeof(auth_packet) + length);
	if(ap == NULL){
		return false;
	}
	ap->type = AUTH_OFFER_SERVICE;
	ap->data_length = length;
	memcpy(ap->data, name, length);
	const bool ok = ipc_reply(auth_cap, ap, sizeof(auth_packet) + length, NULL, 0)
		&& wait_for(AUTH_OFFER_SERVICE, &a, NULL) == sizeof(a.offered) && a.offered.ok;
	free(ap);
	return ok;
}

// Copy some text to a field that's ended by a 0. false: it doesn't fit
static bool set_field(char *field, size_t size, const char *text){
	if(strlen(text) >= size){
		return false;
	}
	strcpy(field, text);
	return true;
}

// Returns who they are (0: that isn't their password). wait: how long until there can be another
static u32 ask_user(u32 type, const char *name, const char *pass, u32 *wait){
	union answer a;
	memset(&a, 0, sizeof(a));
	a.header.type = type;
	a.header.data_length = sizeof(user_auth_t);
	user_auth_t *aau = (user_auth_t *)a.header.data;
	const bool ok = set_field(aau->name, sizeof(aau->name), name) && set_field(aau->secret, sizeof(aau->secret), pass)
		&& ipc_reply(auth_cap, &a, sizeof(a.user), NULL, 0)
		&& wait_for(type, &a, NULL) == sizeof(a.user) && aau->success;
	const u32 user = ok ? aau->uid : 0;
	*wait = aau->wait;
	memset(&a, 0, sizeof(a)); // (it has their password)
	return user;
}

bool auth_become_user(const char *name, const char *pass){
	u32 wait;
	return ask_user(AUTH_BECOME_USER, name, pass, &wait) != 0;
}

u32 auth_check_user(const char *name, const char *pass){
	u32 wait;
	return ask_user(AUTH_AUTH_USER, name, pass, &wait);
}

u32 auth_try_user(const char *name, const char *pass, u32 *wait){
	return ask_user(AUTH_AUTH_USER, name, pass, wait);
}

// Find the rest of one of these
static bool ask_name(auth_user_name_t *who){
	union answer a;
	memset(&a, 0, sizeof(a));
	a.header.type = AUTH_USER_NAME;
	a.header.data_length = sizeof(*who);
	memcpy(a.header.data, who, sizeof(*who));
	if(!ipc_reply(auth_cap, &a, sizeof(a.name), NULL, 0) || wait_for(AUTH_USER_NAME, &a, NULL) != sizeof(a.name)){
		return false;
	}
	memcpy(who, a.header.data, sizeof(*who));
	return who->uid != 0;
}

u32 auth_find_user(const char *name){
	auth_user_name_t who = { .uid = 0 };
	return (set_field(who.name, sizeof(who.name), name) && ask_name(&who)) ? who.uid : 0;
}

bool auth_get_user_name(u32 user, char name[32]){
	auth_user_name_t who = { .uid = user };
	if(user == 0 || !ask_name(&who)){
		return false;
	}
	memcpy(name, who.name, sizeof(who.name));
	return true;
}

static bool ask_lock_time(auth_lock_time_t *lock){
	union answer a;
	memset(&a, 0, sizeof(a));
	a.header.type = AUTH_LOCK_TIME;
	a.header.data_length = sizeof(*lock);
	memcpy(a.header.data, lock, sizeof(*lock));
	if(!ipc_reply(auth_cap, &a, sizeof(a.lock), NULL, 0) || wait_for(AUTH_LOCK_TIME, &a, NULL) != sizeof(a.lock)){
		return false;
	}
	memcpy(lock, a.header.data, sizeof(*lock));
	return lock->user != 0;
}

bool auth_get_lock_time(u32 user, u32 *seconds){
	auth_lock_time_t lock = { .user = user };
	const bool ok = ask_lock_time(&lock);
	*seconds = ok ? lock.seconds : 0;
	return ok;
}

bool auth_set_lock_time(u32 seconds){
	auth_lock_time_t lock = { .seconds = seconds, .set = true };
	return ask_lock_time(&lock);
}

bool auth_get_mount(u32 user, u32 index, auth_get_mount_t *mount){
	union answer a;
	memset(&a, 0, sizeof(a));
	a.header.type = AUTH_GET_MOUNT;
	a.header.data_length = sizeof(auth_get_mount_t);
	auth_get_mount_t *agm = (auth_get_mount_t *)a.header.data;
	agm->user = user;
	agm->index = index;
	if(!ipc_reply(auth_cap, &a, sizeof(a.mount), NULL, 0) || wait_for(AUTH_GET_MOUNT, &a, NULL) != sizeof(a.mount)){
		return false;
	}
	memcpy(mount, agm, sizeof(*mount));
	return mount->permissions != 0;
}
