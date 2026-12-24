//              ---- start.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006-2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include <pthread.h>

#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "auth/auth.h"
#include "extra/program_io.h"
#include "extra/stdio_hooks.h"
#include "loader/start.h"

static cap_id loader_cap = { CAP_ALL };

cap_id program_loader(void){
	return loader_cap;
}

static bool ask(u32 host, const char *name, size_t count, char *const arguments[], u32 user, bool connect){
	size_t length = 0;
	for(size_t i = 0; i < count; i++){
		length += strlen(arguments[i]) + 1;
	}
	loader_start *ls = (length <= LOADER_ARGUMENTS_MAX) ? calloc(1, sizeof(loader_start) + length) : NULL;
	if(ls == NULL || strlen(name) >= sizeof(ls->name)){
		free(ls);
		return false;
	}
	ls->type = LOADER_START;
	ls->data_length = sizeof(loader_start) - sizeof(auth_packet) + length;
	ls->user = user;
	ls->host = host;
	ls->connect = connect;
	strcpy(ls->name, name);
	ls->count = count;
	ls->length = length;
	char *to = ls->arguments;
	for(size_t i = 0; i < count; i++){
		strcpy(to, arguments[i]);
		to += strlen(to) + 1;
	}
	if(loader_cap.id == CAP_ALL){
		loader_cap = auth_get_service("loader");
	}
	bool ok = loader_cap.id != CAP_ALL && ipc_reply(loader_cap, ls, sizeof(loader_start) + length, NULL, 0);
	free(ls);
	return ok;
}

bool program_ask(const char *name, u32 user){
	return ask(0, name, 0, NULL, user, false);
}

bool program_run_on(u32 host, const char *name, size_t count, char *const arguments[], u32 user, program *p){
	if(!ask(host, name, count, arguments, user, p != NULL)){
		return false;
	}
	loader_start ls;
	cap_id from = loader_cap, got[2] = { { 0 }, { 0 } };
	size_t size;
	while((size = ipc_recv(&from, &ls, sizeof(ls), got, 2, true)) == 0){
		yield(); // (NPM's doesn't wait)
	}
	bool ok = size == sizeof(ls) && ls.type == LOADER_START && ls.ok && (p == NULL || got[0].id != 0);
	if(ok && p != NULL){
		*p = (program){ .connection = got[0], .process = got[1] };
	}
	return ok;
}

bool program_run(const char *name, size_t count, char *const arguments[], u32 user, program *p){
	return program_run_on(0, name, count, arguments, user, p);
}

bool program_start(const char *name, u32 user){
	return program_run(name, 0, NULL, user, NULL);
}

// What's typed while a program runs. One thread reads it all, as Ctrl-C can come at any time, and
// the program gets it when it asks
struct typed {
	pthread_mutex_t lock; // (for the rest)
	cap_id process;
	char chars[256];
	size_t length;
	bool stopped; // it was Ctrl-C
	bool over; // the program has ended
};

#define TURN 20 // (ms)
#define CTRL_C 3
#define CTRL_D 4

static void *watch_keys(void *param){
	struct typed *t = param;
	bool over = false;
	while(!over){
		char c;
		pthread_mutex_lock(&t->lock);
		over = t->over;
		const bool got = !over && t->length < sizeof(t->chars) && __libc_try_read(&c, 1) == 1;
		if(got && c == CTRL_C){
			t->stopped = true;
			t->length = 0; // (it was for the program)
			process_destroy(t->process);
		}else if(got){
			t->chars[t->length++] = c;
		}
		pthread_mutex_unlock(&t->lock);
		if(!got && !over){
			thread_sleep(TURN);
		}
	}
	return NULL;
}

// The next one (EOF: there won't be any more). t is NULL if nothing's watching them
static int next_char(struct typed *t){
	while(t != NULL){
		int c = EOF;
		pthread_mutex_lock(&t->lock);
		const bool stopped = t->stopped;
		if(!stopped && t->length > 0){
			c = (unsigned char)t->chars[0];
			memmove(t->chars, t->chars + 1, --t->length);
		}
		pthread_mutex_unlock(&t->lock);
		if(stopped || c != EOF){
			return c;
		}
		thread_sleep(TURN);
	}
	return getchar();
}

// A line that's typed, for a program. (A console's keys come one at a time, and aren't printed.) 0:
// there won't be any more, as it was Ctrl-D
static size_t read_line(struct typed *t, char *line, size_t max){
	size_t length = 0;
	int c;
	while((c = next_char(t)) != EOF && !(c == CTRL_D && length == 0)){
		if(c == '\b'){
			if(length > 0){
				length--;
				printf("\b");
			}
		}else if(c == '\n' || c == '\r'){
			printf("\n");
			line[length++] = '\n';
			return length;
		}else if(c >= ' ' && length < max - 1){
			line[length++] = c;
			putchar(c);
		}
		fflush(stdout);
	}
	return length;
}

// Do what it asks until it's over. Returns its status
static int talk(cap_id cap, struct typed *t){
	union {
		program_io io;
		char space[sizeof(program_io) + PROGRAM_IO_MAX];
	} m;
	char line[256];
	size_t length = 0, used = 0; // (of line)
	while(1){
		cap_id from = cap;
		const size_t size = ipc_recv(&from, &m, sizeof(m), NULL, 0, true);
		if(size < sizeof(m.io)){
			return PROGRAM_CRASHED; // (it's gone)
		}
		if(m.io.type == PROGRAM_ENDED){
			return m.io.status;
		}
		size_t data = 0;
		if(m.io.type == PROGRAM_WRITE && m.io.length <= size - sizeof(m.io)){
			fwrite(m.io.data, 1, m.io.length, stdout);
			fflush(stdout);
			m.io.length = 0;
		}else if(m.io.type == PROGRAM_READ){
			if(used == length){
				length = read_line(t, line, sizeof(line));
				used = 0;
			}
			data = (m.io.length < length - used) ? m.io.length : length - used;
			memcpy(m.io.data, line + used, data);
			used += data;
			m.io.length = data;
		}else{
			return PROGRAM_CRASHED;
		}
		m.io.data_length = sizeof(m.io) - sizeof(auth_packet) + data;
		// (if it's gone, the next ipc_recv says so)
		ipc_reply(cap, &m, sizeof(m.io) + data, NULL, 0);
	}
}

int program_wait(program *p){
	struct typed t = { .lock = PTHREAD_MUTEX_INITIALIZER, .process = p->process };
	pthread_t watcher;
	const bool watch = p->process.id != 0 && __libc_try_read(NULL, 0) != -1 && pthread_create(&watcher, NULL, watch_keys, &t) == 0;
	int status = talk(p->connection, watch ? &t : NULL);
	if(watch){
		pthread_mutex_lock(&t.lock);
		t.over = true;
		pthread_mutex_unlock(&t.lock);
		pthread_join(watcher, NULL);
		__libc_unread(t.chars, t.length); // (it's for whatever's next)
		if(t.stopped){
			printf("^C\n");
			status = PROGRAM_STOPPED;
		}
	}
	cap_destroy(p->connection);
	if(p->process.id != 0){
		cap_destroy(p->process);
	}
	return status;
}
