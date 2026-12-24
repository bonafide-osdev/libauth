//              ---- start.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006-2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "auth/auth.h"
#include "extra/program_io.h"
#include "loader/start.h"

static cap_id loader_cap = { CAP_ALL };

cap_id program_loader(void){
	return loader_cap;
}

static bool ask(const char *name, size_t count, char *const arguments[], u32 user, bool connect){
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
	return ask(name, 0, NULL, user, false);
}

bool program_run(const char *name, size_t count, char *const arguments[], u32 user, cap_id *cap){
	if(!ask(name, count, arguments, user, cap != NULL)){
		return false;
	}
	loader_start ls;
	cap_id from = loader_cap, got = { 0 };
	size_t size;
	while((size = ipc_recv(&from, &ls, sizeof(ls), &got, 1, true)) == 0){
		yield(); // (NPM's doesn't wait)
	}
	bool ok = size == sizeof(ls) && ls.type == LOADER_START && ls.ok && (cap == NULL || got.id != 0);
	if(cap != NULL){
		*cap = got;
	}
	return ok;
}

bool program_start(const char *name, u32 user){
	return program_run(name, 0, NULL, user, NULL);
}

// A line that's typed, for a program. (A console's keys come one at a time, and aren't printed.) 0:
// there won't be any more, as it was Ctrl-D
static size_t read_line(char *line, size_t max){
	size_t length = 0;
	int c;
	while((c = getchar()) != EOF && !(c == 4 && length == 0)){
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

int program_wait(cap_id cap){
	union {
		program_io io;
		char space[sizeof(program_io) + PROGRAM_IO_MAX];
	} m;
	char line[256];
	size_t length = 0, used = 0; // (of line)
	int status = PROGRAM_CRASHED;
	while(1){
		cap_id from = cap;
		const size_t size = ipc_recv(&from, &m, sizeof(m), NULL, 0, true);
		if(size < sizeof(m.io)){
			break; // (it's gone)
		}
		if(m.io.type == PROGRAM_ENDED){
			status = m.io.status;
			break;
		}
		size_t data = 0;
		if(m.io.type == PROGRAM_WRITE && m.io.length <= size - sizeof(m.io)){
			fwrite(m.io.data, 1, m.io.length, stdout);
			fflush(stdout);
			m.io.length = 0;
		}else if(m.io.type == PROGRAM_READ){
			if(used == length){
				length = read_line(line, sizeof(line));
				used = 0;
			}
			data = (m.io.length < length - used) ? m.io.length : length - used;
			memcpy(m.io.data, line + used, data);
			used += data;
			m.io.length = data;
		}else{
			break;
		}
		m.io.data_length = sizeof(m.io) - sizeof(auth_packet) + data;
		if(!ipc_reply(cap, &m, sizeof(m.io) + data, NULL, 0)){
			// (it's gone, which the next ipc_recv says)
			continue;
		}
	}
	cap_destroy(cap);
	return status;
}
