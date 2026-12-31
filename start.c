//              ---- start.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: LGPL-3.0-only

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>

#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "auth/auth.h"
#include "extra/children.h"
#include "extra/file_hooks.h"
#include "extra/program_io.h"
#include "extra/stdio_hooks.h"
#include "loader/start.h"

#include "internal.h"

static cap_id loader_cap = { CAP_ALL };

cap_id program_loader(void){
	return loader_cap;
}

static size_t text_length(size_t count, const char *const text[]){
	size_t length = 0;
	for(size_t i = 0; i < count; i++){
		length += strlen(text[i]) + 1;
	}
	return length;
}

static char *add_text(char *to, size_t count, const char *const text[]){
	for(size_t i = 0; i < count; i++){
		to = stpcpy(to, text[i]) + 1;
	}
	return to;
}

// Send all of the text but the last part, which goes with LOADER_START. Returns how much that was, or 0 if
// it went wrong
static size_t send_more(const char *text, size_t length){
	loader_more *lm = calloc(1, sizeof(loader_more) + LOADER_TEXT_MAX);
	size_t sent = 0;
	bool ok = (lm != NULL);
	while(ok && length - sent > LOADER_TEXT_MAX){
		cap_id from = loader_cap;
		lm->type = LOADER_MORE;
		lm->data_length = sizeof(loader_more) - sizeof(auth_packet) + LOADER_TEXT_MAX;
		memcpy(lm->text, text + sent, LOADER_TEXT_MAX);
		ok = ipc_reply(loader_cap, lm, sizeof(loader_more) + LOADER_TEXT_MAX, NULL, 0)
			&& ipc_recv(&from, lm, sizeof(loader_more), NULL, 0, true) == sizeof(loader_more) && lm->type == LOADER_MORE && lm->ok;
		sent += LOADER_TEXT_MAX;
	}
	free(lm);
	return ok ? sent : 0;
}

// 0, or why it can't be asked. wait: this can wait for loader's answers to LOADER_MORE
static int ask(const program_details *d, bool connect, bool wait){
	char directory[FILE_PATH_MAX];
	const char *others[] = { (d->directory != NULL) ? d->directory : getcwd(directory, sizeof(directory)), d->files };
	// (C has no way to say this without a cast, as main's can be changed)
	const char *const *arguments = (const char *const *)d->arguments, *const *environment = (const char *const *)d->environment;
	size_t variables = 0;
	while(d->environment != NULL && d->environment[variables] != NULL){
		variables++;
	}
	const size_t length = text_length(d->count, arguments) + text_length(variables, environment) + text_length(2, others);
	if(length > (wait ? LOADER_TEXT_ALL : LOADER_TEXT_MAX)){
		return E2BIG;
	}
	loader_start *ls = calloc(1, sizeof(loader_start) + length);
	if(ls == NULL){
		return ENOMEM;
	}
	if(strlen(d->name) >= sizeof(ls->name)){
		free(ls);
		return ENAMETOOLONG;
	}
	ls->type = LOADER_START;
	ls->user = d->user;
	ls->host = d->host;
	ls->connect = connect && !d->apart;
	ls->process = connect && d->apart;
	ls->replaces = d->replaces;
	ls->pid = d->replaces ? getpid() : 0;
	strcpy(ls->name, d->name);
	ls->count = d->count;
	ls->variables = variables;
	add_text(add_text(add_text(ls->text, d->count, arguments), variables, environment), 2, others);
	if(loader_cap.id == CAP_ALL){
		loader_cap = auth_get_service("loader");
	}
	bool ok = loader_cap.id != CAP_ALL;
	size_t sent = 0;
	if(ok && length > LOADER_TEXT_MAX){
		sent = send_more(ls->text, length);
		ok = (sent != 0);
		memmove(ls->text, ls->text + sent, length - sent);
	}
	ls->length = length - sent;
	ls->data_length = sizeof(loader_start) - sizeof(auth_packet) + ls->length;
	ok = ok && ipc_reply(loader_cap, ls, sizeof(loader_start) + ls->length, NULL, 0);
	free(ls);
	return ok ? 0 : EIO;
}

u32 program_restart(const char *name){
	loader_restart lr = { .type = LOADER_RESTART, .data_length = sizeof(lr) - sizeof(auth_packet) };
	const cap_id cap = auth_get_service("loader");
	cap_id from = cap;
	if(cap.id == CAP_ALL || strlen(name) >= sizeof(lr.name)){
		return loader_restart_none;
	}
	strcpy(lr.name, name);
	const bool ok = ipc_reply(cap, &lr, sizeof(lr), NULL, 0) && ipc_recv(&from, &lr, sizeof(lr), NULL, 0, true) == sizeof(lr);
	cap_destroy(cap); // (it's not worth keeping for this)
	return ok ? lr.answer : loader_restart_none;
}

bool program_ask(const char *name, u32 user){
	return ask(&(program_details){ .name = name, .user = user, .environment = environ, .files = "" }, false, false) == 0;
}

// ---- Scripts ----

struct script {
	char line[256]; // its first one (what fits)
	char path[FILE_PATH_MAX], runs_it[FILE_PATH_MAX];
	char **arguments;
};

// What runs a script is on its first line, after #!, and can have one argument: then the script's own path and
// arguments are after that. Change d to that, if it's one. Returns 0 or one of errno's
static int find_script(struct script *s, program_details *d){
	const int fd = open(d->name, O_RDONLY);
	s->arguments = NULL;
	if(fd < 0){ // (loader can say why)
		return 0;
	}
	const ssize_t got = read(fd, s->line, sizeof(s->line) - 1);
	close(fd);
	if(got < 3 || s->line[0] != '#' || s->line[1] != '!'){
		return 0;
	}
	s->line[got] = '\0';
	s->line[strcspn(s->line, "\r\n")] = '\0';
	char *name = s->line + 2 + strspn(s->line + 2, " \t"), *end = name + strcspn(name, " \t");
	char *argument = end + strspn(end, " \t");
	*end = '\0';
	for(char *last = argument + strlen(argument); last > argument && (last[-1] == ' ' || last[-1] == '\t');){
		*--last = '\0';
	}
	// (they say where it is on another system, such as /bin/sh. Here it's in PATH)
	const char *last = strrchr(name, '/');
	if(__libc_full_path(name, s->runs_it) != 0 || access(s->runs_it, F_OK) != 0){
		if(!find_program("/", (last != NULL) ? last + 1 : name, s->runs_it)){
			return ENOENT;
		}
	}
	s->arguments = calloc(d->count + 3, sizeof(*s->arguments));
	if(s->arguments == NULL){
		return ENOMEM;
	}
	size_t count = 0;
	s->arguments[count++] = name;
	if(*argument != '\0'){
		s->arguments[count++] = argument;
	}
	s->arguments[count++] = strcpy(s->path, d->name);
	for(size_t i = 1; i < d->count; i++){
		s->arguments[count++] = d->arguments[i];
	}
	d->name = s->runs_it;
	d->arguments = s->arguments;
	d->count = count;
	return 0;
}

// (loader isn't in the same directory, so it needs the whole path. A name without a / could be one that it has)
bool program_run_with(const program_details *asked, program *p){
	struct script script = { .arguments = NULL };
	int why = 0;
	char path[FILE_PATH_MAX];
	program_details with_path = *asked;
	const program_details *d = &with_path;
	if(strchr(asked->name, '/') != NULL){
		if(__libc_full_path(asked->name, path) != 0){
			errno = ENAMETOOLONG;
			return false;
		}
		with_path.name = path;
		why = find_script(&script, &with_path);
	}
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER; // (so that each gets its own answer)
	pthread_mutex_lock(&lock);
	if(why == 0){
		why = ask(d, p != NULL, true);
	}
	free(script.arguments);
	if(why != 0){
		pthread_mutex_unlock(&lock);
		errno = why;
		return false;
	}
	loader_start ls;
	cap_id from = loader_cap, got[3] = { { 0 }, { 0 }, { 0 } };
	const size_t size = ipc_recv(&from, &ls, sizeof(ls), got, 3, true);
	pthread_mutex_unlock(&lock);
	bool ok = size == sizeof(ls) && ls.type == LOADER_START && ls.ok && (p == NULL || got[0].id != 0);
	if(ok && p != NULL){
		*p = asked->apart ? (program){ .process = got[0], .pid = ls.pid }
			: (program){ .connection = got[0], .signals = got[1], .process = got[2], .pid = ls.pid };
	}
	if(!ok){
		errno = ENOENT; // (or it isn't a program. loader prints what)
	}
	return ok;
}

bool program_run_on(u32 host, const char *name, size_t count, char *const arguments[], u32 user, program *p){
	return program_run_with(&(program_details){ name, host, user, count, arguments, environ, "", NULL, false, false }, p);
}

bool program_run(const char *name, size_t count, char *const arguments[], u32 user, program *p){
	return program_run_on(0, name, count, arguments, user, p);
}

bool program_find(const char *name, char path[PROGRAM_PATH_MAX]){
	char whole[FILE_PATH_MAX];
	if(strchr(name, '/') != NULL || !find_program("/", name, whole) || strlen(whole) >= PROGRAM_PATH_MAX){
		return false;
	}
	strcpy(path, whole);
	return true;
}

bool program_start(const char *name, u32 user){
	return program_run(name, 0, NULL, user, NULL);
}

// What's typed while a program runs. One thread reads it all, as Ctrl-C can come at any time, and
// the program gets it when it asks
struct typed {
	pthread_mutex_t lock; // (for the rest)
	program *program;
	bool ended; // it was process_destroy
	char chars[256];
	size_t length;
	int stopped; // how many times it was Ctrl-C
	int seen; // (next_char's) how many of those it knows of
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
			t->length = 0; // (it was for the program)
			// (the second time it hasn't got a choice)
			if(t->stopped++ > 0 || !__program_signal(t->program, SIGINT)){
				process_destroy(t->program->process);
				t->ended = true;
			}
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
		if(t->length > 0){
			c = (unsigned char)t->chars[0];
			memmove(t->chars, t->chars + 1, --t->length);
		}
		const int stopped = t->stopped;
		pthread_mutex_unlock(&t->lock);
		// (what was being typed is gone. If it does something about SIGINT it can ask for another line)
		if(c != EOF || stopped != t->seen){
			t->seen = stopped;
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

// Another process has taken its place
static void replaced(program *p, struct typed *t, cap_id process){
	if(t != NULL){
		pthread_mutex_lock(&t->lock);
	}
	const cap_id old = p->process;
	p->process = process;
	if(t != NULL){
		if(t->ended){ // (it was already on its way)
			process_destroy(process);
		}
		pthread_mutex_unlock(&t->lock);
	}
	if(old.id != 0){
		cap_destroy(old);
	}
}

// Do what it asks until it's over. Returns its status
static int talk(program *p, struct typed *t){
	const cap_id cap = p->connection;
	union {
		program_io io;
		char space[sizeof(program_io) + PROGRAM_IO_MAX];
	} m;
	char line[256];
	size_t length = 0, used = 0; // (of line)
	while(1){
		cap_id from = cap, with = { 0 };
		const size_t size = ipc_recv(&from, &m, sizeof(m), &with, 1, true);
		if(size < sizeof(m.io)){
			return PROGRAM_CRASHED; // (it's gone)
		}
		if(m.io.type == PROGRAM_ENDED){
			return (m.io.length == 0) ? m.io.status : (m.io.length == SIGINT && t != NULL && t->stopped > 0) ? PROGRAM_STOPPED : PROGRAM_SIGNALLED((int)m.io.length);
		}
		size_t data = 0;
		int status = 0;
		if(m.io.type == PROGRAM_REPLACED && with.id != 0){
			replaced(p, t, with);
		}else if(with.id != 0){
			cap_destroy(with); // (nothing else has one)
		}
		if(m.io.type == PROGRAM_WRITE && m.io.length <= size - sizeof(m.io)){
			fwrite(m.io.data, 1, m.io.length, stdout);
			fflush(stdout);
		}else if(m.io.type == PROGRAM_SEEK || m.io.type == PROGRAM_CLOSE || m.io.type == PROGRAM_REPLACED){
			status = (m.io.type == PROGRAM_SEEK) ? -ESPIPE : 0;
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
		m.io.status = status;
		m.io.data_length = sizeof(m.io) - sizeof(auth_packet) + data;
		// (if it's gone, the next ipc_recv says so)
		ipc_reply(cap, &m, sizeof(m.io) + data, NULL, 0);
	}
}

int program_wait(program *p){
	struct typed t = { .lock = PTHREAD_MUTEX_INITIALIZER, .program = p };
	pthread_t watcher;
	const bool watch = p->process.id != 0 && __libc_try_read(NULL, 0) != -1 && pthread_create(&watcher, NULL, watch_keys, &t) == 0;
	int status = talk(p, watch ? &t : NULL);
	if(watch){
		pthread_mutex_lock(&t.lock);
		t.over = true;
		pthread_mutex_unlock(&t.lock);
		pthread_join(watcher, NULL);
		__libc_unread(t.chars, t.length); // (it's for whatever's next)
		if(t.stopped){
			printf("^C\n");
			status = (status == PROGRAM_CRASHED) ? PROGRAM_STOPPED : status;
		}
	}
	__program_forget(p);
	return status;
}
