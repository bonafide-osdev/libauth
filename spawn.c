//              ---- spawn.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006-2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// posix_spawn and waitpid. loader starts the program, and then a thread here does what it asks (reading
// and writing the files that this program gave it) until it ends

#define _GNU_SOURCE // (strchrnul)
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "auth/auth.h"
#include "extra/child_files.h"
#include "extra/file_hooks.h"
#include "extra/program_io.h"

#include "internal.h"

#define PROGRAMS "/bfos/progs:/tools/bin" // where they are if there's no PATH
#define STACK 0x10000

struct child {
	struct child *next;
	program program;
	child_files *files;
	bool ended;
	bool killed; // SIGKILL was sent
	int status; // (waitpid's)
};

static struct child *children;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER; // (for that list, and what's in it)
static pthread_cond_t ended = PTHREAD_COND_INITIALIZER; // one of them has

// ---- What they ask for ----

// Do one thing for a child, and send the answer. m has room for PROGRAM_IO_MAX of data
static void serve(struct child *c, program_io *m, size_t size){
	size_t data = 0;
	int got = -EINVAL;
	program_seek s;
	if(m->type == PROGRAM_REPLACED){
		got = 0; // (look_after has done it)
	}else if(m->type == PROGRAM_WRITE && m->length <= size - sizeof(*m)){
		got = __child_files_write(c->files, m->status, m->data, m->length);
	}else if(m->type == PROGRAM_READ){
		got = __child_files_read(c->files, m->status, m->data, (m->length < PROGRAM_IO_MAX) ? m->length : PROGRAM_IO_MAX);
		data = (got > 0) ? got : 0;
	}else if(m->type == PROGRAM_SEEK && size == sizeof(*m) + sizeof(s)){
		memcpy(&s, m->data, sizeof(s));
		s.at = __child_files_seek(c->files, m->status, s.at, s.whence);
		got = (s.at < 0) ? (int)s.at : (int)sizeof(s);
		data = sizeof(s);
		memcpy(m->data, &s, sizeof(s));
	}else if(m->type == PROGRAM_CLOSE){
		got = __child_files_close(c->files, m->status);
	}
	m->status = (got < 0) ? got : 0;
	m->length = (got < 0) ? 0 : got;
	m->data_length = sizeof(*m) - sizeof(auth_packet) + data;
	ipc_reply(c->program.connection, m, sizeof(*m) + data, NULL, 0); // (if it's gone, ipc_recv says so)
}

// Another process has taken its place
static void replaced(struct child *c, cap_id process){
	pthread_mutex_lock(&lock);
	const cap_id old = c->program.process;
	c->program.process = process;
	if(c->killed){ // (it was already on its way)
		process_destroy(process);
	}
	pthread_mutex_unlock(&lock);
	cap_destroy(old);
}

static void *look_after(void *param){
	struct child *c = param;
	union {
		program_io io;
		char space[sizeof(program_io) + PROGRAM_IO_MAX];
	} m;
	int status = -1; // (it hasn't said)
	while(status == -1){
		cap_id from = c->program.connection, with = { 0 };
		const size_t size = ipc_recv(&from, &m, sizeof(m), &with, 1, true);
		if(with.id != 0 && size >= sizeof(m.io) && m.io.type == PROGRAM_REPLACED){
			replaced(c, with);
		}else if(with.id != 0){
			cap_destroy(with); // (nothing else has one)
		}
		if(size < sizeof(m.io)){
			break;
		}
		if(m.io.type == PROGRAM_ENDED){
			status = (m.io.length != 0) ? (int)(m.io.length & 0x7f) : (m.io.status & 0xff) << 8;
		}else{
			serve(c, &m.io, size);
		}
	}
	__child_files_free(c->files); // (whatever reads the other end of a pipe finds out)
	c->files = NULL;
	// Its process's cap says when all of it has gone
	cap_id process = c->program.process;
	ipc_recv(&process, &m, sizeof(m), NULL, 0, true);
	pthread_mutex_lock(&lock);
	c->status = (status != -1) ? status : c->killed ? SIGKILL : SIGSEGV;
	c->ended = true;
	pthread_cond_broadcast(&ended);
	pthread_mutex_unlock(&lock);
	__signal_arrived(SIGCHLD);
	return NULL;
}

// ---- Signals ----

// pid is one of them, or 0 for them all
static int kill_child(int pid, int signal){
	int result = -ESRCH;
	pthread_mutex_lock(&lock);
	for(struct child *c = children; c != NULL; c = c->next){
		if(pid != 0 && (int)c->program.pid != pid){
			continue;
		}
		result = 0;
		if(c->ended || signal == 0){
			continue;
		}
		if(signal == SIGKILL){
			c->killed = true;
			process_destroy(c->program.process);
		}else{
			send_signal(&c->program, signal);
		}
	}
	pthread_mutex_unlock(&lock);
	return result;
}

// ---- What to change for a program ----

struct action {
	enum { OPEN, DUP2, CLOSE, DIRECTORY } type;
	int fd, to; // (to: open's flags, or dup2's)
	char *path;
};

struct __posix_spawn_file_actions {
	size_t count;
	struct action *actions;
};

struct __posix_spawnattr {
	short flags;
	pid_t group;
	sigset_t defaults, mask;
};

int posix_spawn_file_actions_init(posix_spawn_file_actions_t *a){
	*a = calloc(1, sizeof(**a));
	return (*a == NULL) ? ENOMEM : 0;
}

int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *a){
	for(size_t i = 0; i < (*a)->count; i++){
		free((*a)->actions[i].path);
	}
	free((*a)->actions);
	free(*a);
	*a = NULL;
	return 0;
}

static int add_action(posix_spawn_file_actions_t *a, struct action new, const char *path){
	if(path != NULL && (new.path = strdup(path)) == NULL){
		return ENOMEM;
	}
	struct action *more = realloc((*a)->actions, sizeof(new) * ((*a)->count + 1));
	if(more == NULL){
		free(new.path);
		return ENOMEM;
	}
	(*a)->actions = more;
	more[(*a)->count++] = new;
	return 0;
}

int posix_spawn_file_actions_addopen(posix_spawn_file_actions_t *restrict a, int fd, const char *restrict path, int flags, mode_t mode){
	(void)mode; // (files don't have them)
	return (fd < 0) ? EBADF : add_action(a, (struct action){ OPEN, fd, flags, NULL }, path);
}

int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *a, int fd, int to){
	return (fd < 0 || to < 0) ? EBADF : add_action(a, (struct action){ DUP2, fd, to, NULL }, NULL);
}

int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *a, int fd){
	return (fd < 0) ? EBADF : add_action(a, (struct action){ CLOSE, fd, 0, NULL }, NULL);
}

int posix_spawn_file_actions_addchdir_np(posix_spawn_file_actions_t *restrict a, const char *restrict path){
	return add_action(a, (struct action){ DIRECTORY, 0, 0, NULL }, path);
}

// Do them. directory is where the program will be: the paths after that are from there
static int do_actions(const struct __posix_spawn_file_actions *a, child_files *files, char directory[FILE_PATH_MAX]){
	for(size_t i = 0; a != NULL && i < a->count; i++){
		const struct action *now = &a->actions[i];
		char path[FILE_PATH_MAX];
		int got = (now->path != NULL) ? __libc_full_path_from(directory, now->path, path) : 0;
		if(got == 0 && now->type == OPEN){
			got = __child_files_open(files, now->fd, path, now->to & ~O_CLOEXEC);
		}else if(got == 0 && now->type == DUP2){
			got = __child_files_dup2(files, now->fd, now->to);
		}else if(now->type == CLOSE){
			__child_files_close(files, now->fd); // (it doesn't matter if it wasn't open)
		}else if(got == 0){
			struct stat s;
			got = (stat(path, &s) != 0) ? -errno : S_ISDIR(s.st_mode) ? 0 : -ENOTDIR;
			strcpy(directory, path);
		}
		if(got < 0){
			return -got;
		}
	}
	return 0;
}

int posix_spawnattr_init(posix_spawnattr_t *a){
	*a = calloc(1, sizeof(**a));
	return (*a == NULL) ? ENOMEM : 0;
}

int posix_spawnattr_destroy(posix_spawnattr_t *a){
	free(*a);
	*a = NULL;
	return 0;
}

// (these are kept, but they change nothing: a program always starts with nothing blocked or ignored,
// and there are no groups)
int posix_spawnattr_setflags(posix_spawnattr_t *a, short flags){
	(*a)->flags = flags;
	return 0;
}

int posix_spawnattr_getflags(const posix_spawnattr_t *restrict a, short *restrict flags){
	*flags = (*a)->flags;
	return 0;
}

int posix_spawnattr_setpgroup(posix_spawnattr_t *a, pid_t group){
	(*a)->group = group;
	return 0;
}

int posix_spawnattr_getpgroup(const posix_spawnattr_t *restrict a, pid_t *restrict group){
	*group = (*a)->group;
	return 0;
}

int posix_spawnattr_setsigdefault(posix_spawnattr_t *restrict a, const sigset_t *restrict set){
	(*a)->defaults = *set;
	return 0;
}

int posix_spawnattr_getsigdefault(const posix_spawnattr_t *restrict a, sigset_t *restrict set){
	*set = (*a)->defaults;
	return 0;
}

int posix_spawnattr_setsigmask(posix_spawnattr_t *restrict a, const sigset_t *restrict set){
	(*a)->mask = *set;
	return 0;
}

int posix_spawnattr_getsigmask(const posix_spawnattr_t *restrict a, sigset_t *restrict set){
	*set = (*a)->mask;
	return 0;
}

// ---- Starting one ----

// (path is a whole one)
static int spawn(pid_t *pid, const char *path, const char *directory, child_files *files, char *const argv[], char *const envp[]){
	char types[FILES_MAX + 1];
	struct child *c = calloc(1, sizeof(*c));
	if(c == NULL){
		return ENOMEM;
	}
	program_details d = { .name = path, .arguments = argv, .environment = envp, .files = types, .directory = directory };
	while(argv[d.count] != NULL){
		d.count++;
	}
	__child_files_ready(files, types);
	c->files = files;
	// (nothing can look for it, or be told that it's ended, until it's in the list)
	pthread_mutex_lock(&lock);
	int result = program_run_with(&d, &c->program) ? 0 : errno;
	pthread_t thread;
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, STACK);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	if(result == 0 && pthread_create(&thread, &attr, look_after, c) != 0){
		process_destroy(c->program.process);
		forget_program(&c->program);
		result = EAGAIN;
	}
	if(result == 0){
		__libc_set_kill(kill_child);
		c->next = children;
		children = c;
		if(pid != NULL){
			*pid = c->program.pid;
		}
	}
	pthread_mutex_unlock(&lock);
	if(result != 0){
		free(c);
	}
	return result;
}

// (ours end in .bin, which doesn't have to be there)
bool find_program(const char *directory, const char *name, char path[FILE_PATH_MAX]){
	const char *where = getenv("PATH");
	for(const char *next = (where != NULL) ? where : PROGRAMS; next != NULL;){
		const char *end = strchrnul(next, ':');
		for(int i = 0; i < 2; i++){
			char whole[FILE_PATH_MAX];
			struct stat s;
			const int length = snprintf(whole, sizeof(whole), "%.*s/%s%s", (int)(end - next), next, name, i ? ".bin" : "");
			if(length < (int)sizeof(whole) && __libc_full_path_from(directory, whole, path) == 0
			   && stat(path, &s) == 0 && S_ISREG(s.st_mode)){
				return true;
			}
		}
		next = (*end == ':') ? end + 1 : NULL;
	}
	return false;
}

// Where is it, from this directory ? search: it's looked for in PATH, if there's no / in its name. Returns 0 or one of
// errno's
static int locate(const char *directory, const char *name, bool search, char path[FILE_PATH_MAX]){
	if(search && strchr(name, '/') == NULL){
		return find_program(directory, name, path) ? 0 : ENOENT;
	}
	int result = -__libc_full_path_from(directory, name, path);
	// (where they are on another system, such as /bin/sh. Here it's in PATH: see find_script)
	if(result == 0 && (strncmp(path, "/bin/", 5) == 0 || strncmp(path, "/usr/bin/", 9) == 0) && access(path, F_OK) != 0){
		char last[FILE_PATH_MAX]; // (path is changed while it's looked for)
		strcpy(last, strrchr(path, '/') + 1);
		result = find_program(directory, last, path) ? 0 : ENOENT;
	}
	return result;
}

static int spawn_from(pid_t *pid, const char *name, bool search, const posix_spawn_file_actions_t *actions, char *const argv[], char *const envp[]){
	char directory[FILE_PATH_MAX], path[FILE_PATH_MAX];
	child_files *files = __child_files_copy();
	if(files == NULL){
		return ENOMEM;
	}
	getcwd(directory, sizeof(directory));
	int result = do_actions((actions != NULL) ? *actions : NULL, files, directory);
	if(result == 0){
		result = locate(directory, name, search, path);
	}
	if(result == 0){
		result = spawn(pid, path, directory, files, argv, envp);
	}
	if(result != 0){
		__child_files_free(files);
	}
	return result;
}

int posix_spawn(pid_t *restrict pid, const char *restrict path, const posix_spawn_file_actions_t *actions, const posix_spawnattr_t *restrict attr,
	char *const argv[], char *const envp[]){
	(void)attr;
	return spawn_from(pid, path, false, actions, argv, (envp != NULL) ? envp : environ);
}

int posix_spawnp(pid_t *restrict pid, const char *restrict name, const posix_spawn_file_actions_t *actions, const posix_spawnattr_t *restrict attr,
	char *const argv[], char *const envp[]){
	(void)attr;
	return spawn_from(pid, name, true, actions, argv, (envp != NULL) ? envp : environ);
}

// ---- exec ----

int replace_this(const char *name, bool search, char *const argv[], char *const envp[]){
	char directory[FILE_PATH_MAX], path[FILE_PATH_MAX];
	bool any = false; // (they're this process's: they'd end with it)
	pthread_mutex_lock(&lock);
	for(const struct child *c = children; c != NULL; c = c->next){
		any |= !c->ended;
	}
	pthread_mutex_unlock(&lock);
	if(any || !__program_can_be_replaced()){
		return -1;
	}
	getcwd(directory, sizeof(directory));
	const int result = locate(directory, name, search, path);
	if(result != 0){
		return result;
	}
	program p;
	program_details d = { .name = path, .arguments = argv, .environment = envp, .files = "", .directory = directory, .replaces = true };
	while(argv[d.count] != NULL){
		d.count++;
	}
	if(!program_run_with(&d, &p)){
		return errno;
	}
	__program_replace(p.connection, p.process);
	process_destroy(p.process); // (it's still waiting)
	forget_program(&p);
	return -1;
}

// ---- Waiting for one ----

#define FIRST_PRETEND 0x40000000 // (loader's start from 1)

pid_t add_ended_child(int status){
	static int count = 0;
	struct child *c = calloc(1, sizeof(*c));
	if(c == NULL){
		return -1;
	}
	c->ended = true;
	c->status = status;
	pthread_mutex_lock(&lock);
	const pid_t pid = FIRST_PRETEND + count++;
	c->program.pid = pid;
	c->next = children;
	children = c;
	pthread_mutex_unlock(&lock);
	return pid;
}

pid_t waitpid(pid_t pid, int *status, int options){
	pthread_mutex_lock(&lock);
	while(1){
		bool any = false;
		for(struct child **at = &children; *at != NULL; at = &(*at)->next){
			struct child *c = *at;
			if(pid > 0 && (pid_t)c->program.pid != pid){
				continue;
			}
			any = true;
			if(c->ended){
				*at = c->next;
				pthread_mutex_unlock(&lock);
				const pid_t was = c->program.pid;
				if(status != NULL){
					*status = c->status;
				}
				if(c->program.connection.id != 0){ // (vfork's can be pretend ones)
					forget_program(&c->program);
				}
				free(c);
				return was;
			}
		}
		if(!any || (options & WNOHANG)){
			pthread_mutex_unlock(&lock);
			if(!any){
				errno = ECHILD;
			}
			return any ? 0 : -1;
		}
		pthread_cond_wait(&ended, &lock);
	}
}

pid_t wait(int *status){
	return waitpid(-1, status, 0);
}
