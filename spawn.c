//              ---- spawn.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006-2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// posix_spawn. loader starts the program, and then libc does what it asks (reading and writing the files that this
// program gave it) until it ends, for waitpid: see extra/children.h

#define _GNU_SOURCE // (strchrnul)
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <sys/stat.h>
#include <unistd.h>

#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "sys/os.h"
#include "extra/child_files.h"
#include "extra/children.h"
#include "extra/file_hooks.h"
#include "extra/program_io.h"

#include "internal.h"

#define PROGRAMS "/bfos/progs:/tools/bin" // where they are if there's no PATH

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

static int run(const void *with, program *p){
	return program_run_with(with, p) ? 0 : errno;
}

// (path is a whole one)
static int spawn(pid_t *pid, const char *path, const char *directory, child_files *files, char *const argv[], char *const envp[]){
	char types[FILES_MAX + 1];
	int number;
	program_details d = { .name = path, .arguments = argv, .environment = envp, .files = types, .directory = directory };
	while(argv[d.count] != NULL){
		d.count++;
	}
	__child_files_ready(files, types);
	const int result = __child_start(files, run, &d, &number);
	if(result == 0 && pid != NULL){
		*pid = number;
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
	if(!__program_can_be_replaced()){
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
	__program_forget(&p);
	return -1;
}
