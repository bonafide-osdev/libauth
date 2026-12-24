//              ---- shell.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006-2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// system and popen: they ask the program called sh (which is found with PATH) to run a command

#define _GNU_SOURCE // (pipe2)
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include "stdio.h"
#include "stdlib.h"
#include "string.h"

static int start(pid_t *pid, const char *command, const posix_spawn_file_actions_t *actions){
	char sh[] = "sh", option[] = "-c", *copy = strdup(command);
	char *const argv[] = { sh, option, copy, NULL };
	const int result = (copy != NULL) ? posix_spawnp(pid, sh, actions, NULL, argv, environ) : ENOMEM;
	free(copy);
	return result;
}

static int wait_for(pid_t pid){
	int status;
	return (waitpid(pid, &status, 0) == pid) ? status : -1;
}

int system(const char *command){
	pid_t pid;
	if(command == NULL){ // (is there one ?)
		return start(&pid, "exit 0", NULL) == 0 && wait_for(pid) == 0;
	}
	fflush(stdout); // (or what it says could be before what was printed earlier)
	return (start(&pid, command, NULL) == 0) ? wait_for(pid) : 127 << 8;
}

struct opened {
	struct opened *next;
	FILE *file;
	pid_t pid;
};

static struct opened *all;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER; // (for that list)

FILE *popen(const char *command, const char *mode){
	int ends[2];
	const int ours = (mode[0] == 'w') ? 1 : 0;
	if((mode[0] != 'r' && mode[0] != 'w') || pipe2(ends, O_CLOEXEC) < 0){
		errno = (mode[0] != 'r' && mode[0] != 'w') ? EINVAL : errno;
		return NULL;
	}
	struct opened *o = malloc(sizeof(*o));
	posix_spawn_file_actions_t actions;
	int result = (o != NULL) ? posix_spawn_file_actions_init(&actions) : ENOMEM;
	if(result == 0){
		result = posix_spawn_file_actions_adddup2(&actions, ends[!ours], !ours);
		if(result == 0){
			result = start(&o->pid, command, &actions);
		}
		posix_spawn_file_actions_destroy(&actions);
	}
	close(ends[!ours]);
	if(result == 0){
		o->file = fdopen(ends[ours], (ours == 1) ? "w" : "r");
		if(o->file != NULL){
			pthread_mutex_lock(&lock);
			o->next = all;
			all = o;
			pthread_mutex_unlock(&lock);
			return o->file;
		}
		result = errno;
	}
	close(ends[ours]);
	free(o);
	errno = result;
	return NULL;
}

int pclose(FILE *file){
	pthread_mutex_lock(&lock);
	struct opened **at = &all, *o;
	while(*at != NULL && (*at)->file != file){
		at = &(*at)->next;
	}
	o = *at;
	if(o != NULL){
		*at = o->next;
	}
	pthread_mutex_unlock(&lock);
	if(o == NULL){
		errno = ECHILD;
		return -1;
	}
	const pid_t pid = o->pid;
	free(o);
	fclose(file);
	return wait_for(pid);
}
