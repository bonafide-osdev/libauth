//              ---- vfork.c ----
// this source code (making up part of the library for the AUTH engine)
// is copyright 2006-2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// vfork and the exec functions. There's no fork, but vfork's child only gets ready to run another program (it
// moves files, or goes to another directory) and then does that, or ends. So it doesn't need to be a process:
// vfork returns 0 in this one, and exec starts the program with posix_spawn, puts back what the child changed,
// and returns from vfork again. In any other program, exec has another process take this one's place

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <sys/wait.h>
#include <unistd.h>

#include "stdlib.h"
#include "sys/os.h"
#include "extra/child_files.h"
#include "extra/children.h"
#include "extra/file_hooks.h"

#include "internal.h"

#define DEEPEST 8 // (a child can use vfork too)

// What was there before, to go back to
struct parent {
	void *registers[8]; // (the code below knows how it's laid out, and that it's first)
	child_files *files;
	char directory[FILE_PATH_MAX];
	sigset_t blocked;
	struct sigaction actions[NSIG];
};

static struct parent *parents[DEEPEST];
static int depth; // how many there are: 0 isn't in a child
static pthread_t who; // the thread that's in it

void *__vfork_start(void) __attribute__((visibility("hidden")));
void __vfork_again(struct parent *p, pid_t pid) __attribute__((visibility("hidden"), noreturn));

// (vfork keeps what a function has to leave as it was, and where it was called from)
#ifdef __x86_64__
__asm__(
	".text\n.globl vfork\n.type vfork, @function\nvfork:\n"
	"	sub $8, %rsp\n"
	"	call __vfork_start\n"
	"	add $8, %rsp\n"
	"	test %rax, %rax\n"
	"	jz 1f\n"
	"	mov (%rsp), %rcx\n"
	"	mov %rcx, (%rax)\n"
	"	lea 8(%rsp), %rcx\n"
	"	mov %rcx, 8(%rax)\n"
	"	mov %rbx, 16(%rax)\n"
	"	mov %rbp, 24(%rax)\n"
	"	mov %r12, 32(%rax)\n"
	"	mov %r13, 40(%rax)\n"
	"	mov %r14, 48(%rax)\n"
	"	mov %r15, 56(%rax)\n"
	"	xor %eax, %eax\n"
	"	ret\n"
	"1:	mov $-1, %eax\n"
	"	ret\n"
	".size vfork, . - vfork\n"
	".globl __vfork_again\n.hidden __vfork_again\n__vfork_again:\n"
	"	mov %esi, %eax\n"
	"	mov 8(%rdi), %rsp\n"
	"	mov 16(%rdi), %rbx\n"
	"	mov 24(%rdi), %rbp\n"
	"	mov 32(%rdi), %r12\n"
	"	mov 40(%rdi), %r13\n"
	"	mov 48(%rdi), %r14\n"
	"	mov 56(%rdi), %r15\n"
	"	jmp *(%rdi)\n");
#else
__asm__(
	".text\n.globl vfork\n.type vfork, @function\nvfork:\n"
	"	sub $12, %esp\n"
	"	call __vfork_start\n"
	"	add $12, %esp\n"
	"	test %eax, %eax\n"
	"	jz 1f\n"
	"	mov (%esp), %ecx\n"
	"	mov %ecx, (%eax)\n"
	"	lea 4(%esp), %ecx\n"
	"	mov %ecx, 4(%eax)\n"
	"	mov %ebx, 8(%eax)\n"
	"	mov %ebp, 12(%eax)\n"
	"	mov %esi, 16(%eax)\n"
	"	mov %edi, 20(%eax)\n"
	"	xor %eax, %eax\n"
	"	ret\n"
	"1:	mov $-1, %eax\n"
	"	ret\n"
	".size vfork, . - vfork\n"
	".globl __vfork_again\n.hidden __vfork_again\n__vfork_again:\n"
	"	mov 4(%esp), %edx\n"
	"	mov 8(%esp), %eax\n"
	"	mov 4(%edx), %esp\n"
	"	mov 8(%edx), %ebx\n"
	"	mov 12(%edx), %ebp\n"
	"	mov 16(%edx), %esi\n"
	"	mov 20(%edx), %edi\n"
	"	jmp *(%edx)\n");
#endif

static bool in_child(void){
	return depth > 0 && pthread_equal(who, pthread_self());
}

// The child's done: be the parent again, which gets this from vfork
static __attribute__((noreturn)) void back_to_parent(pid_t pid){
	struct parent *p = parents[--depth];
	__child_files_use(p->files);
	p->files = NULL;
	chdir(p->directory);
	for(int i = 1; i < NSIG; i++){
		sigaction(i, &p->actions[i], NULL); // (it's an error for SIGKILL, which can't have changed)
	}
	sigprocmask(SIG_SETMASK, &p->blocked, NULL);
	__vfork_again(p, pid);
}

// _exit calls this first
static void child_exit(int status){
	if(in_child()){
		const pid_t pid = __child_pretend((status & 0xff) << 8);
		if(pid > 0){ // (or there's no memory, and all that can be done is to end)
			back_to_parent(pid);
		}
	}
}

// (NULL: it can't be done, and errno says why)
void *__vfork_start(void){
	if((depth > 0 && !in_child()) || depth == DEEPEST){ // (another thread is in one)
		errno = EAGAIN;
		return NULL;
	}
	if(parents[depth] == NULL){
		parents[depth] = calloc(1, sizeof(struct parent)); // (it's kept for the next time)
	}
	struct parent *p = parents[depth];
	if(p == NULL || (p->files = __child_files_copy()) == NULL){
		errno = ENOMEM;
		return NULL;
	}
	getcwd(p->directory, sizeof(p->directory));
	for(int i = 1; i < NSIG; i++){
		sigaction(i, NULL, &p->actions[i]);
	}
	sigprocmask(SIG_BLOCK, NULL, &p->blocked);
	__libc_set_exit(child_exit);
	who = pthread_self();
	depth++;
	return p;
}

// ---- exec ----

static pid_t instead; // what's running in our place

static void pass_on(int signal){
	if(signal != SIGINT && signal != SIGQUIT){ // (libc has already: they're for all that we started)
		kill(instead, signal);
	}
}

// This one has something that the program can't be given (see replace_this), so this waits for it, and then ends as it
// did
static __attribute__((noreturn)) void wait_instead(pid_t pid){
	static const int passed_on[] = { SIGINT, SIGQUIT, SIGTERM, SIGHUP, SIGUSR1, SIGUSR2, SIGALRM };
	int status = 0;
	instead = pid;
	for(size_t i = 0; i < sizeof(passed_on) / sizeof(*passed_on); i++){
		signal(passed_on[i], pass_on);
	}
	__child_files_use(NULL); // (it has its own. The other end of a pipe would never see ours close)
	while(waitpid(pid, &status, 0) != pid) ;
	if(WIFSIGNALED(status)){
		signal(WTERMSIG(status), SIG_DFL);
		raise(WTERMSIG(status));
	}
	_exit(WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status));
}

static int run(const char *name, bool search, char *const argv[], char *const envp[]){
	pid_t pid;
	const int why = in_child() ? -1 : replace_this(name, search, argv, envp);
	if(why != -1){
		errno = why;
		return -1;
	}
	const int result = search ? posix_spawnp(&pid, name, NULL, NULL, argv, envp) : posix_spawn(&pid, name, NULL, NULL, argv, envp);
	if(result != 0){
		errno = result;
		return -1;
	}
	if(in_child()){
		back_to_parent(pid);
	}
	wait_instead(pid);
}

int execve(const char *path, char *const argv[], char *const envp[]){
	return run(path, false, argv, envp);
}

int execv(const char *path, char *const argv[]){
	return run(path, false, argv, environ);
}

int execvp(const char *name, char *const argv[]){
	return run(name, true, argv, environ);
}

int execvpe(const char *name, char *const argv[], char *const envp[]){
	return run(name, true, argv, envp);
}

#define ARGUMENTS 256 // (more than anything passes like this)

// The arguments of execl and the others, as an array
static bool collect(char *argv[ARGUMENTS], const char *first, va_list *list){
	argv[0] = (char *)(size_t)first;
	for(int i = 0; argv[i] != NULL; i++){
		if(i + 1 == ARGUMENTS){
			errno = E2BIG;
			return false;
		}
		argv[i + 1] = va_arg(*list, char *);
	}
	return true;
}

int execl(const char *path, const char *first, ...){
	char *argv[ARGUMENTS];
	va_list list;
	va_start(list, first);
	const bool ok = collect(argv, first, &list);
	va_end(list);
	return ok ? run(path, false, argv, environ) : -1;
}

int execlp(const char *name, const char *first, ...){
	char *argv[ARGUMENTS];
	va_list list;
	va_start(list, first);
	const bool ok = collect(argv, first, &list);
	va_end(list);
	return ok ? run(name, true, argv, environ) : -1;
}

int execle(const char *path, const char *first, ...){
	char *argv[ARGUMENTS];
	va_list list;
	va_start(list, first);
	const bool ok = collect(argv, first, &list);
	char *const *envp = ok ? va_arg(list, char *const *) : NULL;
	va_end(list);
	return ok ? run(path, false, argv, envp) : -1;
}
