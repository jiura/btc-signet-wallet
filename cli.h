#ifndef CLI_H
#define CLI_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "types.h"

void runBtcSignetCmd(const char *cmd) {
	// Creating a copy because strTok modifies original
	char *cmdCopy = malloc(strlen(cmd) + 1);  // +1 for \0
	memcpy(cmdCopy, cmd, strlen(cmd) + 1);

	int	  argCount = 2;
	uint8 maxArgs  = 32;
	char *args[maxArgs];

	args[0] = "bitcoin-cli";
	args[1] = "-signet";

	char *token = strtok(cmdCopy, " ");
	while (token != NULL) {
		args[argCount++] = token;
		token			 = strtok(NULL, " ");
	}

	// NULL-terminate args array for execvp,
	// so that it know when to stop
	args[argCount] = NULL;

	execvp(args[0], args);
	perror("execvp failed");

	free(cmdCopy);
}

/*
 * result should have space equal to bufferSize allocated.
 */
void bcli(const char *cmd, char **result, ssize_t bufferSize) {
	// Creating a pipe to capture output
	int pipefd[2];
	if (pipe(pipefd) == -1) {
		perror("pipe");
		exit(EXIT_FAILURE);
	}

	// Fork child process
	pid_t pid = fork();
	if (pid == -1) {
		perror("fork");
		exit(EXIT_FAILURE);
	}

	if (pid == 0) {						 // Child process
		close(pipefd[0]);				 // Close read fd of the pipe, since it won't be used
		dup2(pipefd[1], STDOUT_FILENO);	 // Redirect stdout to pipe
		close(pipefd[1]);				 // Close write fd of the pipe, it won't be used anymore

		// Run cmd
		runBtcSignetCmd(cmd);
		exit(EXIT_SUCCESS);
	} else {			   // Parent process
		close(pipefd[1]);  // Close write fd of the pipe, since it won't be used

		ssize_t total_len = 0;
		int		i		  = 0;
		while (1) {
			ssize_t len = read(pipefd[0], *result + total_len, bufferSize - total_len);
			if (len < 0) {
				perror("read from pipe failed");
				exit(EXIT_FAILURE);
			}

			total_len += len;

			if (len == 0) {
				break;
			}

			// If buffer is full, realloc
			if (total_len >= bufferSize) {
				bufferSize *= 2;
				*result = realloc(*result, bufferSize);
				if (!*result) {
					perror("realloc failed");
					exit(EXIT_FAILURE);
				}
			}
		}

		(*result)[total_len] = '\0';  // Null-terminate the string

		close(pipefd[0]);
		wait(NULL);	 // Wait for child process to finish
	}
}

#endif
