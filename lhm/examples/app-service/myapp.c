/* Example only: a single-process, loopback-only health endpoint. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static void serve(int conn)
{
    const struct timeval timeout = {.tv_sec = 1};
    if (setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) < 0 ||
        setsockopt(conn, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) < 0)
        return;

    char request[1024] = {0};
    size_t used = 0;
    while (used < sizeof request - 1) {
        ssize_t count = recv(conn, request + used, sizeof request - 1 - used, 0);
        if (count <= 0)
            return;
        used += (size_t)count;
        if (strstr(request, "\r\n\r\n") != NULL)
            break;
    }
    if (strstr(request, "\r\n\r\n") == NULL)
        return;

    static const char get10[] = "GET /healthz HTTP/1.0\r\n";
    static const char get11[] = "GET /healthz HTTP/1.1\r\n";
    const char *response = "HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    if (strncmp(request, get10, sizeof get10 - 1) == 0 ||
        strncmp(request, get11, sizeof get11 - 1) == 0)
        response = "HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nok\n";
    size_t remaining = strlen(response);
    while (remaining > 0) {
        ssize_t count = send(conn, response, remaining, MSG_NOSIGNAL);
        if (count <= 0)
            return;
        remaining -= (size_t)count;
        response += count;
    }
}

int main(void)
{
    uid_t real, effective, saved;
    if (getresuid(&real, &effective, &saved) < 0 || !real || !effective || !saved) {
        fputs("myapp: refusing UID 0 or unknown credentials\n", stderr);
        return 1;
    }

    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(8080)};
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof address) < 0 ||
        listen(listener, 8) < 0) {
        perror("myapp: listen on 127.0.0.1:8080");
        return 1;
    }
    for (;;) {
        int conn = accept(listener, NULL, NULL);
        if (conn < 0) {
            if (errno == EINTR)
                continue;
            perror("myapp: accept");
            return 1;
        }
        serve(conn);
        close(conn);
    }
}
