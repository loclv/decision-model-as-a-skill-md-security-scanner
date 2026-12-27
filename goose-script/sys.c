#include "goose.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    const uint8_t* data;
    int64_t len;
} gs_u8_slice;

static char* dup_cstr(gs_u8_slice s) {
    if (s.len < 0) return NULL;
    char* out = (char*)malloc((size_t)s.len + 1);
    if (!out) return NULL;
    if (s.len > 0 && s.data) memcpy(out, s.data, (size_t)s.len);
    out[s.len] = '\0';
    return out;
}

static void append_cstr(gs_rref out, const char* s) {
    if (!s) return;
    size_t n = strlen(s);
    if (n > 0) gs_bld_append(out, (const uint8_t*)s, (int64_t)n);
}

static void read_fd_all(int fd, gs_rref out) {
    uint8_t buf[8192];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
            gs_bld_append(out, buf, (int64_t)n);
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
}

static void read_fd_string(int fd, char** out_buf, size_t* out_len) {
    size_t cap = 4096;
    size_t len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) {
        *out_buf = NULL;
        *out_len = 0;
        return;
    }
    for (;;) {
        if (len + 4096 + 1 > cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) break;
            buf = nb;
        }
        ssize_t n = read(fd, buf + len, 4096);
        if (n > 0) {
            len += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    buf[len] = '\0';
    *out_buf = buf;
    *out_len = len;
}

static int write_temp_file(const uint8_t* data, int64_t len, char path_out[PATH_MAX]) {
    const char* tmpdir = getenv("TMPDIR");
    if (!tmpdir || !*tmpdir) tmpdir = "/tmp";
    int n = snprintf(path_out, PATH_MAX, "%s/skill-scan-XXXXXX", tmpdir);
    if (n <= 0 || n >= PATH_MAX) return -1;
    int fd = mkstemp(path_out);
    if (fd < 0) return -1;
    int64_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, (size_t)(len - off));
        if (w > 0) {
            off += (int64_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            close(fd);
            unlink(path_out);
            return -1;
        }
    }
    close(fd);
    return 0;
}

bool gs_sys_is_symlink(gs_u8_slice path) {
    char* p = dup_cstr(path);
    if (!p) return false;
    struct stat st;
    int rc = lstat(p, &st);
    free(p);
    return rc == 0 && S_ISLNK(st.st_mode);
}

bool gs_sys_is_file(gs_u8_slice path) {
    char* p = dup_cstr(path);
    if (!p) return false;
    struct stat st;
    int rc = lstat(p, &st);
    free(p);
    return rc == 0 && S_ISREG(st.st_mode);
}

bool gs_sys_is_dir(gs_u8_slice path) {
    char* p = dup_cstr(path);
    if (!p) return false;
    struct stat st;
    int rc = lstat(p, &st);
    free(p);
    return rc == 0 && S_ISDIR(st.st_mode);
}

int64_t gs_sys_file_size(gs_u8_slice path) {
    char* p = dup_cstr(path);
    if (!p) return -1;
    struct stat st;
    int rc = lstat(p, &st);
    free(p);
    if (rc != 0) return -1;
    return (int64_t)st.st_size;
}

bool gs_sys_readlink(gs_u8_slice path, gs_rref out) {
    char* p = dup_cstr(path);
    if (!p) return false;
    char buf[PATH_MAX];
    ssize_t n = readlink(p, buf, sizeof(buf) - 1);
    free(p);
    if (n < 0) return false;
    gs_bld_append(out, (const uint8_t*)buf, (int64_t)n);
    return true;
}

bool gs_sys_realpath(gs_u8_slice path, gs_rref out) {
    char* p = dup_cstr(path);
    if (!p) return false;
    char buf[PATH_MAX];
    char* r = realpath(p, buf);
    free(p);
    if (!r) return false;
    append_cstr(out, r);
    return true;
}

bool gs_sys_cwd(gs_rref out) {
    char buf[PATH_MAX];
    if (!getcwd(buf, sizeof(buf))) return false;
    append_cstr(out, buf);
    return true;
}

void gs_sys_exit(int64_t code) {
    exit((int)code);
}

/*
 * Run curl without a shell to POST JSON and capture HTTP status, response body,
 * and Retry-After header (if present). Returns curl's exit code (0 on success),
 * or -1 on local spawn failure.
 */
int64_t gs_sys_http_post(
    gs_u8_slice url,
    gs_u8_slice auth_header,
    gs_u8_slice body,
    int64_t timeout_sec,
    gs_rref out_body,
    gs_rref out_meta
) {
    char* curl_url = dup_cstr(url);
    char* curl_hdr = dup_cstr(auth_header);
    if (!curl_url || !curl_hdr) {
        free(curl_url);
        free(curl_hdr);
        return -1;
    }

    char body_path[PATH_MAX];
    char hdr_path[PATH_MAX];
    char data_arg[PATH_MAX + 2];
    char timeout_arg[32];

    if (write_temp_file(body.data ? body.data : (const uint8_t*)"", body.len, body_path) != 0) {
        free(curl_url);
        free(curl_hdr);
        return -1;
    }
    if (write_temp_file((const uint8_t*)"", 0, hdr_path) != 0) {
        unlink(body_path);
        free(curl_url);
        free(curl_hdr);
        return -1;
    }

    snprintf(data_arg, sizeof(data_arg), "@%s", body_path);
    snprintf(timeout_arg, sizeof(timeout_arg), "%lld", (long long)(timeout_sec > 0 ? timeout_sec : 120));

    int out_pipe[2];
    if (pipe(out_pipe) != 0) {
        unlink(body_path);
        unlink(hdr_path);
        free(curl_url);
        free(curl_hdr);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        unlink(body_path);
        unlink(hdr_path);
        free(curl_url);
        free(curl_hdr);
        return -1;
    }

    if (pid == 0) {
        close(out_pipe[0]);
        dup2(out_pipe[1], STDOUT_FILENO);
        close(out_pipe[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        char* argv[] = {
            "curl",
            "-sS",
            "--max-time", timeout_arg,
            "-X", "POST",
            "-H", "Content-Type: application/json",
            "-H", curl_hdr,
            "--data-binary", data_arg,
            "-D", hdr_path,
            "-w", "\n%{http_code}",
            curl_url,
            NULL
        };
        execvp("curl", argv);
        _exit(127);
    }

    close(out_pipe[1]);
    char* raw = NULL;
    size_t raw_len = 0;
    read_fd_string(out_pipe[0], &raw, &raw_len);
    close(out_pipe[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    int exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;

    /* Split trailing "\n<http_code>" written by -w. */
    const char* code_str = "0";
    if (raw) {
        size_t pos = raw_len;
        while (pos > 0 && raw[pos - 1] != '\n') pos--;
        if (pos > 0) {
            raw[pos - 1] = '\0';
            code_str = raw + pos;
            gs_bld_append(out_body, (const uint8_t*)raw, (int64_t)(pos - 1));
        } else {
            code_str = raw;
        }
    }

    /* Read Retry-After header from dumped headers if present. */
    char retry_after[64];
    retry_after[0] = '\0';
    FILE* hf = fopen(hdr_path, "r");
    if (hf) {
        char line[512];
        while (fgets(line, sizeof(line), hf)) {
            if (strncasecmp(line, "retry-after:", 12) == 0) {
                char* v = line + 12;
                while (*v == ' ' || *v == '\t') v++;
                size_t k = 0;
                while (*v && *v != '\r' && *v != '\n' && k + 1 < sizeof(retry_after)) {
                    retry_after[k++] = *v++;
                }
                retry_after[k] = '\0';
            }
        }
        fclose(hf);
    }

    /* out_meta format: "<http_status>\n<retry_after>" */
    append_cstr(out_meta, code_str);
    append_cstr(out_meta, "\n");
    append_cstr(out_meta, retry_after);

    free(raw);
    unlink(body_path);
    unlink(hdr_path);
    free(curl_url);
    free(curl_hdr);
    return (int64_t)exit_code;
}

/*
 * Run `git -C <root> <a1> <a2> [a3] [a4]` without a shell. Empty args are omitted.
 * Appends stdout to `out` and returns git's exit code.
 */
int64_t gs_sys_git(
    gs_u8_slice root,
    gs_u8_slice a1,
    gs_u8_slice a2,
    gs_u8_slice a3,
    gs_u8_slice a4,
    gs_rref out
) {
    char* r = dup_cstr(root);
    char* s1 = dup_cstr(a1);
    char* s2 = dup_cstr(a2);
    char* s3 = dup_cstr(a3);
    char* s4 = dup_cstr(a4);
    if (!r || !s1 || !s2 || !s3 || !s4) {
        free(r); free(s1); free(s2); free(s3); free(s4);
        return -1;
    }

    int out_pipe[2];
    if (pipe(out_pipe) != 0) {
        free(r); free(s1); free(s2); free(s3); free(s4);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        free(r); free(s1); free(s2); free(s3); free(s4);
        return -1;
    }

    if (pid == 0) {
        close(out_pipe[0]);
        dup2(out_pipe[1], STDOUT_FILENO);
        close(out_pipe[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        char* argv[9];
        int k = 0;
        argv[k++] = "git";
        argv[k++] = "-C";
        argv[k++] = r;
        if (*s1) argv[k++] = s1;
        if (*s2) argv[k++] = s2;
        if (*s3) argv[k++] = s3;
        if (*s4) argv[k++] = s4;
        argv[k] = NULL;
        execvp("git", argv);
        _exit(127);
    }

    close(out_pipe[1]);
    read_fd_all(out_pipe[0], out);
    close(out_pipe[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    free(r); free(s1); free(s2); free(s3); free(s4);
    return WIFEXITED(status) ? (int64_t)WEXITSTATUS(status) : -1;
}
