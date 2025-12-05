// filter_getdents64_loader.c
// Userspace loader for eBPF file hiding program
// Runs as a background daemon with file logging
//
// Usage: 
//   sudo ./filter_getdents64_loader                    # Hide ctf.txt (default)
//   sudo ./filter_getdents64_loader file1 file2 ...   # Hide specified files
//   sudo ./filter_getdents64_loader -f                 # Run in foreground

#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/types.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "filter_getdents64.skel.h"

#define TASK_COMM_LEN 16
#define MAX_FILENAME 64
#define MAX_HIDDEN_FILES 32
#define DEFAULT_HIDDEN_FILE "ctf.txt"
#define LOG_FILE "/var/log/ebpf_hider.log"
#define PID_FILE "/var/run/ebpf_hider.pid"

// Must match struct hide_event in BPF program
struct hide_event {
    unsigned int pid;
    unsigned int tid;
    char comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME];
};

static volatile int running = 1;
static struct filter_getdents64_bpf *skel = NULL;
static FILE *log_fp = NULL;
static int foreground_mode = 0;

// Logging function
static void log_msg(const char *level, const char *fmt, ...)
{
    va_list args;
    time_t now;
    struct tm *tm_info;
    char timestamp[32];
    
    time(&now);
    tm_info = localtime(&now);
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm_info);
    
    if (log_fp) {
        fprintf(log_fp, "[%s] [%s] ", timestamp, level);
        va_start(args, fmt);
        vfprintf(log_fp, fmt, args);
        va_end(args);
        fprintf(log_fp, "\n");
        fflush(log_fp);
    }
    
    if (foreground_mode) {
        fprintf(stderr, "[%s] [%s] ", timestamp, level);
        va_start(args, fmt);
        vfprintf(stderr, fmt, args);
        va_end(args);
        fprintf(stderr, "\n");
    }
}

#define LOG_INFO(fmt, ...)  log_msg("INFO", fmt, ##__VA_ARGS__)
#define LOG_WARN(fmt, ...)  log_msg("WARN", fmt, ##__VA_ARGS__)
#define LOG_ERROR(fmt, ...) log_msg("ERROR", fmt, ##__VA_ARGS__)
#define LOG_EVENT(fmt, ...) log_msg("EVENT", fmt, ##__VA_ARGS__)

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    
    if (log_fp) {
        char buf[1024];
        vsnprintf(buf, sizeof(buf), format, args);
        // Remove trailing newline if present
        size_t len = strlen(buf);
        if (len > 0 && buf[len-1] == '\n') buf[len-1] = '\0';
        LOG_WARN("libbpf: %s", buf);
    }
    return 0;
}

static void handle_event(void *ctx, int cpu, void *data, unsigned int data_sz)
{
    const struct hide_event *evt = data;
    LOG_EVENT("HIDDEN file='%s' pid=%d comm='%s'", 
              evt->filename, evt->pid, evt->comm);
}

static void handle_lost_events(void *ctx, int cpu, __u64 lost_cnt)
{
    LOG_WARN("Lost %llu events on CPU %d", (unsigned long long)lost_cnt, cpu);
}

static void sig_handler(int sig)
{
    LOG_INFO("Received signal %d, shutting down...", sig);
    running = 0;
}

static int bump_memlock_rlimit(void)
{
    struct rlimit rlim = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };
    
    if (setrlimit(RLIMIT_MEMLOCK, &rlim)) {
        LOG_WARN("Failed to increase RLIMIT_MEMLOCK: %s", strerror(errno));
        return -1;
    }
    return 0;
}

static int add_hidden_file(int map_fd, const char *filename)
{
    char key[MAX_FILENAME] = {};
    __u8 value = 1;
    
    if (strlen(filename) >= MAX_FILENAME) {
        LOG_WARN("Filename too long (max %d): %s", MAX_FILENAME - 1, filename);
        return -1;
    }
    
    strncpy(key, filename, MAX_FILENAME - 1);
    
    if (bpf_map_update_elem(map_fd, key, &value, BPF_ANY) != 0) {
        LOG_ERROR("Failed to add file to hide list: %s (%s)", filename, strerror(errno));
        return -1;
    }
    
    return 0;
}

static int open_log_file(void)
{
    log_fp = fopen(LOG_FILE, "a");
    if (!log_fp) {
        // Try current directory if /var/log is not writable
        log_fp = fopen("ebpf_hider.log", "a");
        if (!log_fp) {
            fprintf(stderr, "Failed to open log file: %s\n", strerror(errno));
            return -1;
        }
    }
    return 0;
}

static int write_pid_file(void)
{
    FILE *fp = fopen(PID_FILE, "w");
    if (!fp) {
        // Try current directory
        fp = fopen("ebpf_hider.pid", "w");
        if (!fp) {
            LOG_WARN("Could not create PID file: %s", strerror(errno));
            return -1;
        }
    }
    fprintf(fp, "%d\n", getpid());
    fclose(fp);
    return 0;
}

static void remove_pid_file(void)
{
    unlink(PID_FILE);
    unlink("ebpf_hider.pid");
}

static int daemonize(void)
{
    pid_t pid;
    
    // First fork
    pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid > 0) {
        // Parent exits
        exit(0);
    }
    
    // Create new session
    if (setsid() < 0) {
        return -1;
    }
    
    // Second fork (prevent acquiring a controlling terminal)
    pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid > 0) {
        exit(0);
    }
    
    // Set file permissions
    umask(0);
    
    // Change to root directory
    if (chdir("/") < 0) {
        return -1;
    }
    
    // Close standard file descriptors
    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);
    
    // Redirect to /dev/null
    open("/dev/null", O_RDONLY);  // stdin
    open("/dev/null", O_WRONLY);  // stdout
    open("/dev/null", O_WRONLY);  // stderr
    
    return 0;
}

static void print_usage(const char *prog)
{
    printf("eBPF File Hider - Hide files from directory listings\n\n");
    printf("Usage: %s [OPTIONS] [file1] [file2] ...\n\n", prog);
    printf("Options:\n");
    printf("  -f, --foreground    Run in foreground (don't daemonize)\n");
    printf("  -h, --help          Show this help message\n");
    printf("\n");
    printf("If no files specified, hides '%s' by default.\n", DEFAULT_HIDDEN_FILE);
    printf("Maximum %d files, each up to %d characters.\n", MAX_HIDDEN_FILES, MAX_FILENAME - 1);
    printf("\n");
    printf("Examples:\n");
    printf("  sudo %s                      # Daemonize, hide ctf.txt\n", prog);
    printf("  sudo %s -f                   # Foreground, hide ctf.txt\n", prog);
    printf("  sudo %s secret.key           # Daemonize, hide secret.key\n", prog);
    printf("  sudo %s -f a.txt b.txt       # Foreground, hide multiple files\n", prog);
    printf("\n");
    printf("Log file: %s (or ./ebpf_hider.log)\n", LOG_FILE);
    printf("PID file: %s (or ./ebpf_hider.pid)\n", PID_FILE);
    printf("\n");
    printf("To stop: sudo kill $(cat %s)\n", PID_FILE);
}

static void cleanup(void)
{
    LOG_INFO("Cleaning up...");
    
    if (skel) {
        filter_getdents64_bpf__destroy(skel);
        skel = NULL;
    }
    
    remove_pid_file();
    
    LOG_INFO("eBPF File Hider stopped");
    
    if (log_fp) {
        fclose(log_fp);
        log_fp = NULL;
    }
}

int main(int argc, char **argv)
{
    struct perf_buffer *pb = NULL;
    int err;
    int hidden_count = 0;
    int file_arg_start = 1;
    char **files_to_hide = NULL;
    int num_files = 0;
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--foreground") == 0) {
            foreground_mode = 1;
            file_arg_start = i + 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            // First non-option argument
            file_arg_start = i;
            break;
        }
    }
    
    // Determine files to hide
    if (file_arg_start < argc) {
        files_to_hide = &argv[file_arg_start];
        num_files = argc - file_arg_start;
    } else {
        // Use default
        static char *default_files[] = { DEFAULT_HIDDEN_FILE };
        files_to_hide = default_files;
        num_files = 1;
    }
    
    // Open log file early
    if (open_log_file() < 0) {
        return 1;
    }
    
    // Daemonize if not in foreground mode
    if (!foreground_mode) {
        printf("Starting eBPF File Hider daemon...\n");
        printf("Log file: %s\n", LOG_FILE);
        printf("To stop: sudo kill $(cat %s)\n", PID_FILE);
        
        if (daemonize() < 0) {
            fprintf(stderr, "Failed to daemonize: %s\n", strerror(errno));
            return 1;
        }
        
        // Reopen log file after daemonizing
        if (log_fp) {
            fclose(log_fp);
        }
        if (open_log_file() < 0) {
            return 1;
        }
    }
    
    // Write PID file
    write_pid_file();
    
    // Register cleanup on exit
    atexit(cleanup);
    
    LOG_INFO("eBPF File Hider starting (PID: %d)", getpid());
    
    // Set up libbpf logging
    libbpf_set_print(libbpf_print_fn);
    
    // Increase memory lock limit
    bump_memlock_rlimit();
    
    // Set up signal handlers
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);
    signal(SIGHUP, SIG_IGN);
    
    // Open BPF skeleton
    skel = filter_getdents64_bpf__open();
    if (!skel) {
        LOG_ERROR("Failed to open BPF skeleton");
        return 1;
    }
    
    // Load BPF program into kernel
    err = filter_getdents64_bpf__load(skel);
    if (err) {
        LOG_ERROR("Failed to load BPF program: %d (%s)", err, strerror(-err));
        LOG_ERROR("Possible causes: not root, kernel lockdown, bpf_probe_write_user restricted");
        return 1;
    }
    
    // Add files to hide
    LOG_INFO("Configuring hidden files:");
    int map_fd = bpf_map__fd(skel->maps.hidden_files);
    
    for (int i = 0; i < num_files && hidden_count < MAX_HIDDEN_FILES; i++) {
        if (add_hidden_file(map_fd, files_to_hide[i]) == 0) {
            LOG_INFO("  [+] %s", files_to_hide[i]);
            hidden_count++;
        }
    }
    
    if (hidden_count == 0) {
        LOG_ERROR("No valid files to hide!");
        return 1;
    }
    
    // Attach BPF programs
    err = filter_getdents64_bpf__attach(skel);
    if (err) {
        LOG_ERROR("Failed to attach BPF programs: %d (%s)", err, strerror(-err));
        return 1;
    }
    
    // Set up perf buffer for events
    pb = perf_buffer__new(bpf_map__fd(skel->maps.events), 64,
                          handle_event, handle_lost_events, NULL, NULL);
    if (!pb) {
        err = -errno;
        LOG_ERROR("Failed to create perf buffer: %s", strerror(-err));
        return 1;
    }
    
    LOG_INFO("eBPF File Hider active - hiding %d file(s)", hidden_count);
    
    // Main event loop
    while (running) {
        err = perf_buffer__poll(pb, 1000);
        if (err < 0 && err != -EINTR) {
            LOG_ERROR("Error polling perf buffer: %s", strerror(-err));
            break;
        }
    }
    
    perf_buffer__free(pb);
    
    return 0;
}
