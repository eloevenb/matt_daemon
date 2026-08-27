#include "../inc/Daemon.hpp"
#include <fcntl.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <cerrno>
#include <iostream>
#include <system_error>

volatile std::sig_atomic_t Daemon::_running = 1;
volatile std::sig_atomic_t Daemon::_received_signal = 0;

Daemon::Daemon(void) {
    _logger = Tintin_reporter("/var/log/matt_daemon", "Matt_daemon.log", "Matt_daemon");
    _lock_file_path = "/var/lock/matt_daemon.lock";
    _lock_file_fd = open(_lock_file_path.c_str(), O_CREAT | O_RDWR, 0644);
    if (_lock_file_fd == -1)
        _fail("Failed to create lock file", errno);
    if (flock(_lock_file_fd, LOCK_EX | LOCK_NB) == -1) {
        int errnum = errno;
        close(_lock_file_fd);
        _lock_file_fd = -1;
        throw std::system_error(errnum, std::generic_category(), "Matt_daemon is already running");
    }
    _setup_signal_handlers();
}

Daemon::~Daemon(void) {
    _server.stop();
    if (_lock_file_fd != -1) {
        flock(_lock_file_fd, LOCK_UN);
        close(_lock_file_fd);
        unlink(_lock_file_path.c_str());
        _lock_file_fd = -1;
    }
    _logger.report("Daemon stopped");
}

Daemon::Daemon(const Daemon &other) {
    _logger = other._logger;
    _server = other._server;
    _lock_file_path = other._lock_file_path;
    _lock_file_fd = other._lock_file_fd;
}

Daemon &Daemon::operator=(const Daemon &other) {
    if (this != &other) {
        _logger = other._logger;
        _server = other._server;
        _lock_file_path = other._lock_file_path;
        _lock_file_fd = other._lock_file_fd;
    }
    return (*this);
}

void Daemon::_signal_handler(int signum) {
    if (signum == SIGCHLD) {
        while (waitpid(-1, NULL, WNOHANG) > 0)
            ;
        return;
    }
    _received_signal = signum;
    _running = 0;
}

void Daemon::_setup_signal_handlers(void) {
    struct sigaction sa;

    sa.sa_handler = Daemon::_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);
    sigaction(SIGCHLD, &sa, NULL);
}

void Daemon::_daemonize(void) {
    int pid_pipe[2];
    pid_t pid;

    if (pipe(pid_pipe) < 0)
        _fail("Failed to create pipe", errno);
    pid = fork();
    if (pid < 0)
        _fail("Failed to fork", errno);
    if (pid > 0) {
        pid_t daemon_pid = 0;

        close(pid_pipe[1]);
        if (read(pid_pipe[0], &daemon_pid, sizeof(daemon_pid)) == sizeof(daemon_pid))
            std::cout << "Matt_daemon pid: " << daemon_pid << std::endl;
        close(pid_pipe[0]);
        _exit(0);
    }
    close(pid_pipe[0]);
    if (setsid() < 0) {
        close(pid_pipe[1]);
        _logger.report("Failed to create a new session");
        _exit(1);
    }
    pid = fork();
    if (pid < 0) {
        close(pid_pipe[1]);
        _exit(1);
    }
    if (pid > 0) {
        close(pid_pipe[1]);
        _exit(0);
    }
    pid = getpid();
    if (write(pid_pipe[1], &pid, sizeof(pid)) < 0) {
        close(pid_pipe[1]);
        _exit(1);
    }
    close(pid_pipe[1]);
    umask(0);
    if (chdir("/") < 0)
        _exit(1);
    int devnull = open("/dev/null", O_RDWR);
    if (devnull < 0)
        _exit(1);
    dup2(devnull, STDIN_FILENO);
    dup2(devnull, STDOUT_FILENO);
    dup2(devnull, STDERR_FILENO);
    if (devnull > STDERR_FILENO)
        close(devnull);
}

void Daemon::_fail(const std::string &message, int errnum) {
    std::system_error err(errnum, std::generic_category());

    _logger.report(message, ERROR);
    throw err;
}

void Daemon::run(void) {
    std::string signal_name;

    _running = 1;
    _logger.report("Started.");
    _logger.report("Creating server.");
    _server.start();
    _logger.report("Server created.");
    _logger.report("Entering daemon mode.");
    _daemonize();
    _logger.reopen();
    _server.reopen_log();
    _logger.report("started. PID: " + std::to_string(getpid()));
    while (_running) {
        if (!_server.poll())
            break;
    }
    switch (_received_signal) {
        case SIGINT:
            signal_name = "SIGINT";
            break;
        case SIGTERM:
            signal_name = "SIGTERM";
            break;
        case SIGQUIT:
            signal_name = "SIGQUIT";
            break;
        default:
            if (_received_signal == 0)
                return;
            signal_name = std::to_string(_received_signal);
            break;
    }
    _logger.report("Signal handler.");
    _logger.report("Received " + signal_name + ", shutting down.");
}
