#include "Pty.hpp"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

std::string executable_dir(void) {
    char buf[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);

    if (n <= 0)
        return ("");
    buf[n] = '\0';
    std::string path(buf);
    size_t slash = path.find_last_of('/');
    if (slash == std::string::npos)
        return ("");
    return (path.substr(0, slash));
}

bool is_executable(const std::string &path) {
    return (!path.empty() && access(path.c_str(), X_OK) == 0);
}

std::string parent_dir(const std::string &path) {
    size_t slash = path.find_last_of('/');
    if (slash == std::string::npos)
        return ("");
    if (slash == 0)
        return ("/");
    return (path.substr(0, slash));
}

void reset_signals(void) {
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGQUIT, SIG_DFL);
    signal(SIGPIPE, SIG_DFL);
    signal(SIGCHLD, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    signal(SIGTSTP, SIG_DFL);
    signal(SIGTTIN, SIG_DFL);
    signal(SIGTTOU, SIG_DFL);
}

void close_extra_fds(void) {
    int maxfd = static_cast<int>(sysconf(_SC_OPEN_MAX));

    if (maxfd < 0)
        maxfd = 1024;
    for (int fd = 3; fd < maxfd; fd++)
        close(fd);
}

void exec_shell(const std::string &path, const std::vector<std::string> &args) {
    std::vector<char *> argv;
    std::string arg0 = path;
    size_t slash = arg0.find_last_of('/');

    if (slash != std::string::npos)
        arg0 = arg0.substr(slash + 1);
    if (arg0.empty())
        arg0 = "minishellpp";
    argv.push_back(const_cast<char *>(arg0.c_str()));
    for (size_t i = 0; i < args.size(); i++)
        argv.push_back(const_cast<char *>(args[i].c_str()));
    argv.push_back(nullptr);
    if (path.find('/') == std::string::npos)
        execvp(path.c_str(), argv.data());
    else
        execv(path.c_str(), argv.data());
}

} // namespace

Pty::Pty(void) : _master(-1), _pid(-1) {
}

Pty::Pty(const Pty &other) : _master(-1), _pid(-1) {
    (void)other;
}

Pty &Pty::operator=(const Pty &other) {
    if (this != &other)
        _reset();
    return (*this);
}

Pty::~Pty(void) {
    _reset();
}

std::string Pty::resolve_binary(void) {
    const char *env = getenv("MATT_SHELL");
    if (env != nullptr && env[0] != '\0')
        return (env);

    std::string dir = executable_dir();
    if (!dir.empty()) {
        const std::string local = dir + "/minishellpp";
        if (is_executable(local))
            return (local);
        const std::string nested = dir + "/minishellpp/minishellpp";
        if (is_executable(nested))
            return (nested);
        const std::string sibling = parent_dir(dir) + "/minishellpp/minishellpp";
        if (is_executable(sibling))
            return (sibling);
    }
    return ("minishellpp");
}

bool Pty::start(const std::string &path, const std::vector<std::string> &args,
                std::string &error) {
    if (_master != -1) {
        error = "shell: session already active";
        return (false);
    }
    if (path.empty()) {
        error = "shell: no minishell binary configured";
        return (false);
    }

    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) {
        error = std::string("shell: posix_openpt: ") + std::strerror(errno);
        return (false);
    }
    if (grantpt(master) < 0 || unlockpt(master) < 0) {
        error = std::string("shell: grantpt/unlockpt: ") + std::strerror(errno);
        close(master);
        return (false);
    }

    char *slave_name = ptsname(master);
    if (slave_name == nullptr) {
        error = std::string("shell: ptsname: ") + std::strerror(errno);
        close(master);
        return (false);
    }

    pid_t pid = fork();
    if (pid < 0) {
        error = std::string("shell: fork: ") + std::strerror(errno);
        close(master);
        return (false);
    }
    if (pid == 0) {
        close(master);
        reset_signals();
        if (setsid() < 0)
            _exit(127);
        int slave = open(slave_name, O_RDWR);
        if (slave < 0)
            _exit(127);
#ifdef TIOCSCTTY
        ioctl(slave, TIOCSCTTY, 0);
#endif
        struct winsize ws;
        std::memset(&ws, 0, sizeof(ws));
        ws.ws_row = 24;
        ws.ws_col = 80;
        ioctl(slave, TIOCSWINSZ, &ws);
        if (dup2(slave, STDIN_FILENO) < 0
            || dup2(slave, STDOUT_FILENO) < 0
            || dup2(slave, STDERR_FILENO) < 0)
            _exit(127);
        if (slave > STDERR_FILENO)
            close(slave);
        close_extra_fds();
        setenv("TERM", "xterm-256color", 0);
        const char *home = getenv("HOME");
        if (home != nullptr && home[0] != '\0')
            chdir(home);
        exec_shell(path, args);
        const char msg[] = "shell: failed to exec minishell\r\n";
        ssize_t n = write(STDERR_FILENO, msg, sizeof(msg) - 1);
        (void)n;
        _exit(127);
    }

    int flags = fcntl(master, F_GETFL, 0);
    if (flags >= 0)
        fcntl(master, F_SETFL, flags | O_NONBLOCK);
    _master = master;
    _pid = pid;
    error.clear();
    return (true);
}

void Pty::stop(void) {
    _reset();
}

bool Pty::active(void) const {
    return (_master != -1);
}

int Pty::master_fd(void) const {
    return (_master);
}

pid_t Pty::pid(void) const {
    return (_pid);
}

bool Pty::write_data(const void *data, size_t n) {
    const unsigned char *p = static_cast<const unsigned char *>(data);
    size_t written = 0;

    if (_master < 0)
        return (false);
    while (written < n) {
        ssize_t k = ::write(_master, p + written, n - written);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return (written > 0);
            return (false);
        }
        if (k == 0)
            return (false);
        written += static_cast<size_t>(k);
    }
    return (true);
}

ssize_t Pty::read_data(void *data, size_t n) {
    if (_master < 0)
        return (-1);
    return (::read(_master, data, n));
}

bool Pty::set_size(unsigned short rows, unsigned short cols) {
    struct winsize ws;

    if (_master < 0)
        return (false);
    if (rows == 0)
        rows = 24;
    if (cols == 0)
        cols = 80;
    std::memset(&ws, 0, sizeof(ws));
    ws.ws_row = rows;
    ws.ws_col = cols;
    return (ioctl(_master, TIOCSWINSZ, &ws) == 0);
}

void Pty::_reset(void) {
    if (_master != -1) {
        close(_master);
        _master = -1;
    }
    _reap(true);
}

void Pty::_reap(bool kill_child) {
    if (_pid <= 0)
        return;
    if (kill_child)
        kill(-_pid, SIGHUP);
    int status = 0;
    pid_t r = waitpid(_pid, &status, WNOHANG);
    if (r != _pid && kill_child) {
        kill(-_pid, SIGKILL);
        waitpid(_pid, &status, 0);
    }
    if (r == _pid || kill_child)
        _pid = -1;
}
