#pragma once

#include <string>
#include <sys/types.h>
#include <vector>

class Pty {
    public:
        Pty(void);
        Pty(const Pty &other);
        Pty &operator=(const Pty &other);
        ~Pty(void);

        static std::string resolve_binary(void);
        bool start(const std::string &path, const std::vector<std::string> &args,
                   std::string &error);
        void stop(void);
        bool active(void) const;
        int master_fd(void) const;
        pid_t pid(void) const;
        bool write_data(const void *data, size_t n);
        ssize_t read_data(void *data, size_t n);
        bool set_size(unsigned short rows, unsigned short cols);

    private:
        void _reset(void);
        void _reap(bool kill_child);

        int _master;
        pid_t _pid;
};
