#pragma once

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

enum Log_level {
    INFO,
    WARNING,
    ERROR
};

class Tintin_reporter {
    public:
        Tintin_reporter(const std::string &log_directory, const std::string &log_file_name, const std::string &log_name);
        Tintin_reporter(void);
        Tintin_reporter(const Tintin_reporter &other);
        Tintin_reporter &operator=(const Tintin_reporter &other);
        ~Tintin_reporter(void);
        void report(const std::string &message, Log_level level = INFO);
        void report_hex(const std::string &label, const std::vector<uint8_t> &data);
        void report_raw(const std::string &label, const std::vector<uint8_t> &data);
        void reopen(void);
    private:
        std::string _get_timestamp(void) const;
        std::ofstream _log_file;
        std::string _log_directory;
        std::string _log_file_name;
        std::string _log_name;

        const std::string _log_levels[3] = { "INFO", "WARNING", "ERROR" };

        void _write_dump(const std::vector<uint8_t> &data, bool with_ascii);
};