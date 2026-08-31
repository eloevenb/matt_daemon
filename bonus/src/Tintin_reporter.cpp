#include "Tintin_reporter.hpp"
#include <cctype>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <stdexcept>


Tintin_reporter::Tintin_reporter(const std::string &log_directory, const std::string &log_file_name, const std::string &log_name) {
    _log_directory = log_directory;
    _log_file_name = log_file_name;
    _log_name = log_name;
    if (!std::filesystem::exists(_log_directory)) {
        std::filesystem::create_directories(_log_directory);
    }
    _log_file.open(_log_directory + "/" + _log_file_name, std::ios::app);
}

Tintin_reporter::Tintin_reporter(void) {
}

Tintin_reporter::Tintin_reporter(const Tintin_reporter &other) {
    _log_directory = other._log_directory;
    _log_file_name = other._log_file_name;
    _log_name = other._log_name;
    _log_file.open(_log_directory + "/" + _log_file_name, std::ios::app);
}

Tintin_reporter &Tintin_reporter::operator=(const Tintin_reporter &other) {
    if (this != &other) {
        _log_directory = other._log_directory;
        _log_file_name = other._log_file_name;
        _log_name = other._log_name;
        if (_log_file.is_open())
            _log_file.close();
        _log_file.clear();
        _log_file.open(_log_directory + "/" + _log_file_name, std::ios::app);
    }
    return (*this);
}

Tintin_reporter::~Tintin_reporter(void) {
    if (_log_file.is_open())
        _log_file.close();
}

std::string Tintin_reporter::_get_timestamp(void) const {
    std::time_t now = std::time(nullptr);
    std::tm local_time;

    localtime_r(&now, &local_time);
    char buffer[64];
    std::strftime(buffer, sizeof(buffer), "[%d/%m/%Y - %H:%M:%S]", &local_time);
    return (std::string(buffer));
}

void Tintin_reporter::reopen(void) {
    if (_log_file.is_open())
        _log_file.close();
    _log_file.clear();
    if (!std::filesystem::exists(_log_directory))
        std::filesystem::create_directories(_log_directory);
    _log_file.open(_log_directory + "/" + _log_file_name, std::ios::app);
}

void Tintin_reporter::report(const std::string &message, Log_level level) {
    if (level < 0 || level >= 3)
        throw std::invalid_argument("Invalid log level");
    _log_file << _get_timestamp() << " [" << _log_levels[level] << "] " << _log_name << ": " << message << std::endl;
}

void Tintin_reporter::report_hex(const std::string &label, const std::vector<uint8_t> &data) {
    _log_file << _get_timestamp() << " [INFO] " << _log_name << ": " << label
              << " (" << data.size() << " bytes)" << std::endl;
    _write_dump(data, false);
    _log_file.flush();
}

void Tintin_reporter::report_raw(const std::string &label, const std::vector<uint8_t> &data) {
    _log_file << _get_timestamp() << " [INFO] " << _log_name << ": " << label
              << " (" << data.size() << " bytes)" << std::endl;
    _write_dump(data, true);
    _log_file.flush();
}

void Tintin_reporter::_write_dump(const std::vector<uint8_t> &data, bool with_ascii) {
    for (size_t offset = 0; offset < data.size(); offset += 16) {
        std::ostringstream line;
        line << "  " << std::hex << std::setfill('0') << std::setw(4) << offset << "  ";
        for (size_t i = 0; i < 16; i++) {
            if (offset + i < data.size())
                line << std::setw(2) << static_cast<int>(data[offset + i]) << ' ';
            else
                line << "   ";
        }
        if (with_ascii) {
            line << " |";
            for (size_t i = 0; i < 16 && offset + i < data.size(); i++) {
                unsigned char c = data[offset + i];
                line << (std::isprint(c) ? static_cast<char>(c) : '.');
            }
            line << '|';
        }
        _log_file << line.str() << std::endl;
    }
}