#include "../inc/Tintin_reporter.hpp"
#include <ctime>
#include <filesystem>
#include <stdexcept>


Tintin_reporter::Tintin_reporter(const std::string &log_directory, const std::string &log_file_name, const std::string &log_name) {
    _log_directory = log_directory;
    _log_file_name = log_file_name;
    _log_name = log_name;
    _log_file.open(_log_directory + "/" + _log_file_name, std::ios::app);
}

Tintin_reporter::Tintin_reporter(void) {
    _log_directory = "/var/log/matt_daemon";
    _log_file_name = "Matt_daemon.log";
    _log_name = "Matt_daemon";
    if (!std::filesystem::exists(_log_directory)) {
        std::filesystem::create_directories(_log_directory);
    }
    _log_file.open(_log_directory + "/" + _log_file_name, std::ios::app);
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
        _log_file.open(_log_directory + "/" + _log_file_name, std::ios::app);
    }
    return (*this);
}

Tintin_reporter::~Tintin_reporter(void) {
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
    if (!std::filesystem::exists(_log_directory))
        std::filesystem::create_directories(_log_directory);
    _log_file.open(_log_directory + "/" + _log_file_name, std::ios::app);
}

void Tintin_reporter::report(const std::string &message, Log_level level) {
    if (level < 0 || level >= 3)
        throw std::invalid_argument("Invalid log level");
    _log_file << _get_timestamp() << " [" << _log_levels[level] << "] " << _log_name << ": " << message << std::endl;
}