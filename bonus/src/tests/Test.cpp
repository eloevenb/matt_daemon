#include "Test.hpp"

#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <unistd.h>

namespace {

const char *RESET = "\033[0m";
const char *BOLD = "\033[1m";
const char *DIM = "\033[2m";
const char *RED = "\033[31m";
const char *GREEN = "\033[32m";
const char *YELLOW = "\033[33m";
const char *CYAN = "\033[36m";

bool stdout_is_tty() {
    const char *no_color = std::getenv("NO_COLOR");
    if (no_color != nullptr && no_color[0] != '\0')
        return false;
    return isatty(STDOUT_FILENO) == 1;
}

} // namespace

Test::Test(const std::string &suite)
    : _suite(suite), _passed(0), _failed(0), _color(stdout_is_tty()), _summarized(false) {
    std::cout << std::endl
              << paint(BOLD, paint(CYAN, "== " + _suite + " ==")) << std::endl;
}

Test::~Test() {
    if (!_summarized)
        summary();
}

void Test::section(const std::string &name) {
    std::cout << paint(BOLD, "  " + name) << std::endl;
}

void Test::info(const std::string &message) {
    std::cout << paint(DIM, "    [INFO] " + message) << std::endl;
}

void Test::expect(bool cond, const std::string &name) {
    if (cond)
        pass(name);
    else
        fail(name);
}

void Test::expect_eq(const std::vector<uint8_t> &got, const std::vector<uint8_t> &expected,
                     const std::string &name) {
    if (got == expected) {
        pass(name);
        return;
    }
    fail(name);
    std::cout << paint(DIM, "           got:      " + to_hex(got)) << std::endl;
    std::cout << paint(DIM, "           expected: " + to_hex(expected)) << std::endl;
}

int Test::passed() const {
    return _passed;
}

int Test::failed() const {
    return _failed;
}

int Test::result() const {
    return _failed == 0 ? 0 : 1;
}

std::vector<uint8_t> Test::from_hex(const std::string &hex) {
    std::string clean;
    clean.reserve(hex.size());
    for (char c : hex) {
        if (c != ' ' && c != ':' && c != '\n' && c != '\t')
            clean.push_back(c);
    }
    if (clean.size() % 2 != 0)
        throw std::invalid_argument("odd hex length");
    std::vector<uint8_t> out;
    out.reserve(clean.size() / 2);
    for (size_t i = 0; i < clean.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoi(clean.substr(i, 2), nullptr, 16)));
    return out;
}

std::string Test::to_hex(const std::vector<uint8_t> &data) {
    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    for (uint8_t b : data)
        ss << std::setw(2) << static_cast<int>(b);
    return ss.str();
}

std::string Test::paint(const char *code, const std::string &text) const {
    if (!_color)
        return text;
    return std::string(code) + text + RESET;
}

void Test::pass(const std::string &name) {
    _passed++;
    std::cout << "    " << paint(GREEN, "[PASS]") << " " << name << std::endl;
}

void Test::fail(const std::string &name) {
    _failed++;
    std::cout << "    " << paint(RED, "[FAIL]") << " " << name << std::endl;
}

void Test::summary() {
    _summarized = true;
    const char *color = _failed == 0 ? GREEN : YELLOW;
    std::ostringstream ss;
    ss << "  " << _passed << " passed, " << _failed << " failed";
    std::cout << paint(BOLD, paint(color, ss.str())) << std::endl;
}
