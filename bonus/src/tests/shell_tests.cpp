#include "shell_tests.hpp"
#include "Pty.hpp"
#include "Pty_message.hpp"
#include "Test.hpp"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/select.h>
#include <unistd.h>
#include <vector>

namespace {

bool wait_readable(int fd, int timeout_ms) {
    fd_set readfds;
    struct timeval tv;

    FD_ZERO(&readfds);
    FD_SET(fd, &readfds);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    int n = select(fd + 1, &readfds, NULL, NULL, &tv);
    return (n > 0 && FD_ISSET(fd, &readfds));
}

std::string read_until(Pty &pty, const std::string &needle, int timeout_ms) {
    std::string out;
    char buf[256];

    while (out.find(needle) == std::string::npos) {
        if (!wait_readable(pty.master_fd(), timeout_ms))
            break;
        ssize_t n = pty.read_data(buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            break;
        }
        if (n == 0)
            break;
        out.append(buf, static_cast<size_t>(n));
    }
    return (out);
}

void test_pty_message(Test &t) {
    t.section("pty message");
    Pty_message msg;
    msg.kind = Pty_message::START;
    msg.rows = 24;
    msg.cols = 80;

    Pty_message decoded;
    t.expect(Pty_message::decode(msg.encode(), decoded), "start round-trip");
    t.expect(decoded.kind == Pty_message::START, "start kind");
    t.expect(decoded.rows == 24 && decoded.cols == 80, "start size");

    msg = Pty_message();
    msg.kind = Pty_message::DATA;
    msg.data = { 'h', 'i', '\n' };
    t.expect(Pty_message::decode(msg.encode(), decoded), "data round-trip");
    t.expect(decoded.kind == Pty_message::DATA && decoded.data == msg.data, "data payload");

    msg = Pty_message();
    msg.kind = Pty_message::END;
    t.expect(Pty_message::decode(msg.encode(), decoded) && decoded.kind == Pty_message::END,
             "end round-trip");

    msg = Pty_message();
    msg.kind = Pty_message::WINCH;
    msg.rows = 30;
    msg.cols = 120;
    t.expect(Pty_message::decode(msg.encode(), decoded), "winch round-trip");
    t.expect(decoded.rows == 30 && decoded.cols == 120, "winch size");

    t.expect(!Pty_message::decode(std::vector<uint8_t>(), decoded), "empty payload is rejected");
    t.expect(!Pty_message::decode(std::vector<uint8_t>{ 9 }, decoded), "unknown kind is rejected");
    t.expect(!Pty_message::decode(std::vector<uint8_t>{ Pty_message::WINCH, 0 }, decoded),
             "truncated winch is rejected");
}

void test_resolve_binary(Test &t) {
    t.section("resolve binary");
    const char *old = getenv("MATT_SHELL");
    std::string saved = old ? old : "";
    setenv("MATT_SHELL", "/tmp/matt_test_shell", 1);
    t.expect_eq(Pty::resolve_binary(), std::string("/tmp/matt_test_shell"), "MATT_SHELL wins");
    if (old != nullptr)
        setenv("MATT_SHELL", saved.c_str(), 1);
    else
        unsetenv("MATT_SHELL");
}

void test_pty_spawn(Test &t) {
    t.section("pty spawn");
    Pty pty;
    std::string error;
    t.expect(pty.start("/bin/sh", { "-c", "printf 'hello-pty\\n'" }, error),
             error.empty() ? "start /bin/sh -c" : error);
    if (!pty.active())
        return;
    std::string out = read_until(pty, "hello-pty", 2000);
    t.expect(out.find("hello-pty") != std::string::npos, "reads child output from the master");
    t.expect(pty.set_size(24, 80), "set_size on a live pty");
    pty.stop();
    t.expect(!pty.active(), "stop closes the master");
}

void test_pty_write(Test &t) {
    t.section("pty write");
    Pty pty;
    std::string error;
    t.expect(pty.start("/bin/sh", { "-c", "read line; printf 'got:%s\\n' \"$line\"" }, error),
             error.empty() ? "start reader" : error);
    if (!pty.active())
        return;
    t.expect(pty.write_data("abc\n", 4), "write to master");
    std::string out = read_until(pty, "got:abc", 2000);
    t.expect(out.find("got:abc") != std::string::npos, "child sees written input");
    pty.stop();
}

} // namespace

int run_shell_tests(void) {
    Test t("shell pty");
    test_pty_message(t);
    test_resolve_binary(t);
    test_pty_spawn(t);
    test_pty_write(t);
    return t.result();
}
