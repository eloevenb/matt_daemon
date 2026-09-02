#include "command_tests.hpp"
#include "Command_handler.hpp"
#include "File_io.hpp"
#include "File_message.hpp"
#include "Test.hpp"

#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {

void test_help(Test &t) {
    t.section("help");
    Command_handler handler;
    Command_handler::Result result = handler.handle("help");
    t.expect(result.action == Command_handler::NONE, "help has no side effect");
    t.expect(result.response.find("Available commands:") != std::string::npos, "help lists commands");
    t.expect(result.response.find("quit") != std::string::npos, "help mentions quit");
    t.expect(result.response.find("help") != std::string::npos, "help mentions help");
    t.expect(result.response.find("get") != std::string::npos, "help mentions get");
    t.expect(result.response.find("upload") != std::string::npos, "help mentions upload");
    t.expect(result.response.find("shell") != std::string::npos, "help mentions shell");
}

void test_quit(Test &t) {
    t.section("quit");
    Command_handler handler;
    Command_handler::Result result = handler.handle("quit");
    t.expect(result.action == Command_handler::QUIT, "quit requests shutdown");
    t.expect(result.response.find("shutting down") != std::string::npos, "quit explains shutdown");

    result = handler.handle("  quit  ");
    t.expect(result.action == Command_handler::QUIT, "quit ignores surrounding whitespace");

    result = handler.handle("quit now");
    t.expect(result.action == Command_handler::QUIT, "quit ignores extra arguments");
}

void test_unknown(Test &t) {
    t.section("unknown");
    Command_handler handler;
    Command_handler::Result result = handler.handle("hello");
    t.expect(result.action == Command_handler::NONE, "unknown has no side effect");
    t.expect(result.response.find("Unknown command: hello") != std::string::npos,
             "unknown names the token");
    t.expect(result.response.find("help") != std::string::npos, "unknown points at help");

    result = handler.handle("QUIT");
    t.expect(result.action == Command_handler::NONE, "command names are case-sensitive");

    result = handler.handle("   ");
    t.expect(result.action == Command_handler::NONE, "whitespace-only is unknown");
}

void test_get(Test &t) {
    t.section("get");
    Command_handler handler;
    Command_handler::Result result = handler.handle("get");
    t.expect(result.action == Command_handler::NONE, "get without args has no side effect");
    t.expect(result.response.find("Usage: get") != std::string::npos, "get without args shows usage");

    result = handler.handle("get /tmp/only-one");
    t.expect(result.response.find("Usage: get") != std::string::npos, "get with one arg shows usage");

    result = handler.handle("get /no/such/matt_daemon_file /tmp/out");
    t.expect(result.action == Command_handler::NONE, "missing file has no side effect");
    t.expect(result.response.find("get:") != std::string::npos, "missing file is reported");

    result = handler.handle("get /tmp /tmp/out");
    t.expect(result.action == Command_handler::NONE, "directory has no side effect");
    t.expect(result.response.find("directory") != std::string::npos, "directory is rejected");

    result = handler.handle("get /nope '/tmp/my file'");
    t.expect(result.response.find("Usage:") == std::string::npos, "quoted dest is a single argument");

    const std::string src = "/tmp/matt_daemon_get_src";
    std::string contents = "hello get\nwith binary ";
    contents.push_back('\0');
    contents.push_back('\x01');
    contents.push_back('\x02');
    {
        std::ofstream out(src, std::ios::binary);
        out.write(contents.data(), static_cast<std::streamsize>(contents.size()));
    }
    result = handler.handle("get " + src + " /tmp/matt_daemon_get_dst");
    t.expect(result.action == Command_handler::SEND_FILE, "get existing file");
    t.expect(result.dest_path == "/tmp/matt_daemon_get_dst", "dest path is forwarded");
    t.expect(result.file_name == "matt_daemon_get_src", "source basename is forwarded");
    t.expect(std::string(result.payload.begin(), result.payload.end()) == contents, "payload matches file");
    unlink(src.c_str());

    const std::string empty_src = "/tmp/matt_daemon_get_empty";
    {
        std::ofstream out(empty_src, std::ios::binary);
    }
    result = handler.handle("get " + empty_src + " /tmp/empty_out");
    t.expect(result.action == Command_handler::SEND_FILE, "get empty file");
    t.expect(result.payload.empty(), "empty file has empty payload");
    unlink(empty_src.c_str());
}

void test_upload(Test &t) {
    t.section("upload");
    Command_handler handler;
    Command_handler::Result result = handler.handle("upload");
    t.expect(result.action == Command_handler::NONE, "upload text has no side effect");
    t.expect(result.response.find("Usage: upload") != std::string::npos, "upload shows usage");

    result = handler.handle("upload /tmp/src /tmp/dst");
    t.expect(result.action == Command_handler::NONE, "upload text with args has no side effect");
    t.expect(result.response.find("Usage: upload") != std::string::npos,
             "upload file transfer is client-initiated");
}

void test_shell(Test &t) {
    t.section("shell");
    Command_handler handler;
    Command_handler::Result result = handler.handle("shell");
    t.expect(result.action == Command_handler::START_SHELL, "shell requests a pty session");
    t.expect(result.response.empty(), "shell success has no text payload");

    result = handler.handle("  shell  ");
    t.expect(result.action == Command_handler::START_SHELL, "shell ignores surrounding whitespace");

    result = handler.handle("shell now");
    t.expect(result.action == Command_handler::NONE, "shell with args has no side effect");
    t.expect(result.response.find("Usage: shell") != std::string::npos, "shell with args shows usage");
}

void test_file_sink(Test &t) {
    t.section("file sink");
    const std::string dest = "/tmp/matt_daemon_sink_out";
    unlink(dest.c_str());

    File_sink sink("upload");
    File_message msg;
    msg.dest = dest;
    msg.name = "out";
    msg.total_size = 5;
    msg.last = true;
    msg.data = { 'h', 'e', 'l', 'l', 'o' };

    std::string message;
    t.expect(sink.consume(msg, message), "consume last chunk");
    t.expect(message.find("Saved 5 bytes") != std::string::npos, "saved message");
    t.expect(!sink.active(), "sink is idle after last chunk");

    std::ifstream in(dest, std::ios::binary);
    std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    t.expect(got == "hello", "file contents");
    unlink(dest.c_str());
}

void test_path_matches(Test &t) {
    t.section("path matches");
    char tmpl[] = "/tmp/matt_complete_XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (dir == nullptr) {
        t.expect(false, "mkdtemp");
        return;
    }
    const std::string root = dir;
    mkdir((root + "/ab_dir").c_str(), 0755);
    {
        std::ofstream out(root + "/alpha");
        out << "a";
    }
    {
        std::ofstream out(root + "/beta");
        out << "b";
    }

    std::vector<std::string> matches = list_path_matches(root + "/a");
    t.expect(matches.size() == 2, "two a* matches");
    t.expect(matches[0] == root + "/ab_dir/", "directory gets a trailing slash");
    t.expect(matches[1] == root + "/alpha", "file match");

    matches = list_path_matches(root + "/beta");
    t.expect(matches.size() == 1 && matches[0] == root + "/beta", "exact file");

    std::vector<std::string> decoded;
    t.expect(decode_complete_list(encode_complete_list(matches), decoded) && decoded == matches,
             "complete list round-trip");

    unlink((root + "/alpha").c_str());
    unlink((root + "/beta").c_str());
    rmdir((root + "/ab_dir").c_str());
    rmdir(root.c_str());
}

void test_token_at(Test &t) {
    t.section("token_at");
    size_t index = 99;
    Command_handler::Token tok = Command_handler::token_at("get /var/log", 12, index);
    t.expect(index == 1, "cursor at end of path is first arg");
    t.expect(tok.value == "/var/log", "path token");

    tok = Command_handler::token_at("get /var/log ", 13, index);
    t.expect(index == 2, "trailing space starts second arg");
    t.expect(tok.value.empty(), "empty token");

    tok = Command_handler::token_at("g", 1, index);
    t.expect(index == 0, "partial command");
    t.expect(tok.value == "g", "command text");

    tok = Command_handler::token_at("get \"/tmp/a b\"", 8, index);
    t.expect(index == 1 && tok.value == "/tmp/a b" && tok.quote == '"', "quoted path");
}

void test_file_message(Test &t) {
    t.section("file message");
    File_message msg;
    msg.dest = "/tmp/out";
    msg.name = "hosts";
    msg.total_size = 5;
    msg.last = true;
    msg.data = { 'h', 'e', 'l', 'l', 'o' };

    File_message decoded;
    t.expect(File_message::decode(msg.encode(), decoded), "round-trip decode");
    t.expect(decoded.dest == msg.dest, "dest");
    t.expect(decoded.name == msg.name, "name");
    t.expect(decoded.total_size == msg.total_size, "total_size");
    t.expect(decoded.last == msg.last, "last");
    t.expect(decoded.data == msg.data, "data");

    File_message bad;
    t.expect(!File_message::decode(std::vector<uint8_t>{ 0, 0, 0, 8, 'x' }, bad),
             "truncated payload is rejected");
}

} // namespace

int run_command_tests() {
    Test t("command handler");
    test_help(t);
    test_quit(t);
    test_unknown(t);
    test_get(t);
    test_upload(t);
    test_shell(t);
    test_file_message(t);
    test_file_sink(t);
    test_path_matches(t);
    test_token_at(t);
    return t.result();
}
