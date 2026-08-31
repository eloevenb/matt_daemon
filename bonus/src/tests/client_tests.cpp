#include "client_tests.hpp"
#include "Client.hpp"
#include "Test.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netdb.h>
#include <string>

namespace {

std::string format_address(const struct sockaddr_storage &storage) {
    char addr_str[INET6_ADDRSTRLEN];
    std::memset(addr_str, 0, sizeof(addr_str));
    if (storage.ss_family == AF_INET)
        return inet_ntoa(reinterpret_cast<const struct sockaddr_in *>(&storage)->sin_addr);
    if (storage.ss_family == AF_INET6) {
        inet_ntop(AF_INET6, &reinterpret_cast<const struct sockaddr_in6 *>(&storage)->sin6_addr,
                  addr_str, sizeof(addr_str));
        return addr_str;
    }
    return "unknown family";
}

void expect_resolve(Test &t, const std::string &address, bool should_succeed) {
    struct sockaddr_storage storage;
    std::memset(&storage, 0, sizeof(storage));
    const std::string label = address.empty() ? "(empty)" : address;
    int status = Client::resolve_server_address(address, &storage);
    if (should_succeed) {
        if (status == 0)
            t.expect(true, label + " -> " + format_address(storage));
        else
            t.expect(false, label + " (" + gai_strerror(status) + ")");
        return;
    }
    t.expect(status != 0, label + " is rejected");
}

void test_resolve(Test &t) {
    t.section("resolve_server_address");
    expect_resolve(t, "127.0.0.1", true);
    expect_resolve(t, "::1", true);
    expect_resolve(t, "localhost", true);
    expect_resolve(t, "google.com", true);
    expect_resolve(t, "asdfasdhjfkhasdolfsa.df.asdf.asd.fa.sdf.a", false);
    expect_resolve(t, "", false);
    expect_resolve(t, "127.0.0.1:8080", false);
}

void test_connect(Test &t) {
    t.section("connect");
    Client client;
    int status = client.connect("127.0.0.1", 4242);
    if (status == 0) {
        t.expect(true, "127.0.0.1:4242");
        ssize_t sent = client.send("Hello, world!");
        t.expect(sent >= 0 && static_cast<size_t>(sent) == std::string("Hello, world!").size(),
                 "send Hello, world!");
        return;
    }
    const char *reason = (status == -1) ? strerror(errno) : gai_strerror(status);
    t.info(std::string("127.0.0.1:4242 unavailable (") + reason + ")");
}

} // namespace

int run_client_tests() {
    Test t("client");
    test_resolve(t);
    test_connect(t);
    return t.result();
}
