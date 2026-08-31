#include "../inc/Client.hpp"
#include <iostream>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netdb.h>

static void test_resolve_server_address(std::string server_address) {
    struct sockaddr_storage server_address_storage;
    int status = Client::resolve_server_address(server_address, &server_address_storage);
    if (status != 0) {
        std::cout << "Failed to resolve server address: " << gai_strerror(status) << std::endl;
        return;
    }
    char addr_str[INET6_ADDRSTRLEN];
    memset(addr_str, 0, sizeof(addr_str));
    if (server_address_storage.ss_family == AF_INET) {
        std::cout << "Server address: " << inet_ntoa(((struct sockaddr_in *)&server_address_storage)->sin_addr) << std::endl;
    } else if (server_address_storage.ss_family == AF_INET6) {
        std::cout << "Server address: " << inet_ntop(AF_INET6, &(((struct sockaddr_in6 *)&server_address_storage)->sin6_addr), addr_str, sizeof(addr_str)) << std::endl;
    } else {
        std::cout << "Unknown address family" << std::endl;
    }
}

static void test_connect(std::string server_address, int port) {
    Client client;
    int status = client.connect(server_address, port);
    if (status != 0) {
        if (status == -1) {
            std::cout << "Failed to connect to server: " << strerror(errno) << std::endl;
        } else {
            std::cout << "Failed to connect to server: " << gai_strerror(status) << std::endl;
        }
        return;
    }
    std::cout << "Connected to server" << std::endl;
}

int main(void) {
    test_resolve_server_address("127.0.0.1");
    test_resolve_server_address("::1");
    test_resolve_server_address("localhost");
    test_resolve_server_address("google.com");
    test_resolve_server_address("asdfasdhjfkhasdolfsa.df.asdf.asd.fa.sdf.a");
    test_resolve_server_address("");
    test_resolve_server_address("127.0.0.1:8080");
    test_connect("127.0.0.1", 4242);
    test_connect("::1", 4242);
    test_connect("localhost", 4242);
    test_connect("google.com", 4242);
    test_connect("asdfasdhjfkhasdolfsa.df.asdf.asd.fa.sdf.a", 4242);
    test_connect("", 4242);
    test_connect("127.0.0.1:8080", 4242);
    return (0);
}