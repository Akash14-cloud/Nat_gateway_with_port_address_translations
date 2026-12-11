// internal_client.cpp
// ---------------------------------------------------------------------------
// "Internal" (private-network) client for the NAT/PAT gateway project.
//
//   ./internal_client --proto tcp|udp [--host 127.0.0.1] [--port 8000|8001]
//                     [--msg "Hello from Client 1"] [--hold SECONDS] [--timeout SECONDS]
//
// Sends one message to the gateway, waits for the echo and prints its own
// private (local ephemeral) port next to the public port that the external
// server reports having seen, i.e. the PAT translation. The last line is a
// machine-readable summary used by test.sh:
//
//   RESULT proto=tcp local_port=51234 public_port=40000 echo_ok=1
//
// --hold keeps a TCP connection open afterwards and reports if the gateway
// closes it (e.g. when the PAT mapping hits its idle timeout).
// Exit status: 0 = echo received and verified, 1 = error, 2 = no/invalid reply.
// ---------------------------------------------------------------------------
#include "pat_table.hpp"  // for nat::Endpoint

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <optional>
#include <string>

namespace {

using nat::Endpoint;
using Clock = std::chrono::steady_clock;

struct Options {
    std::string proto;
    std::string host = "127.0.0.1";
    int port = 0;
    std::string msg = "Hello from internal client";
    int hold = 0;
    int timeout = 3;
};

void usage(const char* prog) {
    std::cerr << "Usage: " << prog
              << " --proto tcp|udp [--host IP] [--port N] [--msg TEXT] [--hold SECONDS] [--timeout SECONDS]\n";
}

bool parse_int(const char* s, int lo, int hi, int& out) {
    char* end = nullptr;
    errno = 0;
    const long v = std::strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < lo || v > hi) return false;
    out = static_cast<int>(v);
    return true;
}

bool parse_args(int argc, char** argv, Options& o) {
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (i + 1 >= argc) return false;
        const char* v = argv[++i];
        if (a == "--proto") o.proto = v;
        else if (a == "--host") o.host = v;
        else if (a == "--port") { if (!parse_int(v, 1, 65535, o.port)) return false; }
        else if (a == "--msg") o.msg = v;
        else if (a == "--hold") { if (!parse_int(v, 0, 3600, o.hold)) return false; }
        else if (a == "--timeout") { if (!parse_int(v, 1, 60, o.timeout)) return false; }
        else return false;
    }
    if (o.proto != "tcp" && o.proto != "udp") return false;
    if (o.port == 0) o.port = (o.proto == "tcp") ? 8000 : 8001;
    return !o.msg.empty();
}

double since(Clock::time_point t) { return std::chrono::duration<double>(Clock::now() - t).count(); }

int remaining_ms(Clock::time_point deadline) {
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    return ms > 0 ? static_cast<int>(ms) : 0;
}

// Extract the port from "[External Server saw src A.B.C.D:PORT] ...".
std::optional<int> parse_public_port(const std::string& reply) {
    const std::string tag = "saw src ";
    const auto p = reply.find(tag);
    if (p == std::string::npos) return std::nullopt;
    const auto close_br = reply.find(']', p);
    if (close_br == std::string::npos) return std::nullopt;
    const auto colon = reply.rfind(':', close_br);
    if (colon == std::string::npos || colon < p) return std::nullopt;
    int port = 0;
    if (!parse_int(reply.substr(colon + 1, close_br - colon - 1).c_str(), 1, 65535, port)) return std::nullopt;
    return port;
}

bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

Endpoint local_endpoint(int fd) {
    sockaddr_in sa{};
    socklen_t len = sizeof sa;
    getsockname(fd, reinterpret_cast<sockaddr*>(&sa), &len);
    return Endpoint::from_sockaddr(sa);
}

int report(const Options& o, const Endpoint& local, const std::string& reply) {
    const auto pub = parse_public_port(reply);
    const bool echo_ok = pub.has_value() && ends_with(reply, "] " + o.msg);
    std::cout << "[Client] Reply    : \"" << reply << "\"\n";
    if (pub)
        std::cout << "[Client] PAT      : private " << local.str() << "  ==>  public port " << *pub
                  << " (as observed by external server)\n";
    else
        std::cout << "[Client] PAT      : could not parse translated port from reply\n";
    std::cout << "[Client] Demux    : reply " << (echo_ok ? "carries this client's own message - OK"
                                                         : "does NOT match this client's message - ERROR")
              << "\n";
    std::cout << "RESULT proto=" << o.proto << " local_port=" << local.port
              << " public_port=" << (pub ? *pub : 0) << " echo_ok=" << (echo_ok ? 1 : 0) << "\n";
    return echo_ok ? 0 : 2;
}

int run_tcp(const Options& o, const sockaddr_in& gw) {
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { std::cerr << "socket: " << std::strerror(errno) << "\n"; return 1; }
    if (connect(fd, reinterpret_cast<const sockaddr*>(&gw), sizeof gw) < 0) {
        std::cerr << "[Client] connect to " << Endpoint::from_sockaddr(gw).str() << " failed: " << std::strerror(errno) << "\n";
        close(fd);
        return 1;
    }
    const Endpoint local = local_endpoint(fd);
    std::cout << "[Client] TCP      : private " << local.str() << "  ->  NAT gateway "
              << Endpoint::from_sockaddr(gw).str() << "\n";
    std::cout << "[Client] Sending  : \"" << o.msg << "\"\n";

    std::size_t off = 0;
    while (off < o.msg.size()) {
        const ssize_t n = send(fd, o.msg.data() + off, o.msg.size() - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            std::cerr << "send: " << std::strerror(errno) << "\n";
            close(fd);
            return 1;
        }
        off += static_cast<std::size_t>(n);
    }

    // Read until the full echo ("... ] <msg>") has arrived or the timeout expires.
    std::string reply;
    const auto deadline = Clock::now() + std::chrono::seconds(o.timeout);
    bool peer_closed = false;
    while (!ends_with(reply, "] " + o.msg)) {
        pollfd p{fd, POLLIN, 0};
        const int rc = poll(&p, 1, remaining_ms(deadline));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) break;
        char buf[4096];
        const ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n <= 0) { peer_closed = true; break; }
        reply.append(buf, static_cast<std::size_t>(n));
    }
    if (reply.empty()) {
        std::cout << "[Client] No reply received" << (peer_closed ? " (connection closed)" : " (timeout)") << "\n";
        std::cout << "RESULT proto=tcp local_port=" << local.port << " public_port=0 echo_ok=0\n";
        close(fd);
        return 2;
    }
    const int status = report(o, local, reply);

    if (o.hold > 0 && !peer_closed) {
        std::cout << "[Client] Holding connection open (up to " << o.hold << "s) with no traffic...\n";
        const auto start = Clock::now();
        const auto hold_end = start + std::chrono::seconds(o.hold);
        bool closed = false;
        while (Clock::now() < hold_end) {
            pollfd p{fd, POLLIN, 0};
            const int rc = poll(&p, 1, remaining_ms(hold_end));
            if (rc < 0 && errno == EINTR) continue;
            if (rc <= 0) break;
            char buf[4096];
            const ssize_t n = recv(fd, buf, sizeof buf, 0);
            if (n <= 0) { closed = true; break; }
            std::cout << "[Client] Unexpected data: \"" << std::string(buf, static_cast<std::size_t>(n)) << "\"\n";
        }
        if (closed)
            std::cout << "[Client] Connection closed by gateway after " << std::fixed << std::setprecision(1)
                      << since(start) << "s idle (PAT mapping expired)\n";
        else
            std::cout << "[Client] Hold finished, closing connection\n";
    }
    close(fd);
    return status;
}

int run_udp(const Options& o, const sockaddr_in& gw) {
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { std::cerr << "socket: " << std::strerror(errno) << "\n"; return 1; }
    // connect() on UDP only fixes the peer: the kernel picks the local
    // address/port and only datagrams from the gateway are delivered.
    if (connect(fd, reinterpret_cast<const sockaddr*>(&gw), sizeof gw) < 0 ||
        send(fd, o.msg.data(), o.msg.size(), 0) < 0) {
        std::cerr << "[Client] UDP send to " << Endpoint::from_sockaddr(gw).str() << " failed: " << std::strerror(errno) << "\n";
        close(fd);
        return 1;
    }
    const Endpoint local = local_endpoint(fd);
    std::cout << "[Client] UDP      : private " << local.str() << "  ->  NAT gateway "
              << Endpoint::from_sockaddr(gw).str() << "\n";
    std::cout << "[Client] Sending  : \"" << o.msg << "\"\n";

    const Endpoint gw_ep = Endpoint::from_sockaddr(gw);
    const auto deadline = Clock::now() + std::chrono::seconds(o.timeout);
    for (;;) {
        pollfd p{fd, POLLIN, 0};
        const int rc = poll(&p, 1, remaining_ms(deadline));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) break;
        char buf[65536];
        sockaddr_in src{};
        socklen_t len = sizeof src;
        const ssize_t n = recvfrom(fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&src), &len);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;  // e.g. ECONNREFUSED if the gateway is not running
        }
        if (Endpoint::from_sockaddr(src) != gw_ep) continue;  // only accept replies from the gateway
        close(fd);
        return report(o, local, std::string(buf, static_cast<std::size_t>(n)));
    }
    std::cout << "[Client] No reply received (timeout)\n";
    std::cout << "RESULT proto=udp local_port=" << local.port << " public_port=0 echo_ok=0\n";
    close(fd);
    return 2;
}

}  // namespace

int main(int argc, char** argv) {
    std::cout << std::unitbuf;
    signal(SIGPIPE, SIG_IGN);
    Options o;
    if (!parse_args(argc, argv, o)) {
        usage(argv[0]);
        return 1;
    }
    sockaddr_in gw{};
    gw.sin_family = AF_INET;
    gw.sin_port = htons(static_cast<std::uint16_t>(o.port));
    if (inet_pton(AF_INET, o.host.c_str(), &gw.sin_addr) != 1) {
        std::cerr << "invalid --host " << o.host << "\n";
        return 1;
    }
    return o.proto == "tcp" ? run_tcp(o, gw) : run_udp(o, gw);
}
