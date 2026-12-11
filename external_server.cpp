// external_server.cpp
// ---------------------------------------------------------------------------
// "External" (public-internet) echo server for the NAT/PAT gateway project.
//
// Listens on TCP :9000 and UDP :9001 in a single poll() loop and echoes each
// message back prefixed with the source IP:port it actually observed:
//
//     [External Server saw src 127.0.0.1:40000] Hello
//
// Because clients talk to it through the NAT gateway, the observed port is
// the gateway's translated public PAT port, not the client's private port.
// ---------------------------------------------------------------------------
#include "pat_table.hpp"  // for nat::Endpoint

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace {

using nat::Endpoint;

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

const auto g_start = std::chrono::steady_clock::now();

void log(const std::string& msg) {
    const double t = std::chrono::duration<double>(std::chrono::steady_clock::now() - g_start).count();
    std::cout << "[" << std::fixed << std::setprecision(3) << std::setw(8) << t << "] [EXT] " << msg << '\n';
}

bool parse_u16(const char* s, std::uint16_t& out) {
    char* end = nullptr;
    errno = 0;
    const long v = std::strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 1 || v > 65535) return false;
    out = static_cast<std::uint16_t>(v);
    return true;
}

int make_listener(int type, std::uint16_t port) {
    const int fd = socket(AF_INET, type | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    const int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);
    const int fl = fcntl(fd, F_GETFL, 0);
    if (bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof sa) < 0 ||
        (type == SOCK_STREAM && listen(fd, 64) < 0) || fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        const int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

bool send_all(int fd, const std::string& s) {
    std::size_t off = 0;
    while (off < s.size()) {
        const ssize_t n = send(fd, s.data() + off, s.size() - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    return true;
}

std::string printable(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else out += c;
    }
    return out;
}

std::string make_reply(const Endpoint& src, const std::string& payload) {
    return "[External Server saw src " + src.str() + "] " + payload;
}

}  // namespace

int main(int argc, char** argv) {
    std::cout << std::unitbuf;
    std::uint16_t tcp_port = 9000, udp_port = 9001;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if ((a == "--tcp-port" || a == "--udp-port") && i + 1 < argc) {
            if (!parse_u16(argv[++i], a == "--tcp-port" ? tcp_port : udp_port)) {
                std::cerr << "invalid port for " << a << "\n";
                return 2;
            }
        } else {
            std::cerr << "Usage: " << argv[0] << " [--tcp-port 9000] [--udp-port 9001]\n";
            return 2;
        }
    }

    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);

    const int tcp_l = make_listener(SOCK_STREAM, tcp_port);
    if (tcp_l < 0) { log("cannot listen on TCP :" + std::to_string(tcp_port) + ": " + std::strerror(errno)); return 1; }
    const int udp_s = make_listener(SOCK_DGRAM, udp_port);
    if (udp_s < 0) { log("cannot bind UDP :" + std::to_string(udp_port) + ": " + std::strerror(errno)); close(tcp_l); return 1; }

    log("External echo server ready on TCP :" + std::to_string(tcp_port) + " and UDP :" + std::to_string(udp_port));

    std::map<int, Endpoint> clients;
    std::vector<pollfd> fds;
    char buf[65536];

    while (!g_stop) {
        fds.clear();
        for (const auto& kv : clients) fds.push_back({kv.first, POLLIN, 0});
        fds.push_back({tcp_l, POLLIN, 0});
        fds.push_back({udp_s, POLLIN, 0});

        const int rc = poll(fds.data(), static_cast<nfds_t>(fds.size()), 1000);
        if (rc < 0) {
            if (errno == EINTR) continue;
            log(std::string("poll failed: ") + std::strerror(errno));
            break;
        }
        if (rc == 0) continue;

        for (const pollfd& p : fds) {
            if (p.revents == 0) continue;

            if (p.fd == tcp_l) {
                for (;;) {
                    sockaddr_in peer{};
                    socklen_t len = sizeof peer;
                    const int c = accept4(tcp_l, reinterpret_cast<sockaddr*>(&peer), &len, SOCK_CLOEXEC);
                    if (c < 0) break;
                    clients[c] = Endpoint::from_sockaddr(peer);
                    log("TCP connection from " + clients[c].str());
                }
            } else if (p.fd == udp_s) {
                for (;;) {
                    sockaddr_in peer{};
                    socklen_t len = sizeof peer;
                    const ssize_t n = recvfrom(udp_s, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&peer), &len);
                    if (n < 0) break;
                    const Endpoint src = Endpoint::from_sockaddr(peer);
                    const std::string payload(buf, static_cast<std::size_t>(n));
                    log("UDP datagram from " + src.str() + " : \"" + printable(payload) + "\"");
                    const std::string reply = make_reply(src, payload);
                    sendto(udp_s, reply.data(), reply.size(), 0, reinterpret_cast<sockaddr*>(&peer), len);
                }
            } else {
                auto it = clients.find(p.fd);
                if (it == clients.end()) continue;
                const ssize_t n = recv(p.fd, buf, sizeof buf, 0);
                if (n > 0) {
                    const std::string payload(buf, static_cast<std::size_t>(n));
                    log("TCP data from " + it->second.str() + " : \"" + printable(payload) + "\"");
                    if (!send_all(p.fd, make_reply(it->second, payload))) {
                        log("TCP send to " + it->second.str() + " failed, closing");
                        close(p.fd);
                        clients.erase(it);
                    }
                } else if (n == 0 || (errno != EINTR && errno != EAGAIN)) {
                    log("TCP connection from " + it->second.str() + " closed" +
                        (n < 0 ? std::string(" (") + std::strerror(errno) + ")" : std::string()));
                    close(p.fd);
                    clients.erase(it);
                }
            }
        }
    }

    for (const auto& kv : clients) close(kv.first);
    close(tcp_l);
    close(udp_s);
    log("External echo server stopped");
    return 0;
}
