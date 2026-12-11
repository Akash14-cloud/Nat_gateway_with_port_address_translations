// nat_gateway.cpp
// ---------------------------------------------------------------------------
// User-space NAT gateway with dynamic Port Address Translation (PAT).
//
//   internal clients                 NAT gateway                     external server
//   127.0.0.1:<ephemeral>  --->  [TCP :8000 | UDP :8001]  --->  127.0.0.1:9000 (TCP)
//                                public ports 40000-40050         127.0.0.1:9001 (UDP)
//                                admin: stdin + TCP :8002
//
// One poll() loop (1 s timeout) handles:
//   1. new TCP connections and bidirectional TCP relay,
//   2. UDP datagrams outbound and demultiplexing of return datagrams,
//   3. idle-timeout expiry and return of public ports to the pool,
//   4. admin commands ("table", "stats", "help") on stdin and on TCP :8002.
//
// No root, no kernel changes: everything uses non-privileged ports.
// ---------------------------------------------------------------------------
#include "pat_table.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#if defined(__linux__)
#include <linux/sockios.h>  // SIOCOUTQ
#endif

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {

using nat::Endpoint;
using nat::Mapping;
using nat::PatTable;
using nat::Proto;
using nat::RemoveReason;

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

const auto g_start = std::chrono::steady_clock::now();

void log(const std::string& msg) {
    const double t = std::chrono::duration<double>(std::chrono::steady_clock::now() - g_start).count();
    std::cout << "[" << std::fixed << std::setprecision(3) << std::setw(8) << t << "] [NAT] " << msg << '\n';
}

std::string errstr() { return std::strerror(errno); }

struct Config {
    std::uint16_t tcp_port = 8000;
    std::uint16_t udp_port = 8001;
    std::uint16_t admin_port = 8002;
    std::string ext_host = "127.0.0.1";
    std::uint16_t ext_tcp = 9000;
    std::uint16_t ext_udp = 9001;
    std::uint16_t pool_lo = 40000;
    std::uint16_t pool_hi = 40050;
    int idle = 10;
};

bool parse_u16(const char* s, std::uint16_t& out) {
    char* end = nullptr;
    errno = 0;
    const long v = std::strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 1 || v > 65535) return false;
    out = static_cast<std::uint16_t>(v);
    return true;
}

void usage(const char* prog) {
    std::cerr << "Usage: " << prog << " [options]\n"
              << "  --tcp-port N     internal TCP listen port      (default 8000)\n"
              << "  --udp-port N     internal UDP listen port      (default 8001)\n"
              << "  --admin-port N   admin TCP port on 127.0.0.1   (default 8002)\n"
              << "  --ext-host IP    external server IPv4 address  (default 127.0.0.1)\n"
              << "  --ext-tcp N      external TCP port             (default 9000)\n"
              << "  --ext-udp N      external UDP port             (default 9001)\n"
              << "  --pool LO-HI     public port pool              (default 40000-40050)\n"
              << "  --idle SECONDS   mapping idle timeout          (default 10)\n";
}

bool parse_args(int argc, char** argv, Config& c) {
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "-h" || a == "--help") return false;
        if (i + 1 >= argc) { std::cerr << "missing value for " << a << "\n"; return false; }
        const char* v = argv[++i];
        bool ok = true;
        if (a == "--tcp-port") ok = parse_u16(v, c.tcp_port);
        else if (a == "--udp-port") ok = parse_u16(v, c.udp_port);
        else if (a == "--admin-port") ok = parse_u16(v, c.admin_port);
        else if (a == "--ext-host") c.ext_host = v;
        else if (a == "--ext-tcp") ok = parse_u16(v, c.ext_tcp);
        else if (a == "--ext-udp") ok = parse_u16(v, c.ext_udp);
        else if (a == "--pool") {
            const std::string s = v;
            const auto dash = s.find('-');
            ok = dash != std::string::npos && parse_u16(s.substr(0, dash).c_str(), c.pool_lo) &&
                 parse_u16(s.substr(dash + 1).c_str(), c.pool_hi) && c.pool_lo <= c.pool_hi;
        } else if (a == "--idle") {
            char* end = nullptr;
            const long n = std::strtol(v, &end, 10);
            ok = end != v && *end == '\0' && n >= 1 && n <= 86400;
            c.idle = static_cast<int>(n);
        } else {
            std::cerr << "unknown option " << a << "\n";
            return false;
        }
        if (!ok) { std::cerr << "invalid value for " << a << ": " << v << "\n"; return false; }
    }
    return true;
}

bool set_nonblocking(int fd) {
    const int fl = fcntl(fd, F_GETFL, 0);
    return fl >= 0 && fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0;
}

sockaddr_in make_addr(std::uint32_t ip_net, std::uint16_t port) {
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = ip_net;
    sa.sin_port = htons(port);
    return sa;
}

int make_listener(int type, std::uint32_t ip_net, std::uint16_t port) {
    const int fd = socket(AF_INET, type | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    const int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    const sockaddr_in sa = make_addr(ip_net, port);
    if (bind(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof sa) < 0 ||
        (type == SOCK_STREAM && listen(fd, 64) < 0) || !set_nonblocking(fd)) {
        const int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

bool send_all(int fd, const char* data, std::size_t len) {
    std::size_t off = 0;
    while (off < len) {
        const ssize_t n = send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    return true;
}

std::string trim_lower(const std::string& s) {
    std::size_t b = 0, e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    std::string out = s.substr(b, e - b);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return out;
}

// ===========================================================================
class Gateway {
public:
    explicit Gateway(const Config& c)
        : cfg_(c), pat_(c.pool_lo, c.pool_hi, std::chrono::seconds(c.idle)) {}

    ~Gateway() { shutdown(); }

    bool init() {
        in_addr ext{};
        if (inet_pton(AF_INET, cfg_.ext_host.c_str(), &ext) != 1) {
            std::cerr << "invalid --ext-host " << cfg_.ext_host << "\n";
            return false;
        }
        ext_tcp_ = Endpoint{ext.s_addr, cfg_.ext_tcp};
        ext_udp_ = Endpoint{ext.s_addr, cfg_.ext_udp};

        // If stdin is not open, park /dev/null on fd 0 so no socket ever gets
        // fd 0 (we test fd==STDIN_FILENO when dispatching events).
        if (fcntl(STDIN_FILENO, F_GETFD) < 0) {
            const int dn = open("/dev/null", O_RDONLY);
            if (dn > STDIN_FILENO) { dup2(dn, STDIN_FILENO); close(dn); }
            stdin_open_ = false;
        }

        tcp_listen_ = make_listener(SOCK_STREAM, htonl(INADDR_ANY), cfg_.tcp_port);
        if (tcp_listen_ < 0) { log("cannot listen on TCP :" + std::to_string(cfg_.tcp_port) + ": " + errstr()); return false; }
        udp_in_ = make_listener(SOCK_DGRAM, htonl(INADDR_ANY), cfg_.udp_port);
        if (udp_in_ < 0) { log("cannot bind UDP :" + std::to_string(cfg_.udp_port) + ": " + errstr()); return false; }
        admin_listen_ = make_listener(SOCK_STREAM, htonl(INADDR_LOOPBACK), cfg_.admin_port);
        if (admin_listen_ < 0) { log("cannot listen on admin TCP :" + std::to_string(cfg_.admin_port) + ": " + errstr()); return false; }

        log("Internal side : TCP :" + std::to_string(cfg_.tcp_port) + "   UDP :" + std::to_string(cfg_.udp_port));
        log("External side : TCP " + ext_tcp_.str() + "   UDP " + ext_udp_.str());
        log("PAT pool      : " + std::to_string(cfg_.pool_lo) + "-" + std::to_string(cfg_.pool_hi) +
            " (" + std::to_string(pat_.pool_size()) + " ports per protocol), idle timeout " +
            std::to_string(cfg_.idle) + "s");
        log("Admin         : stdin and TCP 127.0.0.1:" + std::to_string(cfg_.admin_port) +
            "  (commands: table | stats | help)");
        log("Gateway ready");
        return true;
    }

    void run() {
        std::vector<pollfd> fds;
        while (!g_stop) {
            fds.clear();
            // Order matters: data sockets first, listeners last. Any fd closed
            // while handling this batch can only be re-used by an accept()/
            // socket() call in the listener phase, after its stale entry has
            // already been visited, so a stale revents is never misapplied.
            for (const auto& kv : pat_.mappings()) {
                if (kv.second.inside_fd >= 0) fds.push_back({kv.second.inside_fd, POLLIN, 0});
                fds.push_back({kv.second.outside_fd, POLLIN, 0});
            }
            for (const auto& kv : admin_clients_) fds.push_back({kv.first, POLLIN, 0});
            fds.push_back({tcp_listen_, POLLIN, 0});
            fds.push_back({udp_in_, POLLIN, 0});
            fds.push_back({admin_listen_, POLLIN, 0});
            if (stdin_open_) fds.push_back({STDIN_FILENO, POLLIN, 0});

            const int rc = poll(fds.data(), static_cast<nfds_t>(fds.size()), 1000);
            if (rc < 0) {
                if (errno == EINTR) continue;
                log("poll failed: " + errstr());
                break;
            }

            // Expire first, so an admin query arriving now never shows a
            // mapping that is already past its idle timeout.
            expire_idle();
            if (rc == 0) continue;

            for (const pollfd& p : fds) {
                if (p.revents == 0) continue;
                if (p.fd == tcp_listen_) handle_tcp_accept();
                else if (p.fd == udp_in_) handle_udp_inbound();
                else if (p.fd == admin_listen_) handle_admin_accept();
                else if (p.fd == STDIN_FILENO && stdin_open_) handle_stdin();
                else if (admin_clients_.count(p.fd) != 0) handle_admin_client(p.fd);
                else handle_mapping_event(p.fd, p.revents);
            }
        }
    }

    void shutdown() {
        if (shut_) return;
        shut_ = true;
        std::vector<std::uint64_t> ids;
        for (const auto& kv : pat_.mappings()) ids.push_back(kv.first);
        for (auto id : ids) close_mapping(id, RemoveReason::Closed, "gateway shutting down");
        for (const auto& kv : admin_clients_) close(kv.first);
        admin_clients_.clear();
        for (int fd : {tcp_listen_, udp_in_, admin_listen_})
            if (fd >= 0) close(fd);
        tcp_listen_ = udp_in_ = admin_listen_ = -1;
        log("Gateway stopped. Final statistics:");
        std::cout << pat_.render_stats();
    }

private:
    // ----------------------------------------------------------------- TCP
    void handle_tcp_accept() {
        for (;;) {
            sockaddr_in peer{};
            socklen_t len = sizeof peer;
            const int cfd = accept4(tcp_listen_, reinterpret_cast<sockaddr*>(&peer), &len, SOCK_CLOEXEC);
            if (cfd < 0) {
                if (errno == EINTR) continue;
                if (errno != EAGAIN && errno != EWOULDBLOCK) log("accept failed: " + errstr());
                return;
            }
            const Endpoint internal = Endpoint::from_sockaddr(peer);

            std::set<std::uint16_t> busy;  // ports the OS refused (in use / TIME_WAIT)
            std::uint16_t port = 0;
            int ofd = -1;
            std::string failure = "PAT pool exhausted";
            for (;;) {
                const auto p = pat_.allocate_port(Proto::TCP, busy);
                if (!p) break;
                const int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
                if (s < 0) { pat_.release_port(Proto::TCP, *p); failure = "socket(): " + errstr(); break; }
                const int one = 1;
                setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
                const sockaddr_in local = make_addr(htonl(INADDR_ANY), *p);
                if (bind(s, reinterpret_cast<const sockaddr*>(&local), sizeof local) < 0) {
                    log("public TCP port " + std::to_string(*p) + " unavailable (" + errstr() + "), trying next");
                    close(s);
                    busy.insert(*p);
                    continue;
                }
                const sockaddr_in ext = ext_tcp_.to_sockaddr();
                if (connect(s, reinterpret_cast<const sockaddr*>(&ext), sizeof ext) == 0) {
                    ofd = s;
                    port = *p;
                    break;
                }
                const int e = errno;
                close(s);
                if (e == EADDRNOTAVAIL || e == EADDRINUSE) {  // same 4-tuple still in TIME_WAIT
                    log("public TCP port " + std::to_string(*p) + " still in TIME_WAIT, trying next");
                    busy.insert(*p);
                    continue;
                }
                pat_.release_port(Proto::TCP, *p);
                failure = "connect to external " + ext_tcp_.str() + " failed: " + std::strerror(e);
                break;
            }
            for (auto b : busy) pat_.release_port(Proto::TCP, b);

            if (ofd < 0) {
                log("TCP DROP  " + internal.str() + " : " + failure);
                close(cfd);
                continue;
            }
            pat_.add(Proto::TCP, internal, port, ext_tcp_, cfd, ofd);
            log("TCP NEW   " + internal.str() + "  ==>  public :" + std::to_string(port) + "  ==>  " +
                ext_tcp_.str() + "   [TCP pool " + std::to_string(pat_.free_count(Proto::TCP)) + "/" +
                std::to_string(pat_.pool_size()) + " free]");
        }
    }

    // ----------------------------------------------------------------- UDP
    void handle_udp_inbound() {
        char buf[65536];
        for (;;) {
            sockaddr_in src{};
            socklen_t len = sizeof src;
            const ssize_t n = recvfrom(udp_in_, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&src), &len);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno != EAGAIN && errno != EWOULDBLOCK) log("UDP recvfrom failed: " + errstr());
                return;
            }
            const Endpoint internal = Endpoint::from_sockaddr(src);
            Mapping* m = pat_.find_by_internal(Proto::UDP, internal);
            if (m == nullptr) {
                m = create_udp_mapping(internal);
                if (m == nullptr) continue;
            }
            const sockaddr_in ext = m->external.to_sockaddr();
            const std::size_t len_out = static_cast<std::size_t>(n);
            if (sendto(m->outside_fd, buf, len_out, 0, reinterpret_cast<const sockaddr*>(&ext), sizeof ext) < 0) {
                log("UDP forward from " + internal.str() + " failed: " + errstr());
                continue;
            }
            pat_.touch(*m, len_out, true);
            log("UDP OUT   " + internal.str() + "  ->  :" + std::to_string(m->public_port) + "  ->  " +
                m->external.str() + "  (" + std::to_string(n) + " bytes)");
        }
    }

    Mapping* create_udp_mapping(const Endpoint& internal) {
        std::set<std::uint16_t> busy;
        Mapping* m = nullptr;
        std::string failure = "PAT pool exhausted";
        for (;;) {
            const auto p = pat_.allocate_port(Proto::UDP, busy);
            if (!p) break;
            // No SO_REUSEADDR on UDP: on Linux it would let two sockets share a port.
            const int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (s < 0) { pat_.release_port(Proto::UDP, *p); failure = "socket(): " + errstr(); break; }
            const sockaddr_in local = make_addr(htonl(INADDR_ANY), *p);
            if (bind(s, reinterpret_cast<const sockaddr*>(&local), sizeof local) < 0 || !set_nonblocking(s)) {
                log("public UDP port " + std::to_string(*p) + " unavailable (" + errstr() + "), trying next");
                close(s);
                busy.insert(*p);
                continue;
            }
            m = &pat_.add(Proto::UDP, internal, *p, ext_udp_, -1, s);
            break;
        }
        for (auto b : busy) pat_.release_port(Proto::UDP, b);
        if (m == nullptr) {
            log("UDP DROP  " + internal.str() + " : " + failure);
            return nullptr;
        }
        log("UDP NEW   " + internal.str() + "  ==>  public :" + std::to_string(m->public_port) + "  ==>  " +
            ext_udp_.str() + "   [UDP pool " + std::to_string(pat_.free_count(Proto::UDP)) + "/" +
            std::to_string(pat_.pool_size()) + " free]");
        return m;
    }

    // -------------------------------------------------- relay / demultiplex
    void handle_mapping_event(int fd, short revents) {
        Mapping* m = pat_.find_by_fd(fd);
        if (m == nullptr) return;  // mapping removed earlier in this batch
        const std::uint64_t id = m->id;
        if (revents & POLLNVAL) {
            close_mapping(id, RemoveReason::Closed, "invalid descriptor");
            return;
        }
        char buf[65536];

        if (m->proto == Proto::TCP) {
            const bool from_inside = (fd == m->inside_fd);
            const int dst = from_inside ? m->outside_fd : m->inside_fd;
            const ssize_t n = recv(fd, buf, sizeof buf, 0);
            if (n > 0) {
                const std::size_t len = static_cast<std::size_t>(n);
                if (!send_all(dst, buf, len)) {
                    close_mapping(id, RemoveReason::Closed, std::string("relay send failed: ") + errstr());
                    return;
                }
                pat_.touch(*m, len, from_inside);
                if (from_inside)
                    log("TCP OUT   " + m->internal.str() + "  ->  :" + std::to_string(m->public_port) +
                        "  ->  " + m->external.str() + "  (" + std::to_string(n) + " bytes)");
                else
                    log("TCP IN    " + m->external.str() + "  ->  :" + std::to_string(m->public_port) +
                        "  =>  " + m->internal.str() + "  (" + std::to_string(n) + " bytes, demuxed)");
            } else if (n == 0) {
                close_mapping(id, RemoveReason::Closed,
                              from_inside ? "internal client closed connection" : "external server closed connection");
            } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                close_mapping(id, RemoveReason::Closed, std::string("recv error: ") + errstr());
            }
            return;
        }

        // UDP: datagram arrived on a public port -> demultiplex to its internal owner.
        sockaddr_in src{};
        socklen_t slen = sizeof src;
        const ssize_t n = recvfrom(fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&src), &slen);
        if (n < 0) return;
        const Endpoint from = Endpoint::from_sockaddr(src);
        if (from != m->external) {  // endpoint-dependent filtering, like a real NAT
            log("UDP DROP  unsolicited datagram from " + from.str() + " to public :" + std::to_string(m->public_port));
            return;
        }
        const sockaddr_in dst = m->internal.to_sockaddr();
        const std::size_t len = static_cast<std::size_t>(n);
        if (sendto(udp_in_, buf, len, 0, reinterpret_cast<const sockaddr*>(&dst), sizeof dst) < 0) {
            log("UDP return to " + m->internal.str() + " failed: " + errstr());
            return;
        }
        pat_.touch(*m, len, false);
        log("UDP IN    " + from.str() + "  ->  :" + std::to_string(m->public_port) + "  =>  " +
            m->internal.str() + "  (" + std::to_string(n) + " bytes, demuxed)");
    }

    void close_mapping(std::uint64_t id, RemoveReason why, const std::string& reason) {
        Mapping* live = pat_.get(id);
        if (live == nullptr) return;
        const double idle = PatTable::idle_seconds(*live, PatTable::Clock::now());
        const auto m = pat_.remove(id, why);
        if (!m) return;
        if (m->proto == Proto::TCP && m->outside_fd >= 0 && abortive_close_ok(m->outside_fd, why)) {
            // Abortive close (RST) on the public side. A kernel NAT keeps no
            // TIME_WAIT state of its own on a translated port; doing the same
            // here lets the port be handed out again immediately.
            linger lg{1, 0};
            setsockopt(m->outside_fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
        }
        if (m->inside_fd >= 0) close(m->inside_fd);
        if (m->outside_fd >= 0) close(m->outside_fd);

        std::ostringstream os;
        os << nat::proto_name(m->proto) << (why == RemoveReason::Expired ? " EXPIRE" : " CLOSE ") << "  "
           << m->internal.str() << "  <=>  public :" << m->public_port << "  (";
        if (why == RemoveReason::Expired)
            os << "idle " << std::fixed << std::setprecision(1) << idle << "s >= " << cfg_.idle << "s";
        else
            os << reason;
        os << ", in/out " << m->bytes_in << "/" << m->bytes_out << " B)  -> port " << m->public_port
           << " returned to " << nat::proto_name(m->proto) << " pool [" << pat_.free_count(m->proto) << "/"
           << pat_.pool_size() << " free]";
        log(os.str());
    }

    // RST is safe only if no relayed bytes are still waiting in the send
    // queue (otherwise they would be discarded). Expired mappings are idle,
    // so their queue is empty by definition.
    static bool abortive_close_ok(int fd, RemoveReason why) {
        if (why == RemoveReason::Expired) return true;
#if defined(SIOCOUTQ)
        int pending = -1;
        return ioctl(fd, SIOCOUTQ, &pending) == 0 && pending == 0;
#else
        return false;
#endif
    }

    void expire_idle() {
        for (auto id : pat_.expired(PatTable::Clock::now()))
            close_mapping(id, RemoveReason::Expired, "idle timeout");
    }

    // --------------------------------------------------------------- admin
    std::string execute(const std::string& raw) {
        const std::string cmd = trim_lower(raw);
        if (cmd == "table" || cmd == "show" || cmd == "t") return pat_.render_table();
        if (cmd == "stats" || cmd == "s") return pat_.render_stats();
        if (cmd == "help" || cmd == "?" || cmd.empty())
            return "Commands:\n  table   print the live PAT translation table\n"
                   "  stats   print gateway counters\n  help    this message\n";
        return "unknown command '" + cmd + "' (try: table | stats | help)\n";
    }

    void handle_admin_accept() {
        for (;;) {
            sockaddr_in peer{};
            socklen_t len = sizeof peer;
            const int fd = accept4(admin_listen_, reinterpret_cast<sockaddr*>(&peer), &len, SOCK_CLOEXEC);
            if (fd < 0) {
                if (errno == EINTR) continue;
                if (errno != EAGAIN && errno != EWOULDBLOCK) log("admin accept failed: " + errstr());
                return;
            }
            admin_clients_[fd] = AdminClient{Endpoint::from_sockaddr(peer), {}};
        }
    }

    void handle_admin_client(int fd) {
        auto it = admin_clients_.find(fd);
        if (it == admin_clients_.end()) return;
        char buf[512];
        const ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < 0 && errno == EINTR) return;
        if (n > 0) it->second.buf.append(buf, static_cast<std::size_t>(n));
        const auto nl = it->second.buf.find('\n');
        const bool eof = (n <= 0);
        if (nl == std::string::npos && !eof && it->second.buf.size() < 256) return;  // wait for full line

        const std::string line = it->second.buf.substr(0, nl == std::string::npos ? it->second.buf.size() : nl);
        if (!(eof && trim_lower(line).empty() && it->second.buf.empty())) {
            log("admin query '" + trim_lower(line) + "' from " + it->second.peer.str());
            const std::string resp = execute(line);
            send_all(fd, resp.data(), resp.size());
        }
        close(fd);
        admin_clients_.erase(it);
    }

    void handle_stdin() {
        char buf[512];
        const ssize_t n = read(STDIN_FILENO, buf, sizeof buf);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) return;
            stdin_open_ = false;  // keep fd 0 open (see init); just stop polling it
            log("stdin closed - admin commands remain available on TCP port " + std::to_string(cfg_.admin_port));
            return;
        }
        stdin_buf_.append(buf, static_cast<std::size_t>(n));
        std::size_t nl;
        while ((nl = stdin_buf_.find('\n')) != std::string::npos) {
            const std::string line = stdin_buf_.substr(0, nl);
            stdin_buf_.erase(0, nl + 1);
            std::cout << execute(line);
        }
        if (stdin_buf_.size() > 4096) stdin_buf_.clear();
    }

    struct AdminClient {
        Endpoint peer;
        std::string buf;
    };

    Config cfg_;
    PatTable pat_;
    Endpoint ext_tcp_, ext_udp_;
    int tcp_listen_ = -1, udp_in_ = -1, admin_listen_ = -1;
    bool stdin_open_ = true;
    bool shut_ = false;
    std::string stdin_buf_;
    std::map<int, AdminClient> admin_clients_;
};

}  // namespace

int main(int argc, char** argv) {
    std::cout << std::unitbuf;  // line-by-line logs even when redirected to a file
    Config cfg;
    if (!parse_args(argc, argv, cfg)) {
        usage(argv[0]);
        return 2;
    }

    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;  // no SA_RESTART: let poll() return EINTR
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);

    Gateway gw(cfg);
    if (!gw.init()) return 1;
    gw.run();
    gw.shutdown();
    return 0;
}
