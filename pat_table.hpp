// pat_table.hpp
// ---------------------------------------------------------------------------
// Dynamic Port Address Translation (PAT) table for the user-space NAT gateway.
//
// Course : 25CSE153 Computer Networks
// Topic  : NAT / PAT (Module 4), multiplexing & demultiplexing with port
//          numbers over TCP/UDP sockets (Module 3).
//
// The table owns:
//   * one public-port pool per transport protocol (TCP and UDP have separate
//     port namespaces, exactly like a real kernel conntrack/iptables NAT),
//   * the set of active translations (internal endpoint <-> public port <->
//     external endpoint),
//   * three lookup indexes: by internal endpoint (outbound demux), by public
//     port (inbound demux) and by socket fd (event-loop dispatch),
//   * byte counters, idle-timeout scanning and an ASCII table renderer.
//
// It contains no socket calls; the gateway owns all file descriptors.
// ---------------------------------------------------------------------------
#ifndef PAT_TABLE_HPP
#define PAT_TABLE_HPP

#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace nat {

enum class Proto : std::uint8_t { TCP = 0, UDP = 1 };

inline const char* proto_name(Proto p) { return p == Proto::TCP ? "TCP" : "UDP"; }

// An IPv4 transport endpoint. IP is kept in network byte order (as in
// sockaddr_in), port in host byte order (for readability and printing).
struct Endpoint {
    std::uint32_t ip = 0;
    std::uint16_t port = 0;

    static Endpoint from_sockaddr(const sockaddr_in& sa) {
        return Endpoint{sa.sin_addr.s_addr, ntohs(sa.sin_port)};
    }

    sockaddr_in to_sockaddr() const {
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = ip;
        sa.sin_port = htons(port);
        return sa;
    }

    std::string ip_str() const {
        char buf[INET_ADDRSTRLEN] = {0};
        in_addr a{};
        a.s_addr = ip;
        if (inet_ntop(AF_INET, &a, buf, sizeof buf) == nullptr) return "?";
        return buf;
    }

    std::string str() const { return ip_str() + ":" + std::to_string(port); }

    bool operator==(const Endpoint& o) const { return ip == o.ip && port == o.port; }
    bool operator!=(const Endpoint& o) const { return !(*this == o); }
};

enum class MapState : std::uint8_t { Established, Active };

inline const char* state_name(MapState s) {
    return s == MapState::Established ? "ESTABLISHED" : "ACTIVE";
}

enum class RemoveReason : std::uint8_t { Closed, Expired };

struct Mapping {
    std::uint64_t id = 0;
    Proto proto = Proto::TCP;
    Endpoint internal;              // private client endpoint
    std::uint16_t public_port = 0;  // translated source port on the public side
    Endpoint external;              // destination server endpoint
    std::uint64_t bytes_in = 0;     // external -> internal
    std::uint64_t bytes_out = 0;    // internal -> external
    std::chrono::steady_clock::time_point created{};
    std::chrono::steady_clock::time_point last_active{};
    MapState state = MapState::Active;
    int inside_fd = -1;   // TCP: accepted socket from the internal client (-1 for UDP)
    int outside_fd = -1;  // socket bound to the public port
};

class PatTable {
public:
    using Clock = std::chrono::steady_clock;

    PatTable(std::uint16_t lo, std::uint16_t hi, std::chrono::seconds idle_timeout)
        : lo_(lo), hi_(hi), idle_(idle_timeout) {
        for (std::uint32_t p = lo; p <= hi; ++p) {
            free_[0].insert(static_cast<std::uint16_t>(p));
            free_[1].insert(static_cast<std::uint16_t>(p));
        }
    }

    // ---------------------------------------------------------------- pool
    // Returns the lowest free public port for the protocol, skipping any in
    // `exclude` (ports the caller already found busy at the OS level).
    std::optional<std::uint16_t> allocate_port(Proto p, const std::set<std::uint16_t>& exclude = {}) {
        auto& pool = free_[idx(p)];
        for (auto it = pool.begin(); it != pool.end(); ++it) {
            if (exclude.count(*it) != 0) continue;
            const std::uint16_t port = *it;
            pool.erase(it);
            return port;
        }
        return std::nullopt;
    }

    // Give back a port that was allocated but never turned into a mapping.
    void release_port(Proto p, std::uint16_t port) {
        if (port >= lo_ && port <= hi_) free_[idx(p)].insert(port);
    }

    std::size_t pool_size() const { return static_cast<std::size_t>(hi_) - lo_ + 1; }
    std::size_t free_count(Proto p) const { return free_[idx(p)].size(); }
    std::uint16_t pool_lo() const { return lo_; }
    std::uint16_t pool_hi() const { return hi_; }
    std::chrono::seconds idle_timeout() const { return idle_; }

    // ------------------------------------------------------------ mappings
    Mapping& add(Proto p, const Endpoint& internal, std::uint16_t public_port,
                 const Endpoint& external, int inside_fd, int outside_fd) {
        Mapping m;
        m.id = next_id_++;
        m.proto = p;
        m.internal = internal;
        m.public_port = public_port;
        m.external = external;
        m.created = m.last_active = Clock::now();
        m.state = (p == Proto::TCP) ? MapState::Established : MapState::Active;
        m.inside_fd = inside_fd;
        m.outside_fd = outside_fd;

        auto res = maps_.emplace(m.id, m);
        by_internal_[ikey(p, internal)] = m.id;
        by_public_[pkey(p, public_port)] = m.id;
        if (inside_fd >= 0) by_fd_[inside_fd] = m.id;
        if (outside_fd >= 0) by_fd_[outside_fd] = m.id;
        ++created_total_;
        return res.first->second;
    }

    Mapping* get(std::uint64_t id) {
        auto it = maps_.find(id);
        return it == maps_.end() ? nullptr : &it->second;
    }

    Mapping* find_by_internal(Proto p, const Endpoint& e) { return lookup(by_internal_, ikey(p, e)); }
    Mapping* find_by_public(Proto p, std::uint16_t port) { return lookup(by_public_, pkey(p, port)); }

    Mapping* find_by_fd(int fd) {
        auto it = by_fd_.find(fd);
        return it == by_fd_.end() ? nullptr : get(it->second);
    }

    // Account traffic and refresh the idle timer.
    void touch(Mapping& m, std::size_t bytes, bool outbound) {
        if (outbound) m.bytes_out += bytes;
        else m.bytes_in += bytes;
        m.last_active = Clock::now();
    }

    // Remove a mapping, drop its indexes and return its port to the pool.
    // Returns a copy so the caller can close the fds and log details.
    std::optional<Mapping> remove(std::uint64_t id, RemoveReason why) {
        auto it = maps_.find(id);
        if (it == maps_.end()) return std::nullopt;
        Mapping m = it->second;
        maps_.erase(it);
        by_internal_.erase(ikey(m.proto, m.internal));
        by_public_.erase(pkey(m.proto, m.public_port));
        if (m.inside_fd >= 0) by_fd_.erase(m.inside_fd);
        if (m.outside_fd >= 0) by_fd_.erase(m.outside_fd);
        release_port(m.proto, m.public_port);
        retired_bytes_in_ += m.bytes_in;
        retired_bytes_out_ += m.bytes_out;
        if (why == RemoveReason::Expired) ++expired_total_;
        else ++closed_total_;
        return m;
    }

    // IDs of mappings idle for at least the configured timeout.
    std::vector<std::uint64_t> expired(Clock::time_point now) const {
        std::vector<std::uint64_t> out;
        for (const auto& kv : maps_)
            if (now - kv.second.last_active >= idle_) out.push_back(kv.first);
        return out;
    }

    static double idle_seconds(const Mapping& m, Clock::time_point now) {
        return std::chrono::duration<double>(now - m.last_active).count();
    }

    const std::map<std::uint64_t, Mapping>& mappings() const { return maps_; }
    std::size_t size() const { return maps_.size(); }

    std::size_t count(Proto p) const {
        return static_cast<std::size_t>(std::count_if(maps_.begin(), maps_.end(),
            [p](const auto& kv) { return kv.second.proto == p; }));
    }

    // ------------------------------------------------------------ printing
    std::string render_table() const {
        const auto now = Clock::now();
        static const std::array<int, 7> w = {5, 21, 11, 21, 15, 8, 11};
        static const std::array<const char*, 7> hdr = {
            "Proto", "Internal IP:Port", "Public Port", "External IP:Port",
            "Bytes In/Out", "Idle (s)", "State"};

        std::string sep = "+";
        for (int width : w) sep += std::string(static_cast<std::size_t>(width) + 2, '-') + "+";
        sep += "\n";

        std::ostringstream os;
        os << "PAT Translation Table  (" << maps_.size() << " active mapping"
           << (maps_.size() == 1 ? "" : "s") << ", idle timeout " << idle_.count() << "s)\n";
        os << sep << "|";
        for (std::size_t i = 0; i < w.size(); ++i)
            os << ' ' << std::left << std::setw(w[i]) << hdr[i] << " |";
        os << "\n" << sep;

        if (maps_.empty()) {
            const std::size_t inner = sep.size() - 1 - 4;  // minus "\n", "| " and " |"
            os << "| " << std::left << std::setw(static_cast<int>(inner))
               << "(no active translations)" << " |\n";
        } else {
            std::vector<const Mapping*> rows;
            for (const auto& kv : maps_) rows.push_back(&kv.second);
            std::sort(rows.begin(), rows.end(), [](const Mapping* a, const Mapping* b) {
                return std::make_pair(a->proto, a->public_port) < std::make_pair(b->proto, b->public_port);
            });
            for (const Mapping* m : rows) {
                std::ostringstream idle;
                idle << std::fixed << std::setprecision(1) << idle_seconds(*m, now);
                const std::string bytes = std::to_string(m->bytes_in) + "/" + std::to_string(m->bytes_out);
                os << "| " << std::left << std::setw(w[0]) << proto_name(m->proto)
                   << " | " << std::setw(w[1]) << m->internal.str()
                   << " | " << std::setw(w[2]) << m->public_port
                   << " | " << std::setw(w[3]) << m->external.str()
                   << " | " << std::setw(w[4]) << bytes
                   << " | " << std::right << std::setw(w[5]) << idle.str()
                   << " | " << std::left << std::setw(w[6]) << state_name(m->state) << " |\n";
            }
        }
        os << sep;
        os << "Public port pool " << lo_ << "-" << hi_ << ":  TCP " << free_count(Proto::TCP)
           << "/" << pool_size() << " free,  UDP " << free_count(Proto::UDP) << "/"
           << pool_size() << " free\n";
        return os.str();
    }

    std::string render_stats() const {
        std::uint64_t in = retired_bytes_in_, out = retired_bytes_out_;
        for (const auto& kv : maps_) {
            in += kv.second.bytes_in;
            out += kv.second.bytes_out;
        }
        std::ostringstream os;
        os << "NAT Gateway Statistics\n"
           << "  Active mappings      : " << maps_.size() << "  (TCP " << count(Proto::TCP)
           << ", UDP " << count(Proto::UDP) << ")\n"
           << "  Mappings created     : " << created_total_ << "\n"
           << "  Mappings closed      : " << closed_total_ << "\n"
           << "  Mappings expired     : " << expired_total_ << "  (idle timeout " << idle_.count() << "s)\n"
           << "  Bytes in  (ext->int) : " << in << "\n"
           << "  Bytes out (int->ext) : " << out << "\n"
           << "  TCP pool free        : " << free_count(Proto::TCP) << "/" << pool_size() << "\n"
           << "  UDP pool free        : " << free_count(Proto::UDP) << "/" << pool_size() << "\n";
        return os.str();
    }

private:
    using IKey = std::tuple<int, std::uint32_t, std::uint16_t>;
    using PKey = std::pair<int, std::uint16_t>;

    static int idx(Proto p) { return static_cast<int>(p); }
    static IKey ikey(Proto p, const Endpoint& e) { return IKey{idx(p), e.ip, e.port}; }
    static PKey pkey(Proto p, std::uint16_t port) { return PKey{idx(p), port}; }

    template <typename Index, typename Key>
    Mapping* lookup(const Index& index, const Key& k) {
        auto it = index.find(k);
        return it == index.end() ? nullptr : get(it->second);
    }

    std::uint16_t lo_, hi_;
    std::chrono::seconds idle_;
    std::array<std::set<std::uint16_t>, 2> free_;  // ordered -> lowest port first
    std::map<std::uint64_t, Mapping> maps_;
    std::map<IKey, std::uint64_t> by_internal_;
    std::map<PKey, std::uint64_t> by_public_;
    std::unordered_map<int, std::uint64_t> by_fd_;
    std::uint64_t next_id_ = 1;
    std::uint64_t created_total_ = 0, closed_total_ = 0, expired_total_ = 0;
    std::uint64_t retired_bytes_in_ = 0, retired_bytes_out_ = 0;
};

}  // namespace nat

#endif  // PAT_TABLE_HPP
