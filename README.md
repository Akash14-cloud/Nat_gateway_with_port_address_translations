# NAT Gateway with Port Address Translation (PAT)

A user-space NAT gateway with **dynamic Port Address Translation**, written in
C++17. It lets multiple internal TCP/UDP clients share a small pool of public
ports to reach an external server — no root privileges, no kernel modules, no
`iptables`. Everything runs on ordinary sockets and `poll()`.

```
 internal clients                 NAT gateway                     external server
 127.0.0.1:<ephemeral>  --->  [TCP :8000 | UDP :8001]  --->  127.0.0.1:9000 (TCP)
                              public ports 40000-40050         127.0.0.1:9001 (UDP)
                              admin: stdin + TCP :8002
```

## Files

| File | Purpose |
|---|---|
| `nat_gateway.cpp` | The gateway: event loop, TCP relay, UDP demultiplexing, admin interface |
| `pat_table.hpp` | PAT translation table: port pools, mapping indexes, idle timeouts, stats |
| `external_server.cpp` | Echo server standing in for the "outside world" |
| `internal_client.cpp` | Test client that sends through the gateway |
| `test.sh` | End-to-end test suite (4 scenarios) |
| `Makefile` | Builds all three binaries with `-std=c++17 -Wall -Wextra -Werror -O2` |

## How it works

- **TCP**: each accepted internal connection gets a public port from the pool,
  which is bound locally and connected to the external server. The gateway then
  relays bytes bidirectionally between the two sockets.
- **UDP**: the first datagram from an internal endpoint creates a mapping — a
  socket bound to a public port that forwards to the external server. Return
  datagrams are demultiplexed back to the right internal client by source
  endpoint (endpoint-dependent filtering, like a real NAT).
- **Port pool**: ports are allocated lowest-first per protocol (TCP and UDP
  have separate namespaces), skipped if the OS refuses them (e.g. `TIME_WAIT`),
  and returned to the pool when a mapping closes or expires.
- **Idle timeout**: mappings with no traffic for the configured timeout are
  expired and their ports reclaimed.
- **Admin**: `table`, `stats`, and `help` commands are available on **stdin**
  and on **TCP 127.0.0.1:8002**.

## Build

```sh
make            # produces nat_gateway, external_server, internal_client
```

## Run

Three processes, typically in separate terminals:

```sh
./external_server --tcp-port 9000 --udp-port 9001   # the "outside" echo server
./nat_gateway                                        # the NAT gateway
./internal_client --proto tcp --port 8000 --msg "hello"
./internal_client --proto udp --port 8001 --msg "hello"
```

### `nat_gateway` options

```
--tcp-port N     internal TCP listen port      (default 8000)
--udp-port N     internal UDP listen port      (default 8001)
--admin-port N   admin TCP port on 127.0.0.1   (default 8002)
--ext-host IP    external server IPv4 address  (default 127.0.0.1)
--ext-tcp N      external TCP port             (default 9000)
--ext-udp N      external UDP port             (default 9001)
--pool LO-HI     public port pool              (default 40000-40050)
--idle SECONDS   mapping idle timeout          (default 10)
```

### Admin commands

Send `table`, `stats`, or `help` on stdin, or connect to `127.0.0.1:8002` and
type the command. `table` prints the live PAT translation table; `stats` prints
counters for created/closed/expired mappings, byte totals, and pool usage.

## Test

```sh
make test        # or ./test.sh
```

`test.sh` builds everything, starts the external server and gateway, then
verifies:

1. **Concurrent TCP clients** get distinct public ports and correct demux
2. **Concurrent UDP clients** get distinct public ports and correct demux
3. The **live PAT table** via the admin port shows all 4 mappings
4. **Idle timeout** expires all mappings after 10 s and ports are reclaimed
   (a new client re-uses port 40000)

Logs are written to `test_logs/`.
