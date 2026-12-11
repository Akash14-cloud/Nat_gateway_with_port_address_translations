#!/usr/bin/env bash
# test.sh - end-to-end verification of the user-space NAT/PAT gateway.
#
#   1. Two concurrent TCP clients  -> distinct public ports 40000/40001, correct demux
#   2. Two concurrent UDP clients  -> distinct public ports, correct demux
#   3. Live PAT table via the admin port 8002
#   4. Idle timeout (10s): wait 11s, confirm all mappings expired and ports reclaimed
#
# All background processes are terminated on exit (trap).
set -u
cd "$(dirname "$0")"

GW_TCP=8000; GW_UDP=8001; ADMIN=8002; EXT_TCP=9000; EXT_UDP=9001; IDLE=10
LOG=test_logs
rm -rf "$LOG"; mkdir -p "$LOG"

PASS=0; FAIL=0
PIDS=()
pass() { echo "  [PASS] $*"; PASS=$((PASS + 1)); }
fail() { echo "  [FAIL] $*"; FAIL=$((FAIL + 1)); }
check() { local d=$1; shift; if "$@"; then pass "$d"; else fail "$d"; fi; }

cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    wait 2>/dev/null
}
trap cleanup EXIT
trap 'exit 130' INT TERM

banner() { echo; echo "=================================================================="; echo " $*"; echo "=================================================================="; }

# wait_for FILE PATTERN SECONDS
wait_for() {
    local i
    for ((i = 0; i < $3 * 10; i++)); do
        grep -q -- "$2" "$1" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

# field FILE KEY  -> value of KEY= in the client's RESULT line
field() { sed -n "s/^RESULT.* $2=\([^ ]*\).*/\1/p" "$1" | head -1; }

# admin CMD -> query the gateway admin port (pure bash, no netcat needed)
admin() {
    local out
    exec 3<>"/dev/tcp/127.0.0.1/$ADMIN" || return 1
    printf '%s\n' "$1" >&3
    out=$(cat <&3)
    exec 3<&- 3>&-
    printf '%s\n' "$out"
}

port_free() { ! (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# ------------------------------------------------------------------ setup
banner "SETUP: build and start external server + NAT gateway"
make -s all || { echo "build failed"; exit 1; }
for p in $GW_TCP $ADMIN $EXT_TCP; do
    port_free "$p" || { echo "TCP port $p already in use - stop the old process first"; exit 1; }
done

./external_server --tcp-port $EXT_TCP --udp-port $EXT_UDP > "$LOG/external_server.log" 2>&1 &
PIDS+=($!)
wait_for "$LOG/external_server.log" "ready" 5 || { echo "external_server did not start"; cat "$LOG/external_server.log"; exit 1; }
echo "  external_server running (pid ${PIDS[0]}) on TCP :$EXT_TCP, UDP :$EXT_UDP"

./nat_gateway --idle $IDLE < /dev/null > "$LOG/nat_gateway.log" 2>&1 &
PIDS+=($!); GW_PID=$!
wait_for "$LOG/nat_gateway.log" "Gateway ready" 5 || { echo "nat_gateway did not start"; cat "$LOG/nat_gateway.log"; exit 1; }
echo "  nat_gateway running (pid $GW_PID): internal TCP :$GW_TCP, UDP :$GW_UDP, admin :$ADMIN, pool 40000-40050, idle ${IDLE}s"

# ------------------------------------------------------------------ test 1
banner "TEST 1: Multiple concurrent TCP clients"
./internal_client --proto tcp --port $GW_TCP --msg "Hello from TCP Client 1" --hold 30 > "$LOG/tcp1.log" 2>&1 &
TCP1=$!; PIDS+=($TCP1)
./internal_client --proto tcp --port $GW_TCP --msg "Hello from TCP Client 2" --hold 30 > "$LOG/tcp2.log" 2>&1 &
TCP2=$!; PIDS+=($TCP2)
wait_for "$LOG/tcp1.log" "^RESULT" 5; wait_for "$LOG/tcp2.log" "^RESULT" 5
for n in 1 2; do echo "  --- TCP client $n output ---"; sed 's/^/  | /' "$LOG/tcp$n.log"; done

T1_LOCAL=$(field "$LOG/tcp1.log" local_port); T1_PUB=$(field "$LOG/tcp1.log" public_port)
T2_LOCAL=$(field "$LOG/tcp2.log" local_port); T2_PUB=$(field "$LOG/tcp2.log" public_port)
echo "  Translations: client1 ${T1_LOCAL:-?} -> ${T1_PUB:-?},  client2 ${T2_LOCAL:-?} -> ${T2_PUB:-?}"
check "TCP client 1 received its own echo (correct demux)" [ "$(field "$LOG/tcp1.log" echo_ok)" = 1 ]
check "TCP client 2 received its own echo (correct demux)" [ "$(field "$LOG/tcp2.log" echo_ok)" = 1 ]
check "Distinct public ports assigned = {40000, 40001}" \
      [ "$(printf '%s\n' "$T1_PUB" "$T2_PUB" | sort -n | tr '\n' ' ')" = "40000 40001 " ]
check "Private ports were translated (local != public)" \
      [ "$T1_LOCAL" != "$T1_PUB" -a "$T2_LOCAL" != "$T2_PUB" ]
check "External server observed src ports 40000 and 40001 (not the private ports)" \
      bash -c "grep -q 'TCP data from 127.0.0.1:40000' $LOG/external_server.log &&
               grep -q 'TCP data from 127.0.0.1:40001' $LOG/external_server.log &&
               ! grep -q 'from 127.0.0.1:$T1_LOCAL ' $LOG/external_server.log &&
               ! grep -q 'from 127.0.0.1:$T2_LOCAL ' $LOG/external_server.log"

# ------------------------------------------------------------------ test 2
banner "TEST 2: Multiple concurrent UDP clients"
./internal_client --proto udp --port $GW_UDP --msg "Hello from UDP Client 1" > "$LOG/udp1.log" 2>&1 &
U1=$!
./internal_client --proto udp --port $GW_UDP --msg "Hello from UDP Client 2" > "$LOG/udp2.log" 2>&1 &
U2=$!
wait $U1; U1_RC=$?
wait $U2; U2_RC=$?
for n in 1 2; do echo "  --- UDP client $n output ---"; sed 's/^/  | /' "$LOG/udp$n.log"; done

U1_LOCAL=$(field "$LOG/udp1.log" local_port); U1_PUB=$(field "$LOG/udp1.log" public_port)
U2_LOCAL=$(field "$LOG/udp2.log" local_port); U2_PUB=$(field "$LOG/udp2.log" public_port)
echo "  Translations: client1 ${U1_LOCAL:-?} -> ${U1_PUB:-?},  client2 ${U2_LOCAL:-?} -> ${U2_PUB:-?}"
check "UDP client 1 got its own reply (exit $U1_RC, correct demux)" [ "$U1_RC" = 0 -a "$(field "$LOG/udp1.log" echo_ok)" = 1 ]
check "UDP client 2 got its own reply (exit $U2_RC, correct demux)" [ "$U2_RC" = 0 -a "$(field "$LOG/udp2.log" echo_ok)" = 1 ]
check "Distinct UDP public ports from the pool = {40000, 40001}" \
      [ "$(printf '%s\n' "$U1_PUB" "$U2_PUB" | sort -n | tr '\n' ' ')" = "40000 40001 " ]
check "External server observed UDP src ports $U1_PUB and $U2_PUB" \
      bash -c "grep -q 'UDP datagram from 127.0.0.1:$U1_PUB ' $LOG/external_server.log &&
               grep -q 'UDP datagram from 127.0.0.1:$U2_PUB ' $LOG/external_server.log"

# ------------------------------------------------------------------ test 3
banner "TEST 3: Live PAT table via admin port $ADMIN"
TABLE=$(admin table)
echo "$TABLE" | sed 's/^/  /'
echo
admin stats | sed 's/^/  /'
row_ok() { echo "$TABLE" | grep -E "^\| $1 +\| 127\.0\.0\.1:$2 +\| $3 +\| 127\.0\.0\.1:$4 .*\| (ESTABLISHED|ACTIVE) +\|$" > /dev/null; }
check "Table lists exactly 4 active mappings (2 TCP + 2 UDP)" \
      [ "$(echo "$TABLE" | grep -cE '^\| (TCP|UDP) ')" = 4 ]
check "TCP row: 127.0.0.1:$T1_LOCAL -> $T1_PUB -> :$EXT_TCP" row_ok TCP "$T1_LOCAL" "$T1_PUB" $EXT_TCP
check "TCP row: 127.0.0.1:$T2_LOCAL -> $T2_PUB -> :$EXT_TCP" row_ok TCP "$T2_LOCAL" "$T2_PUB" $EXT_TCP
check "UDP row: 127.0.0.1:$U1_LOCAL -> $U1_PUB -> :$EXT_UDP" row_ok UDP "$U1_LOCAL" "$U1_PUB" $EXT_UDP
check "UDP row: 127.0.0.1:$U2_LOCAL -> $U2_PUB -> :$EXT_UDP" row_ok UDP "$U2_LOCAL" "$U2_PUB" $EXT_UDP
check "Pool shows 49/51 free for both TCP and UDP" \
      bash -c "echo \"\$0\" | grep -q 'TCP 49/51 free,  UDP 49/51 free'" "$TABLE"

# ------------------------------------------------------------------ test 4
banner "TEST 4: Idle timeout (${IDLE}s) and port reclamation"
echo "  Sleeping 11s with no traffic (TCP clients are still holding their connections)..."
sleep 11
TABLE2=$(admin table)
echo "$TABLE2" | sed 's/^/  /'
echo
echo "  Gateway expiry log:"
grep "EXPIRE" "$LOG/nat_gateway.log" | sed 's/^/  | /'
check "PAT table is now empty (no TCP/UDP rows)" [ "$(echo "$TABLE2" | grep -cE '^\| (TCP|UDP) ')" = 0 ]
check "All ports returned to the pool (TCP 51/51, UDP 51/51 free)" \
      bash -c "echo \"\$0\" | grep -q 'TCP 51/51 free,  UDP 51/51 free'" "$TABLE2"
check "Gateway logged 4 idle expirations (2 TCP + 2 UDP)" \
      [ "$(grep -c ' EXPIRE ' "$LOG/nat_gateway.log")" = 4 ]
wait_for "$LOG/tcp1.log" "closed by gateway" 3; wait_for "$LOG/tcp2.log" "closed by gateway" 3
echo "  --- TCP client hold results ---"
grep -h "closed by gateway\|Hold finished" "$LOG/tcp1.log" "$LOG/tcp2.log" | sed 's/^/  | /'
check "Both held TCP clients saw the gateway close their expired connection" \
      bash -c "grep -q 'closed by gateway' $LOG/tcp1.log && grep -q 'closed by gateway' $LOG/tcp2.log"
wait $TCP1 $TCP2 2>/dev/null

echo "  Reclamation proof: a new UDP client should be given the reclaimed port 40000"
./internal_client --proto udp --port $GW_UDP --msg "Hello after reclamation" > "$LOG/udp3.log" 2>&1
sed 's/^/  | /' "$LOG/udp3.log"
check "New client re-uses reclaimed public port 40000" [ "$(field "$LOG/udp3.log" public_port)" = 40000 ]
echo "  Reclamation proof: a new TCP client should be given the reclaimed port 40000"
./internal_client --proto tcp --port $GW_TCP --msg "TCP after reclamation" > "$LOG/tcp3.log" 2>&1
sed 's/^/  | /' "$LOG/tcp3.log"
check "New TCP client re-uses reclaimed public port 40000" [ "$(field "$LOG/tcp3.log" public_port)" = 40000 ]

# ------------------------------------------------------------------ teardown
banner "TEARDOWN"
kill -TERM "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null
echo "  --- Full NAT gateway log ---"
sed 's/^/  | /' "$LOG/nat_gateway.log"
echo "  --- Full external server log ---"
sed 's/^/  | /' "$LOG/external_server.log"

banner "SUMMARY: $PASS passed, $FAIL failed"
if [ "$FAIL" -eq 0 ]; then
    echo "  ALL 4 TEST SCENARIOS PASSED"
    exit 0
fi
echo "  SOME TESTS FAILED"
exit 1
