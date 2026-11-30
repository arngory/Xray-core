# What this fork carries

The fork is upstream [XTLS/Xray-core](https://github.com/XTLS/Xray-core) **v26.11.9** (`676eaf6`) plus the nine changes
below (branch `raycontrol/v26.11.9`; the first three were written on v26.10.31, branch `raycontrol/v26.10.31`, and
moved onto v26.11.9 without a conflict), for the exits of raycontrol (`inner` and REALITY). Each is written to be
rebased: new files where it could be, and in upstream's files only the narrow hooks listed here. A hook is marked
`// fork:` in the code.

After a rebase, run what "Tests" names for each change.

## 1. VLESS inbound: `RemoveUser` closes the user's live connections

Why: removing a user through `HandlerService` only took its UUID out of the validator; its open connections, mux and
XUDP sessions went on. raycontrol removes a user (or a rotated credential) and needs it gone at once.

- New: `proxy/vless/inbound/userconns.go` (the connections of each user).
- Hooks in `proxy/vless/inbound/inbound.go`: the `usersMu` and `conns` fields of `Handler`; `AddUser` and `RemoveUser`
  serialized, `RemoveUser` closing the user's connections; in `Process`, after the request header is decoded, the
  connection is tracked under its user (the raw transport connection from before the decryption handshake) and the
  user looked up again.
- Tests: `proxy/vless/inbound/userconns_test.go`, `userconns_transport_test.go`,
  `testing/scenarios/vless_remove_user_test.go`.

## 2. Per-user limits on new connections (`policy.levels.N.limits`)

Why: every connection a user opens through the node is a conntrack entry, and one user could fill the node's table
(raycontrol `docs/spec/conn-limit-v1.md`, §2 and §3.3; the same model as raycontrol's naive and niko-server). Without
`limits` in the policy nothing below applies, but for the one line marked **always**.

### The limits

By the *base name* of the user's email (`foldAt: "-"`: `u5-0123456789abcdef` is `u5`, so a user's credentials share one
set), per policy level, in one registry per process:

| JSON (`policy.levels.N.limits`) | Limit | Refusal counted as |
|---|---|---|
| `connections` | TCP connections at once, dials in flight included | `tcp` |
| `rate`, `burst` | TCP dials: a token each, retries too; a new connection waits for its token 0.5 s at most | `rate` |
| `failedRate`, `failedBurst` | failed dials (timeout, ECONNREFUSED, EHOSTUNREACH), paid after the failure into debt; in debt new connections are refused | `failed` |
| `udpSessions` | UDP sessions at once (XUDP included); a new one past it takes the place of the quietest, silent 10 s both ways | `udp` (none quiet), `evicted` |
| `udpRate`, `udpBurst` | new UDP destinations | `dest` |
| `udpLive` | UDP pairs (socket, destination) for as long as conntrack keeps them: 30 s after the last packet sent while unanswered; once answered, 30 s after the last packet either way, 120 s if that one came past 2 s from the first (a stream, `nf_conntrack_proto_udp.c`), in a live session and after it. Up to `aaa75c2`, any answered pair counted 120 s, and a lookup (a query, its answer) held its place four times as long as the kernel: from some 8 lookups a second, each from its own port, a user's new UDP was dropped; and the process's ceiling, a quarter of `nf_conntrack_max`, which refuses only the users above their fair share | `live` |
| `lookupRate`, `lookupBurst` | lookups of names in UDP packets | `lookup` |
| `foldAt`, `foldSuffixes` | how an email becomes the base name: cut at the first `foldAt`; an ending in `foldSuffixes` cut off | |

A number left out or zero turns its limit off. With every number zero (`"limits": {}`) the level has no limiter, and a
network none of whose limits is on takes upstream's path: with only UDP limits, TCP's dial loop is upstream's (five
dials whatever the error), and the other way round. A user without an email has no limits (nothing to key them by),
nor has a connection without a user.

Refusals are counted in the stats app, each counter made at its first refusal: `user>>>BASENAME>>>limit>>>KIND`
(`user>>>u5>>>limit>>>tcp`), read like the traffic counters: `StatsService.QueryStats{pattern: "user>>>"}`. They need
`"stats": {}`; nothing else turns them on.

At a limit: a TCP connection is closed with no data (a VLESS connection: closed; a mux subconnection: End with the
error bit, the mux lives on), exactly as when its dial fails; a UDP packet is dropped; a UDP session refused is closed
the same way, and one that gives way ends as when its idle timer runs out. The log says nothing at warning; at debug the
dispatcher logs `too many connections`, at info the outbound handler logs the same as the error of the connection,
neither with a user or a destination beyond what those levels log anyway. (At debug `app/stats` logs the name of every
counter it creates, these too.)

### Files

New:

- `common/connlimit/` — the limits: no Xray types but `session.Inbound` in `context.go`. `connlimit_test.go`,
  `udp_test.go`: on a fake clock.
- `app/policy/limits.go` — the registry and the limiter of each level with `limits`; ties the counters to the stats.
- `infra/conf/policy_limits.go` — the JSON.
- `app/dispatcher/connlimit.go` — `admit`: the token before routing.
- `proxy/freedom/limit.go` — the place, the dial loop, the UDP socket's accounting.
- `transport/internet/family.go` — `FamilyPick`: what `DialSystem` picked of a name's addresses, the family the next
  pick passes over, and the route lookup of the address picked (below).

Hooks in upstream's files:

- `app/policy/config.proto`: message `Policy.Limits` and field `limits = 4`; `config.pb.go` is generated
  (`go run ./infra/vprotogen/main.go -pwd .`).
- `app/policy/manager.go`: the `limits` field of `Instance`, set in `New`.
- `infra/conf/policy.go`: the `Limits` field of `Policy`, one line in `Build`.
- `app/dispatcher/default.go`, `routedDispatch`: `d.admit` before the route is picked. The token is taken here
  because routing may resolve the destination's name (`IPOnDemand`): a connection refused asks the resolver nothing.
- `proxy/freedom/freedom.go`:
  - `Process`: `h.limit` takes the place before the dial loop, `defer lease.done()`;
  - the dial loop runs on `lease.retry(retry.ExponentialBackoff(5, 100))`: with limits, each dial after the first
    takes a token, ECONNREFUSED, ENETUNREACH and EPERM are not dialed again, and the pause ends with the context.
    But a name with addresses of both families (`sockopt.domainStrategy` `UseIP`, `DialSystem` picks one at random):
    when the node could not reach the one picked (ENETUNREACH, EHOSTUNREACH), the next dials go to the other family and
    ENETUNREACH is not final, unless a dial found the other family unreachable as a network too. Without it, on a node
    with IPv6 on and no route for it, a connection to such a name failed whenever the pick was IPv6 (24 of 50 on a
    bench; 3 of 100 without limits, where upstream's loop dials five times whatever the error). The dial to the other
    family is the next attempt, to one address, and takes its token, but in one case: the ENETUNREACH was the node's own
    and sent no SYN, that is, a route lookup finds no route to the address picked (`FamilyPick.NoRoute`: the connect of
    a UDP socket, which sends nothing, with the dial's source address, `sockopt.mark` and `sockopt.interface` and the
    dialer controllers; only after ENETUNREACH). Any doubt pays: a route, the lookup failing otherwise, a system dialer
    not the default one. A socket option the lookup cannot apply (`sockopt.mark` without CAP_NET_ADMIN, say) fails every
    lookup: safe, but on such a node the switch is never free. The lookup is UDP's and the dial TCP's: policy rules on
    `ipproto` or `dport` may route them differently, and the lookup then speaks of another route; raycontrol has none.
    ENETUNREACH with a route is a router's ICMP net unreachable (ICMPv6 no route) answering a SYN that went
    (`tcp_v4_err`, `tcp_v6_err` in SYN_SENT), or a local `reject`: so a dial never sends more than one SYN a token. One
    such reject is the conntrack guard (raycontrol `docs/spec/conn-limit-v1.md` §6.3), which refuses with `reject with
    icmpx no-route`, an ENETUNREACH: under it a connection to a name of both families takes two tokens, one to an IP
    one. That is accepted: the guard is for an outage, and one SYN a token matters more. A connection has one unpaid
    dial at most, as a family once found unreachable is not steered to again. A failure is charged as any. The name is
    looked up again for each dial; if the records change between lookups to only the dead family, the next error sees
    one family and ends the dials as for such a name. `happyEyeballs` would race all of a name's addresses under one
    token (conn-limit-v1 §10.2 item 9). An IP, and a name of one family, stay as they were;
  - `lease.done()` before each of the two `h.blackhole` calls: a blackholed connection holds no place for its 30 to
    90 s;
  - `lease.evictable(timer)` after the idle timer is made;
  - `PacketWriter.WriteMultiBuffer`: `w.limitLookup()` before a name is looked up;
  - **always**, limits or not: in `PacketWriter.WriteMultiBuffer`, EPERM from the socket drops the packet instead of
    ending the session. The node's conntrack guard and egress policy reject a packet with an ICMP error the socket
    sees as EPERM; upstream ended the whole UDP session on it. The drop is logged at debug, once a session, without
    the destination (the `epermLogged` field of `PacketWriter`).

  The UDP pairs need no hook: `limit.go` puts its own `net.PacketConn` inside the `PacketConnWrapper` the dialer
  returns, and `PacketWriter` and `PacketReader` send and receive through it.
- `transport/internet/dialer.go`, `DialSystem`: it takes the `FamilyPick` of the dial's context first thing
  (`limit.go` puts one there for a TCP dial with limits), so that no other `DialSystem` under the same context sees it:
  a `dialerProxy`'s outbound, dispatched in a goroutine of its own by `redirect`, or a lookup of ECH's over DoH would
  otherwise steer its own name by it and write it while `limit.go` reads it. A name's addresses go through the pick
  before one is picked, and the pick, its source address and socket options are kept in it (not through a `dialerProxy`,
  whose errors are not the node's).

Not limited, or not exactly: an outbound other than freedom takes the token in the dispatcher but holds no place; a
dial that races several addresses (`happyEyeballs`) pays one token; a freedom reached through another outbound's
`dialerProxy` is counted as a connection of its own, and a UDP session of a freedom that itself has a `dialerProxy`
holds its place but its pairs are not seen (it never gives way either). raycontrol's configs have none of these.

### Tests

`go test -race ./common/connlimit/ ./app/policy/ ./app/dispatcher/ ./infra/conf/ ./proxy/freedom/ ./transport/internet/`

- `common/connlimit`: every limit on a fake clock.
- `app/policy`, `infra/conf`, `app/dispatcher`: the limiter of a level and its counters, the JSON, `admit`.
- `proxy/freedom/limit_test.go`, `eperm_test.go`: `Process` with a dialer and a clock of the test's; for a name's
  families, `DialSystem` itself over a resolver, a kernel and routes of the test's.
- `transport/internet/family_test.go`: the pick is the first `DialSystem`'s alone; the route lookup. Where there is no
  route to `2001:db8::1` the lookup finds none, and a socket option that fails to apply counts as a route; on a host
  with a route that part runs again under `unshare -rn` (loopback up, with `ip`), and is skipped where that cannot run.
- `proxy/freedom/limit_inbound_test.go`: a whole Xray in the test's process, a VLESS inbound to freedom, the client
  spoken by the test (VLESS, mux, XUDP) or, once, an Xray client over REALITY and Vision: what a client sees at each
  limit, the counters through `StatsService`, the log, and that nothing changes without `limits`. One test waits the
  10 s a UDP session must be quiet to give way (`-short` skips it).

## 3. A unix socket left by a killed process does not block the next one

Upstream takes a file lock (`<address>.lock`) before it listens on a unix socket in the file system, but does not
remove a socket file that is already there. A process that was killed (SIGKILL, or SIGTERM before its handlers were
set) leaves the file, and every start after it fails with `bind: address already in use` until someone removes it by
hand: raycontrol saw `inner` and REALITY loop on their API socket after quick restarts in a row.

- Hook in `transport/internet/system_listener.go`, `DefaultListener.Listen`: once the lock is held, a path that is a
  socket is removed before the bind. The lock means no process that takes it listens there. Anything that is not a
  socket is left alone, and the bind fails as before.
- Tests: `transport/internet/system_listener_stale_test.go` (`go test ./transport/internet/ -run TestListen`).

## 4. REALITY: no server_name ack of its own

REALITY borrows the handshake of its target and pads each of its own handshake records to the length of the
target's (`third_party/reality/conn.go`, "mimic recorded handshakeLen"); a record of its own longer than the
target's fails the handshake. The `github.com/xtls/reality` that upstream's v26.11.9 requires (`4bb46b2`) acks the
client's server_name in its EncryptedExtensions, 4 bytes, whatever the target does. A target that acks no name and
picks no ALPN (`openssl s_server` by default) has shorter EncryptedExtensions, and every REALITY handshake to it
failed with `payload[0]: 8, padding: -4`; upstream's Xray at `676eaf6` fails the same way. A client does not need
the ack (RFC 6066 leaves it to the server; Go's and uTLS's clients never ask for it). Without it REALITY's EncryptedExtensions are empty:
never longer than the target's, and padded to the target's length as before, so they look the same on the wire.

- `third_party/reality/`: the module at the version upstream's `go.mod` requires, file for file but for the hooks
  (here and in 7), built through a `replace` in `go.mod` (`third_party/README.md`). `infra/vformat/main.go` skips
  `third_party`, which keeps its module's formatting.
- Hook in `third_party/reality/handshake_server_tls13.go`, `sendServerParameters`: the three lines that set
  `encryptedExtensions.serverNameAck` are gone.
- Tests: `transport/internet/reality/target_test.go` (`go test ./transport/internet/reality/ -run
  TestTargetExtensions`): targets of Go's that ack the name, pick ALPN, or do neither; the last fails without the
  change.
- A new upstream version that requires another `github.com/xtls/reality`: copy that version over the old one
  (`go mod download -json github.com/xtls/reality@VERSION` names its directory), put the hooks back (this one and
  7's), and update the table in `third_party/README.md`. If that REALITY no longer acks a name the target did not,
  drop this hook, and the copy and the `replace` with it once no other hook is left in it.

Upstream's own tests in `proxy/blackhole`, `app/proxyman/outbound` and `core` fail under `-race` with races in the
tests themselves (as at v26.10.31 and v26.11.9, without the fork's changes in those files); they pass without it.

## 5. VLESS inbound: the handshake's deadline covers VLESS Encryption's

Why: `Process` set the read deadline of `policy.levels.N.handshake` (60 s by default) only after VLESS Encryption's
handshake. Before it nothing timed the connection out: REALITY and TLS leave no deadline once their own handshake is
done, and raycontrol's front clears its own after the ClientHello. A client past REALITY, whose keys every user of
the node has, could open connections and send nothing more, each held until the client closed it: memory and
conntrack entries no limit counts, since conn-limit counts a connection only once its UUID is read.

- Hook in `proxy/vless/inbound/inbound.go`, `Process`: the deadline is set before `decryption.Handshake` instead of
  after; it then covers both handshakes, and is cleared as before once the request header is read. The window now
  holds the server's padding waits of VLESS Encryption too: that matters only with a handshake timeout of a few
  seconds or less, not with the default.
- The deadline is the read's and the write's (`SetDeadline`), and both are cleared where upstream cleared the read's:
  once the request header is read, and before a fallback. With the read's alone, a client that does not read held
  the server's write of VLESS Encryption's hello (1-RTT) or of its noise (a 0-RTT ticket it does not know): over
  XHTTP, by never opening the window of h2 (`SETTINGS_INITIAL_WINDOW_SIZE` 0), each stream for as long as the client
  answered PINGs, and its place among those waiting for a UUID (§8) with it. Over RAW a socket's buffer takes those
  writes, so nothing changes there in practice. A write that times out over TLS or REALITY leaves their connection
  unusable, as it is about to be closed anyway.
- Tests: `proxy/vless/inbound/deadline_test.go` (`go test ./proxy/vless/inbound/ -run
  TestEncryptionHandshakeDeadline`): over raw TCP, unix, TLS and REALITY (and XHTTP, §8), a client that sends nothing
  is dropped at the deadline; it hangs without the change. `TestEncryptionHandshakeDeadlineWindow0`: over XHTTP, with
  h2 spoken by hand, a client that gives the server no window and sends a 1-RTT hello, or a 0-RTT one with a ticket
  the server never gave, has its stream reset at the deadline; it hangs with the read's deadline alone, and with the
  write deadline of `splitConn` (§8) left out. `transport/internet/reality/target_test.go`, `TestServerNameNotListed`:
  the right keys with an SNI not in `serverNames` go to the target: §4 leaves that check as it was.
- Upstream: the same change fits upstream as it is; until it takes it, keep the hook.

## 6. The Go memory limit from the cgroup

Why: Go (1.27) reads its cgroup's `cpu.max`, not `memory.max`, and takes `GOMEMLIMIT` only from the environment.
raycontrol gives each unit a memory limit as a share of the host's memory, which systemd recomputes when the host's
size changes (raycontrol `docs/spec/memory-v1.md`); a number in the unit's environment would not follow it. Without a
Go limit under the cgroup's, the heap grows to the kernel's limit and the kernel kills the process.

- New: `common/memlimit` (a copy of niko-server's `nikoserver/memlimit`: the least `memory.max` and `memory.high` of
  the process's cgroup and its ancestors, cgroup v2 then v1, by the mounts in `/proc/self/mountinfo`, and the host's
  `MemTotal`) and `main/memlimit.go`.
- Hook in `main/run.go`, `executeRun`: `setMemoryLimit()` after `printVersion()`. With `GOMEMLIMIT` set it does
  nothing; without a cgroup limit below the host's memory it does nothing; else it sets `debug.SetMemoryLimit` to 7/8
  of the less of `memory.high` and 15/16 of `memory.max`, 64 MiB at least, and prints one line with the figures.
- Tests: `go test ./common/memlimit/ ./main/ -run 'TestRead|TestLimit|TestGoLimit|TestSetGoLimit|TestMemoryLine'`.
- Upstream: golang/go#75164 would make the hook unneeded; until Go reads `memory.max` itself, keep it. Keep
  `common/memlimit` the same as niko-server's: a fix in one goes into the other.

## 7. REALITY: a ClientHello it accepted is not accepted again

Why: REALITY takes a ClientHello for a client's by its session id, sealed with an AEAD keyed from ECDH and
`random[:20]` (the nonce `random[20:]`, the whole handshake message the associated data), then checks the client's time
against `maxTimeDiff` and its shortId. Nothing remembered the hellos it accepted: within the window a captured hello
sent again byte for byte was accepted again, and REALITY answered it with a handshake of its own where it relays a
stranger's hello to the target. The replayer reads nothing from that answer (it has not the client's keys), but it
learns that the node is REALITY ("replay to distinguish"), and each replay costs the node a handshake (ML-KEM, and the
ML-DSA-65 signature with `mldsa65Seed`).

- New: `transport/internet/reality/replay.go`, the cache. `GetREALITYConfig` makes one with each config, that is one
  per listener (`transport/internet/tcp/hub.go`, and XHTTP's and gRPC's): another inbound on the same keys, such as
  raycontrol's for the previous keys, has its own.
- Hooks in `third_party/reality/`: in `common.go` the field `Config.FirstSeen`, and the same in `Config.Clone`, so that
  a clone shares the cache; in `tls.go`, `Server`, `config.FirstSeen(random, ClientTime)` is the last condition of the
  `if` that accepts a hello, after the AEAD, the version, the time and the shortId, under the lock that block holds
  (the cache has a lock of its own: that one is the connection's). Only a hello that passed all of them goes into the
  cache. A hit makes the condition false and the connection takes the path of a hello that failed: to the target,
  which every connection is mirrored to from its first byte. A hit and a miss do the same work up to there. No later
  place would do: once the handshake begins, the target's ServerHello has been read.
- The key is `ClientHello.random[:16]`. A hello that differs from an accepted one in any other byte of the handshake
  message fails the AEAD, so one that authenticates with the random of an accepted hello is that hello. How the hello
  is cut into records is not in the message: a key hashed from the bytes on the wire would miss the same hello sent in
  other records.
- Buckets by the authenticated ClientTime, W = `maxTimeDiff`: bucket k holds the hellos with k·W <= ClientTime <
  (k+1)·W, and goes once now > (k+2)·W. A hello passes the time check while |now − ClientTime| <= W, so after it is
  first accepted it must be remembered for up to 2W, and no hello of bucket k passes after (k+2)·W. Two generations by
  the time of insertion, turned every W, forget too soon: a client whose clock is 100 s fast (ClientTime = t+100),
  accepted at t one second before a turn, is replayable at t+150 with W = 120 s, and its generation is gone at t+121.
  At most three buckets live (now's, the one before and the one after); one that is over goes when the cache is next
  asked, that is at the next hello that authenticates, without a timer.
- A bucket holds 32,768 hellos at most; the next one starts it again, empty: refusing instead would let one client
  with the keys turn every other away. Restarts are counted, and a warning says how many, one line a minute at most,
  counts only. Three full buckets take 3.4 MiB (`TestReplayCacheMemory`); a listener that never had a client holds an
  empty map, and one that goes quiet after a busy spell keeps its buckets, up to those 3.4 MiB, until its next client.
  `firstSeen` takes some 170 ns for a new hello and 65 ns for a replay (`BenchmarkFirstSeen`, a 2.1 GHz Xeon).
- With `maxTimeDiff` 0, upstream's default, there is no time check and no cache: nothing bounds how long a hello would
  have to be remembered.
- No setting, nothing on the wire or in the client changes.
- What it does not stop:
  - a restart empties the cache: a hello captured before it can be replayed once within 2W after it;
  - the clock stepping back: if the node's clock steps back by D after buckets were dropped (a clock that ran ahead
    is corrected, a VM resumes), hellos from roughly the last D + W can be replayed again, as after a restart;
  - pre-play: an attacker on the path who holds the client's hello back and sends it first gets REALITY's answer, and
    the client's own hello, now the replay, lands on the target's site. The cache stops a replay after the original,
    not one before it;
  - an overflowed bucket forgets the hellos it held;
  - a config with `maxTimeDiff` 0.
- Tests: `transport/internet/reality/replay_test.go` (`go test -race ./transport/internet/reality/ -run Replay`; `-bench
  FirstSeen`): the fork's client through a proxy that sends its hello to REALITY first, then again on a new connection
  it joins the client to: the first is REALITY's, the replay goes to the target and the client gets the target's
  certificate (it succeeds without the hook). Hellos forged from the client's, as the test holds the server's key: a
  wrong shortId, a failed AEAD and a time past the window never reach the cache; hellos a second or two inside either
  edge of the window are accepted once; of sixteen copies at once, one. And the cache on a clock of the test's: the
  clock 100 s fast, the window's edges to the nanosecond, expiry and the memory it frees, overflow and its log line,
  concurrent calls, no cache without `maxTimeDiff`, a clone's shared.

## 8. XHTTP: what a client past REALITY holds before its UUID

Why: raycontrol's form A is XHTTP in `stream-one` over REALITY (raycontrol `docs/spec/xhttp-a-v1.md`). Every user of the
service has REALITY's keys, so what a client past REALITY can hold before VLESS reads its UUID must be bounded as it is
over RAW (§5): each stream of XHTTP is a VLESS connection of its own, and the streams of one connection cost the client
no handshake.

- **`stream-one` takes no request of another mode.** Upstream's server made a session for any request with a session id
  before it refused the request of the wrong mode: the session lived 30 s after the `400` (a map entry, its upload
  queue, two goroutines), and a GET with a session id was taken as the session's download, held until the client closed
  it, since nothing wakes a read from the session's queue. Hook in `transport/internet/splithttp/hub.go`, `ServeHTTP`:
  with `mode: "stream-one"`, a request with a session id or a seq is answered `400` before `upsertSession`. Other modes,
  `auto` among them, are as upstream has them.
- **A stream of `stream-one` has the deadlines of its stream.** `splitConn`'s deadlines did nothing, so §5's deadline
  did not reach a stream of XHTTP: a client past REALITY that opened streams and sent nothing more held each until it
  closed it. New: `transport/internet/splithttp/deadline.go`, the deadlines of a server's `stream-one` connection
  through `http.ResponseController`: for h2 those of the stream (a read deadline fails the read of the request's body; a
  write deadline resets the stream), for HTTP/1.1 the connection's, for h3 the QUIC stream's. They are set only until
  `ServeHTTP` returns (a `ResponseWriter` is not to be used after; h2's would panic), and fail after. Hooks: in
  `connection.go`, the `deadlines` field of `splitConn` and its three methods; in `hub.go`, `ServeHTTP` sets the field
  for a request without a session. A stream of another mode reads its session's queue, which no deadline wakes: its
  deadlines do nothing, as before. §5's deadline is the write's too: a stream whose client never opens h2's window is
  reset when it passes.
- **`serverIdleTimeout`: a connection without streams is closed.** The server's `http.Server` had no `IdleTimeout` and
  `HTTP2Config` (`h2Params`) has none, so a connection of h2 that had no stream stayed open until the client closed it.
  New setting `serverIdleTimeout` of `xhttpSettings` (seconds; `0`, the default, for none, as upstream; negative
  refused): the `IdleTimeout` of the server's `http.Server`, for h2 and HTTP/1.1, not h3 (QUIC has its own,
  `quicParams`). Hooks: `serverIdleTimeout = 31` in `transport/internet/splithttp/config.proto` (`config.pb.go`
  generated, `go run ./infra/vprotogen/main.go -pwd .`); the field, its check and its copy in
  `infra/conf/transport_method.go`, `SplitHTTPConfig`; one line in `hub.go`, `ListenXH`. The default stays `0`. A value
  set should be above the 300 s `ConnIdleTimeout` of Xray's client (`common/net/net.go`), so that the idle client closes
  first: at the same value the server's GOAWAY can meet a `stream-one` request the client just opened on a reused
  connection, which it cannot retry (its body is a pipe). raycontrol's `xhttp-a-v1` §9 proposes 600 s.
- **Closing a stream of `stream-one` does not wait for a write in flight.** `RemoveUser` (§1) closes a user's connection
  over XHTTP by its `splitConn`, the stream. Its close took the lock that a write holds while h2 blocks it on the window
  of a client that does not read: `RemoveUser` waited for that write, for good, and every `AddUser` and `RemoveUser` of
  the inbound behind it. Hook in `hub.go`: `httpServerConn` gets `abort`, set for a request without a session; when its
  `Close` finds the lock held, it first sets the stream's write deadline in the past (`deadline.go`, `abortWrite`),
  which for h2 resets the stream and ends the write. A close with no write in flight is as before.
- **Streams before their UUID: per connection, per listener and per source.** Upstream counted nothing: a client
  past REALITY could open streams on one connection as fast as h2 lets it, each a VLESS connection and a VLESS
  Encryption handshake before its UUID. New: `transport/internet/splithttp/preauth.go`. A request without a
  session, before its `200` and before it is given to the inbound, takes
  - a place among the streams of its connection that wait for their UUID: `serverPreAuthStreams`, 128 by default
    (`http.Server.ConnContext` gives each connection its count; h3 has none);
  - a place among those of its listener, from all its connections and sources, exempt ones and those without a source
    among them: `serverPreAuthCeiling`, 2048 by default, h3 too. The limits of a connection and of a source bound
    neither the connections nor the sources: within form A's handshake deadline (10 s, `xhttp-a-v1` §9), a source holds
    up to some 1,500 streams before their UUID and a relay's address some 15,000, and a few of them add up past what a
    node of 512 MiB has. Measured, a stream before its UUID holds 34 to 54 KiB of the server (below), so the default is
    some 70 to 110 MiB. **The default suits a node from about 1 GiB.** On one of 512 MiB it is more than the Xray unit's
    whole Go limit (memory-v1: `MemoryMax` 134.4 MiB, Go limit 102.9 MiB), before any authenticated connection: there
    `serverPreAuthCeiling` must be set from the memory budget. raycontrol is to render it from its memory budget
    (`xhttp-a-v1` §9; not done yet), a share of the Go limit over the cost of a stream (the worst case, below); 2048
    stays the default for the fork's own users. Past it, every new stream is refused, for everyone, until one leaves;
  - a place among those of its source, by the bucket's key (an IPv4 address, an IPv6 /64): a quarter of the ceiling,
    half for a source in `serverPreAuthExempt`, at least 1 (512 and 1024 with the default), so that no one source holds
    the listener: before it, two normal sources at their buckets filled 2048, and one relay's address alone. Not in the
    bucket's tables, whose generations forget sources and would take a live count with them: a map of its own, an entry
    for each source that has a stream waiting, gone at 0; two, as the buckets have two tables, one for the exempt
    sources and one for the others, so that a relay's IPv6 address and the others of its /64 do not count together under
    two shares. It is taken after the ceiling's place, so it holds no more sources than the ceiling streams, and 65,536
    at most whatever the ceiling is: a source new to a full map is over its share, `429`. None without a source, none
    with the ceiling off. What it does not stop: four sources at their share fill the ceiling (two relays), and four
    /64s are one IPv6 /48 or less; many sources, as many /64s, fill it still. That is the trade of the ceiling, the
    listener's availability for the process's memory;
  - a token of its source's bucket: `serverPreAuthRate` a second, `serverPreAuthBurst` at most, 50 and 1000 by default,
    by the address of `request.RemoteAddr` (the connection's, PROXY's when the listener takes it; never
    `X-Forwarded-For`, which a client writes), an IPv4 address or an IPv6 /64. The buckets of a listener are kept in two
    generations of 65,536 sources at most, turned when the newer is full or a generation old (a minute, or the time an
    empty bucket takes to fill if longer). A source forgotten because its generation aged out has a full bucket, as it
    would have had anyway. One forgotten because a generation filled up gets a full bucket it would not have had: a
    client that cycles through more than 2 × 65,536 sources within a generation resets every bucket, its own among them,
    and its key per /64 lets one IPv6 /48 hold 65,536 buckets. What bounds a source is its bucket: the streams it holds
    before their UUID are at most what the bucket lets through within the handshake's deadline (§5; 1000 + 50 × 60 with
    the defaults), and the sessions of VLESS Encryption they leave are bounded by its budget (§9). The limit of a
    connection bounds a connection, not a total: nothing caps the connections of a source at Xray; the listener's
    ceiling caps the total. There is no ceiling per /48 yet: `xhttp-a-v1` §9 (item 1) leaves it an open question, not a
    decision. A request without a source has no bucket, and keeps the limits of its connection and its listener: a
    unix socket without PROXY (`internet.UnixConnWrapper` gives `0.0.0.0:0`), `@`, empty, an unspecified address. One
    bucket for all of them would throttle every client behind them together; so, behind them, nothing bounds their
    rate but the front: form A's front gives PROXY.

  Past any of them it is answered `429`, with the headers and padding of any response, and nothing else is done. Go's
  h2 ends that response with its HEADERS and then resets the stream with `NO_ERROR`, as for any complete response whose
  request is still open (RFC 9113 §8.1): neither `REFUSED_STREAM` nor `INTERNAL_ERROR`. The checks go in that order:
  the connection's, the listener's, the source's share, the bucket. One that refuses the stream gives back the places
  it took before, so a stream refused by the ceiling holds no place of its connection, and one refused by its
  connection, its share or its bucket none of the listener's nor of its share; the token, which is not given back, is
  taken last, only by a stream that will wait. The
  listener's place is taken only below the ceiling (compare and swap), so a flood at the ceiling never counts above
  it; a stream refused by its bucket holds a place of the listener for the time of the bucket's check, and at the
  ceiling another may be refused for it. The places are given back, once, when VLESS has found the user
  (`splitConn`'s `Authenticated`, which `Process` calls through an interface on the connection from before VLESS
  Encryption) or when `ServeHTTP` returns, whichever is first, all with one compare and swap; the token is not (a
  stream that authenticates has done its handshake, and every user and leaked link has a UUID).

  Settings of `xhttpSettings`, for the server: `serverPreAuthStreams`, `serverPreAuthRate`, `serverPreAuthBurst`; left
  out, the default, raycontrol's starting numbers (`xhttp-a-v1` §9); `0` turns the limit off (the bucket, for either of
  its two); negative refused. In the protobuf (fields 32 to 34) `0` is the default and a negative number off. **Behind a
  proxy that does not speak PROXY** (an HTTP reverse proxy, a CDN: form B later), every client has the proxy's address
  and shares its connections, so the bucket and the limit of a connection count all of them together: turn them off or
  scale them there. Form A is behind raycontrol's front, which gives PROXY v2 over a unix socket.

  `serverPreAuthCeiling`, the listener's: left out, 2048; `0` off; negative refused; field 38, `0` the default and
  negative off. What a stream holds before its UUID, measured (`TestXHTTPPreAuthMemory`, Linux amd64, Go 1.27, h2c,
  100 streams a connection, the server's `HeapInuse` + `StackInuse` after a GC, less that with the connections open,
  over N; N = 1000 and 4000, each in a fresh process; `XRAY_TEST_MEASURE=1 go test ./proxy/vless/inbound/ -run
  'TestXHTTPPreAuthMemory$' -v`): 36 to 41 KiB in VLESS's read of its first 8 KiB, without VLESS
  Encryption; 34 to 39 KiB in VLESS Encryption's read of the client's hello; 47 to 54 KiB once its 1-RTT handshake is
  done, in the read of the first 8 KiB over it, with the ticket's session (§9). Two goroutines a stream (h2's handler,
  VLESS's `Process`), 12 to 18 KiB of stacks of it. Twice the ~20 KiB `xhttp-a-v1` §9 estimated. Not in it: what a
  connection holds (h2's and REALITY's, in the baseline), and the inbound's worker (its context and session). A
  connection of h2c without streams, measured the same way: 31 to 36 KiB with 40 connections (54 to 76 KiB with 10,
  noisier); REALITY's TLS state on top of it is not measured.

  That is the idle cost, what a stream holds when its client sends nothing more. **What a client can make a stream
  hold**, on purpose, adds:
  - the client's padding (§9): up to 64 KiB, once it has sent a little over 32 KiB; the key exchange is capped at 1232
    bytes;
  - its request's data that the server has not read, in h2's buffer of the stream: up to the stream's window, and a
    connection's streams together up to the connection's. The server is not always reading: its hello waits for a
    window the client opens, or for the gaps of its padding. With `xhttp-a-v1` §9's `h2Params` (3 MiB a connection,
    512 KiB a stream), some 24 KiB a stream at 128 a connection, and 512 KiB with one stream a connection; with Go's
    defaults (1 MiB and 1 MiB), 8 KiB and 1 MiB;
  - the connection's own, when the client opens one stream a connection: the ceiling counts streams, not
    connections, and nothing else at Xray caps a source's connections (raycontrol's front limits new TCP of an address,
    `conn-limit-v1`);
  - the GC's headroom: with `GOGC` 100 the heap grows to twice what is live before a collection; under the Go limit
    (§6) it collects sooner instead, at the cost of CPU. Live bytes are to be counted against half the limit or so.

  So a stream before its UUID costs some 54 + 64 + 24 ≈ 142 KiB at 128 a connection with §9's `h2Params`, and some
  54 + 64 + 512 + 35 ≈ 665 KiB, plus REALITY's, with one a connection: 2048 of them are some 280 MiB or 1.3 GiB. The
  stream's window is the most of it; a smaller `MaxReceiveBufferPerStream` lowers it. raycontrol is to size its
  ceiling from this worst case, not from the idle cost.

  `serverPreAuthExempt`: prefixes (CIDR) or addresses whose sources have a bucket of their own numbers,
  `serverPreAuthExemptRate` a second and `serverPreAuthExemptBurst` at most. Left out, each is ten times the others'
  number as it stands, 500 and 10,000 with theirs left out: the others' bucket off, the relays' is off too, so that no
  relay is limited where no one else is. Set, they hold whatever the others'. `0` turns their bucket off, an operator's
  choice; negative is refused; fields 36 and 37, `0` the default and negative off. Their bucket is by source as any
  other (a relay's address), in a table of its own: a relay's address holds at most what it lets through within the
  handshake's deadline, some 10,000 + 500 × 60 ≈ 40,000 streams before their UUID with the defaults. The limit of a
  connection still holds for them. On a raycontrol exit a relay masquerades its clients (raycontrol `relay-v1` §2), so
  all of them have the relay's address, which `conn-limit-v1` exempts from its limits of an address on purpose: the
  others' bucket would give all users of a relay one 50 a second. None at all would leave a relay's address unlimited,
  as nothing else counts its connections at Xray: some 50 connections a second × 128 streams, recycled within the
  handshake's deadline. raycontrol is to render its relays' addresses here (`xhttp-a-v1` §3.1, §9). The list is checked
  when the config is built (`splithttp.ParsePreAuthExempt`) and when the listener starts, whatever buckets are on: a
  name or a bad prefix is refused; an IPv4 prefix mapped to IPv6 is taken as IPv4. Field 35 of the protobuf.

  Hooks: in `hub.go`, the `buckets`, `preAuthWaiting` and `preAuthShares` fields of `requestHandler` (made in
  `ListenXH`), `ConnContext` of the server, the check at the top of the branch that gives a stream to the inbound (for a
  request without a session) and `conn.authenticated`; in `connection.go`, the field and `Authenticated`; in
  `config.proto` (`config.pb.go` generated), the seven fields; in `infra/conf/transport_method.go`, their JSON and
  checks; in `proxy/vless/inbound/inbound.go`, `Process`, the call once the user is found. Not for other uses of XHTTP:
  an inbound other than VLESS never says `Authenticated`, so over XHTTP its streams of `stream-one` count for their life
  (128 at once on a connection by default, where Go's h2 takes 250), and every new one takes a token: such a listener
  holds at most the ceiling's streams of `stream-one` at once in all, 2048 by default, and a source its share, whether
  they wait for anything or not. A stream-down GET of the other modes is not limited.
- **A negative `scMaxBufferedPosts` is refused** when the config is built (`infra/conf/transport_method.go`), instead of
  a panic at each session the server makes (the session's channel is made with that length).

### Tests

`go test -race ./transport/internet/splithttp/ -run 'StreamOne|ServerIdle|REALITY|PreAuth'`, `go test -race
./proxy/vless/inbound/`, `go test ./infra/conf/ -run TestXHTTP`

- `streamone_test.go`: POST and GET with a session id, with a seq and without: `400`, no session, no goroutine, nothing
  given to the inbound; a request of `stream-one` is taken. It fails without the hook.
- `splithttp/deadline_test.go`: over h2c, a read deadline ends the read, a cleared one does not; once the stream is
  over, the deadlines fail (without that guard, h2 panics).
- `proxy/vless/inbound/xhttp_test.go`: XHTTP in `stream-one` over REALITY as one of the transports of §1's and §5's
  tests (`testTransports`), its client a stream of h2 over REALITY (the only test of the package with REALITY under
  XHTTP; upstream's `splithttp_test.go` has none):
  - `deadline_test.go`: a client past REALITY that opens a stream and sends nothing is dropped at the deadline, its
    stream closed. It hangs without the deadlines.
  - `userconns_transport_test.go`: `RemoveUser` closes the user's streams, in each mode of VLESS Encryption, and not
    another user's; with a client that does not read, it does not wait, both once the stalled write has failed and while
    it is in flight. The last hangs without `abort`.
  - `TestXHTTPPreAuthStreams`: on one connection, two streams of a user, then 130 silent ones: 128 taken, 2 `429`.
    Without the call in `Process`, 126 are taken. `preauth_test.go`: `Process` calls `Authenticated` once the user is
    found, not for an unknown UUID.
- `splithttp/preauth_test.go`: over h2c, 133 silent streams on one connection, 128 taken and 5 answered `429` with the
  padding; another connection has its own 128; `Authenticated` (twice is once) and a stream that ends give the place
  back. On a clock of the test's, a source's bucket: 1000 taken then `429`, by address not port, IPv4 mapped or not,
  IPv6 by /64, `X-Forwarded-For` ignored even when trusted, 50 more a second, full after an hour; no bucket for `@`,
  empty, `0.0.0.0:0`, `[::]:0`; the two generations, their bound, a source forgotten (that check fails without the
  turns). Without the check, all are taken. The settings: smaller numbers, each turned off, the generation of a slow
  bucket. Over a unix socket with PROXY v2, two sources have their own buckets and two connections of one source share
  one; without PROXY, no bucket. With a raw framer, the `429`: HEADERS that end the stream, then `RST_STREAM`
  `NO_ERROR`. `infra/conf/xhttp_fork_test.go`: the three settings, left out, set, `0`, in `extra`, negative.
  `TestPreAuthExempt`: an exempt source, by default, takes 10,000 streams, more than another's 1000, and no more (with
  its bucket taken out of the code, it takes all); left out, its numbers follow the others': with their rate or burst
  off they are off together and it takes all 10,010, set they hold (5), and with the others' at 1 a second and 2 they
  are 10 and 20 (with fixed defaults, it takes 10,000 of 10,010 with the others off); with smaller numbers, by address,
  IPv4 mapped or not, IPv6 by /64, and its rate; with its bucket off, all; the limit of a connection holds; a name in
  the list is refused even with every bucket off (taken without the check, as before this). In `infra/conf`: the list
  normalized, in `extra` too, bad entries refused; the two numbers left out, set, `0`, negative, and left out with the
  others' rate off and burst 300 (0 and 3000), or with the others' rate off and their own rate 7 (7 and 10,000).
  `TestPreAuthCeiling`: with a ceiling of 5, six sources, a stream each within its bucket: one `429`; one without a
  source at the ceiling: `429`; `Authenticated` (twice is once), a stream that ends and one the inbound closes give the
  place back to the next, an authenticated one that ends gives no more; off, 2058 are taken and nothing is counted;
  over h2c, two connections of 127.0.0.1 share its 3 of 12. Without the check, all are taken; without the place given
  back, the next is refused; with it given back each time, two are taken. `TestPreAuthCeilingTakesNothing`: refused
  by the ceiling, a stream leaves its connection's places and its bucket's tokens as they were, and the token is
  there for the next (with the bucket checked first, it took one; without its connection's place given back, it held
  it); refused by its connection or its bucket, it holds no place of the listener (without it given back, it does).
  `TestPreAuthCeilingRace`, under `-race`: 32 goroutines open 9600 streams on 8 connections, against a ceiling of 16
  and 4 a connection, each authenticated before, after or as it ends, twice at once, or never: the counts are never
  below 0 nor above the ceiling, and end at 0 (with the place given back each time, they go below 0; without it given
  back, they end at 16); with 6 sources, a source's count is never below 1 nor above its share, and the map is empty
  at the end (with the share never given back, it is not). `TestPreAuthShare`: with a ceiling of 12, a source takes
  3 of 5 and gives back its connection's place and its token for the other 2, by IPv4 address and by /64, an exempt
  one 6; the others take the rest of the ceiling, and a source has its place back once a stream of its is
  authenticated or ends; none without a source or with the ceiling off. Without the check, a source takes 5; with the
  exempt share as the others', 3; with the share never given back, the next is refused. `TestPreAuthShareTable`: a
  full map of 65,536 refuses a new source, not one in it, and makes room at 0 (without the bound, it grows).
  `TestPreAuthShareExemptApart`: an exempt IPv6 address takes its 6 of 12 and a neighbour of its /64 its 3, whichever
  comes first (with one map, the second takes 0 or 3). `TestPreAuthCeilingPROXY`: over h2c behind PROXY v2, four
  sources, a stream each: the listener's ceiling of 3 refuses the fourth, at 3 waiting (without its check, all are
  taken).
  `TestPreAuthCeilingTakesNothing` also: refused by its share, a stream gives back its connection's place and the
  ceiling's and takes no token (without that, it holds them). `infra/conf/xhttp_fork_test.go`:
  `serverPreAuthCeiling` left out, set, `0`, in `extra`, negative, in `extra` too (taken without the check).
- `proxy/vless/inbound/preauth_memory_test.go`, `TestXHTTPPreAuthMemory`, only with `XRAY_TEST_MEASURE=1` (some
  10 s; not in CI): the measure above, in its log. Each measure is a server process of its own, its client another,
  so that neither the client's memory nor a measure before is counted. It checks nothing: the number is for this file
  and raycontrol's budget.
- `splithttp/reality_test.go`: `Test_ListenXHAndDial` over REALITY, the server in `auto` and in `stream-one`, the client
  in `auto` (which picks `stream-one` over REALITY).
- `splithttp/idle_test.go`: with `serverIdleTimeout` 1, a connection of h2 whose stream is over is closed after a
  second; without it, it is open after three. `infra/conf/xhttp_fork_test.go`: the setting, in `extra` too, and a
  negative one refused; a negative `scMaxBufferedPosts` refused, in `extra` too (taken without the check).

Under `-race`, upstream's `Test_ListenXHAndDial_TLS` and `Test_ListenXHAndDial_QUIC` fail with races of their own (the
TLS listener's certificate reload against its OCSP ticker; the QUIC test's `serverClosed`), the same without this
section's changes.

## 9. VLESS Encryption: the sessions of tickets have a budget

Why: each 1-RTT handshake of VLESS Encryption puts a session in its instance's table for its ticket (with `600s`, kept
300 to 600 s and then up to 3 min more for the reaper), and each 0-RTT handshake a key into the session of its ticket,
both before the UUID is read. Nothing bounded the table nor the keys of a session: a client past REALITY (or TLS) could
fill the memory of the process with handshakes alone. Over RAW the price of REALITY and the limit of new connections of
an address slow that; over XHTTP (§8) the streams of a connection cost no REALITY handshake.

- New: `proxy/vless/encryption/sessions.go`. An instance (a VLESS inbound with `decryption`) counts entries: a session
  is one, each of its 0-RTT keys one more.
  - A session takes 1024 keys (`maxSessionKeys`); the 1025th 0-RTT handshake on its ticket gets the answer to an expired
    ticket (noise), the client makes a new session with 1-RTT, and the refused key is not kept.
  - Past 65,536 entries (`sessionBudget`) the oldest sessions are evicted with their keys, from the front of `Tickets`
    (in the order of issue). The count is one atomic of the instance and one in each session, so an eviction is O(1) on
    average: each frees one entry at least. A client whose session was evicted gets the answer to an expired ticket on
    its next 0-RTT and makes a new one: one 1-RTT handshake more, not a refusal.
  - The reaper takes sessions by the time of their ticket: from the front of `Tickets`, those issued more than the
    longest life of a ticket (`max(SecondsFrom, SecondsTo)`) and 2 min ago (`reapAfter`), skipping tickets whose session
    is gone. Upstream's noted one ticket a minute in `Lasts` and took the sessions up to it; with that one evicted, it
    would have taken them all. `Lasts` is gone.
  - A 0-RTT handshake finds its session under the read lock and stores its key after: an eviction or the reaper can come
    between. They mark the session `evicted` under the write lock, and a key for a session so marked is not counted, nor
    kept; the handshake gets the answer to an expired ticket. Keys are counted under the read lock, so an eviction never
    misses one.
- Hooks in `proxy/vless/encryption/server.go`: the fields `issued`, `keys` and `evicted` of `ServerSession` and
  `entries` of `ServerInstance`; `Lasts` removed; the reaper's body is `reapLocked`; in the 0-RTT path, `LoadOrStore` is
  `addKey`, whose refusal takes the path of an expired ticket; in the 1-RTT path, the insertion is `addSession`.
- The numbers are raycontrol's starting ones (`xhttp-a-v1` §9), constants in `sessions.go`: at an estimated 250 bytes an
  entry, 16 MiB at most an instance. They hold for every transport, RAW too: an inbound whose clients hold more than
  65,536 sessions and keys within a ticket's life sees more 1-RTT handshakes than before.
- Tests: `proxy/vless/encryption/sessions_test.go` (`go test -race ./proxy/vless/encryption/`), handshakes of the fork's
  client and server over a pipe in memory: 70,000 sessions added as the 1-RTT handshake adds them (as many real
  handshakes take some 15 s) leave 65,536 entries, the oldest gone, and the client whose session was evicted gets the
  answer to an expired ticket on 0-RTT, then makes a session with 1-RTT (eviction off: 70,002 entries); 1024 0-RTT
  handshakes on a ticket pass, the 1025th gets the answer to an expired ticket (without the cap it passes), then 1-RTT
  does, and a key seen is a replay; on a clock of the test's, with the three oldest sessions evicted, the last of them
  the one upstream noted for the minute, the reaper at that minute leaves the others (upstream's takes them all), and
  takes them at their time to the second; a session evicted by a hook between the lookup and the key: the handshake gets
  the answer to an expired ticket and the count does not grow (without the mark it passes); handshakes at once on shared
  tickets with evictions keep the count equal to the table.
- **What a 1-RTT hello may make the server hold.** The server reads the hello in pieces: the IV and the relays
  (`16 + RelaysLength`, fixed by its own keys: 1104 bytes with one ML-KEM-768 key), the length of the key exchange
  (18), the key exchange, and, after its own hello, the length of the client's padding (18) and the padding. Two
  lengths are the client's: upstream made each buffer at the length the client declared, up to 65,535, and waited in
  `io.ReadFull` until the handshake's deadline, so anyone with the link's public key made each stream before its UUID
  hold 64 KiB for an 18-byte header. Now:
  - The key exchange is at most `maxPfsKeyExchangeLength`, 1184 + 32 + 16 = 1232: the fork's client sends exactly its
    ML-KEM-768 encapsulation key, its X25519 key and the tag (`client.go`, `pfsKeyExchangeLength` is 18 + 1184 + 32 +
    16, whatever its keys and padding). Past it, the error of a bad hello (`too long length`): the handshake fails and
    the connection is closed, as for a key exchange too short. Upstream took more for "more public keys in a future
    version"; a client of such a version would be refused here.
  - The padding cannot be capped below what the protocol takes. It is the client's own (`ClientInstance.Init`'s
    padding); the server's padding string is for the server's hello only, the two need not agree, and the server never
    learns the client's. `ParsePadding` takes a sum of lengths up to 65,553, so a record of up to 65,535, which is what
    its 16-bit length carries: the whole hello is then 16 + 1088 + 1250 + 65,553 = 67,907 bytes, read in its pieces,
    never at once. So the padding is read into a buffer that grows as it comes (`readGrowing`, from 4 KiB, doubling, to
    the length declared): a length declared but not sent costs 4 KiB. The buffer doubles once it is full, before the
    next read, so it holds at most about twice what the client has sent: 32 KiB sent hold the 64 KiB buffer (and the
    32 KiB one, garbage until the next collection).

  Hooks in `server.go`: the check after `too short length`, the constant and `readGrowing` at the end of the file.
  Tests: `proxy/vless/encryption/hello_test.go`. A hello crafted as the client writes it, its key exchange of 1232
  bytes, is answered; of 1233 and 65,535, only its header sent, refused at once (without the cap, the server waits for
  the rest); of 1231, refused. A client of the fork with the largest padding `ParsePadding` takes (`100-65553-65553`;
  one more is refused) connects in each mode of XOR. A client that declares 65,535 bytes of padding and sends none: no
  read of the server is given more than 4 KiB (without `readGrowing`, one of 65,535).

## Who pins it

raycontrol builds its Xray from this fork by commit (`XRAY_COMMIT` in raycontrol's `deploy/versions.env`). A
release is rebuilt from its pin, so the branches that hold the pins are never rewritten or deleted:

| raycontrol | Commit | Branch |
|---|---|---|
| v0.2.0 … v0.20.x | `a4a3dff`: upstream v26.10.31, without changes | upstream's history |
| v0.21.0 … v0.24.x | `88b1d7b` (tag `v26.10.31-raycontrol.1`) | `raycontrol/v26.10.31` |
| v0.25.0 | `5648b7a` | `raycontrol/v26.10.31` |
| v0.25.1 | `15f4069` | `raycontrol/v26.11.9` |
| v0.26.0 … v0.34.x | `46b58d4` | `raycontrol/v26.11.9` |
| v0.35.0 | `fd9d28f` | `raycontrol/v26.11.9` |
| v0.35.1 on | `a683d47` | `raycontrol/v26.11.9` |

The interop tests of niko-server and Niko run upstream's Xray (`676eaf6`, `a4a3dff`), not the fork's.
`claude/clever-feynman-w0e2v1` is the old working line; every pin is on the two `raycontrol/*` branches as well.

## Working on it

- The newest `raycontrol/<version>` is the fork's default branch. A change goes there by a pull request from a branch
  of its own, with a test that fails without it and its section in this file.
- A new upstream version is a new branch: upstream's tag with the fork's commits rebased onto it, as v26.10.31 became
  v26.11.9 (`git switch -c raycontrol/v26.11.9 raycontrol/v26.10.31 && git rebase --onto v26.11.9 v26.10.31`). The
  tests named in each section pass on it. Then raycontrol moves `XRAY_COMMIT`, the default branch moves to the new
  branch, and the old branch stays.
- Checks (`.github/workflows/checks.yml`): "Commit messages" (no bare `#N`; in a fork GitHub links a bare `#N` to
  upstream's issues, so write `arngory/Xray-core#N`) and "Secrets" (gitleaks, rules in `.gitleaks.toml`). Both take
  only the pull request's own line, not upstream's commits. Upstream's workflows (`test.yml` and the rest) run as
  upstream has them, but for one change: `test.yml` runs on Linux and Windows, not macOS (deferred by raycontrol's
  owner on 2026-11-30: macOS runners kept not showing up, and a job cancelled while waiting, or one that waited and
  then failed upstream's live-DNS test `TestTCPLocalNameServerWithCache`, marked pull requests red with nothing of
  the fork failing). Put `macos-latest` back in its matrix when they are reliable.
- Upstream's tests (`test.yml`, on Linux and Windows) need `geoip.dat` and `geosite.dat` from the Actions
  cache that "Scheduled assets update" fills from XTLS/Xray-rules-dat. GitHub runs no schedule in a fork until it is
  turned on, and drops a cache nobody used for 7 days: when the tests miss the files, run that workflow by hand on
  the default branch (Actions → Scheduled assets update → Run workflow), or turn its schedule on.
- The fork's own tests run on both, and ran on macOS too until it was deferred: Vision's splice is Linux's (and Android's), so only there do they look for it.
- A pull request that changes the checks themselves is merged by the owner.
- The rules shared with raycontrol, niko-server and Niko: raycontrol's
  [CONTRIBUTING.md](https://github.com/arngory/raycontrol/blob/main/CONTRIBUTING.md).
