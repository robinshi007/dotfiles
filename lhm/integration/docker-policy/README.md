# Docker published-port acceptance (offline VM only)

Use a fresh, disposable Debian 13 amd64 **full VM** with systemd, a trusted
root console and a kernel supporting namespaces, veth, bridge, overlayfs and
Netfilter NAT. Verify the kernel, initrd and pristine disk checksums before
booting a private copy. Use unprivileged QEMU with no NIC, shared filesystem,
host devices, forwarded ports or host sockets. Never export the Docker socket.
Use no credentials, production data or existing workloads.
This test changes the guest's live IPv4 filter. Never deploy its rules or
run it outside this disposable fixture.

Stage one trusted revision offline on the guest's own ext4 disk under
`/opt/lhm`: copy `integration/docker-policy/{run.py,client.py}` and the
`src/lhm/` package hierarchy. Include only directories and `.py` files in
`src/`; exclude all `__pycache__`, bytecode and build artifacts.
**Before execution**, independently verify the staged files against the
trusted revision, including the entry script itself. Inspect every path
component from `/` down: all ancestors and staged entries must be root-owned,
not group- or other-writable, with real directories and single-link regular
files only (no symlinks). The runner cannot authenticate itself before
Python executes it. It reads its sibling client and imports from `../../src`.

Use a direct root login (real and effective UID 0) in PID 1's mount, PID,
network and user namespaces. Keep stdin, stdout and stderr on `/dev/ttyS0`,
`/dev/console` or `/dev/tty1`. No SSH, PTY, redirected runner output or
environment variables starting with `SSH_` or `DOCKER_`.

Stage packages before boot from Debian `trixie main` and `trixie-security main`
using isolated APT lists/cache and the guest's package status. Require APT's
Debian archive keyring verification of signed metadata and package hashes.
Include `docker.io`, `docker-cli`, `iptables`, `iproute2`, `nftables`,
`python3` (3.13), `kmod`, `systemd`, `bash`, `coreutils`, `findutils`,
`tar`, `libc-bin` and missing dependencies. Install only inside the offline
guest. The verified baseline used Debian Docker 26.1.5, cgroup v2 and
overlay2. On the fresh guest, set `/etc/docker/daemon.json` to
`{"iptables":true,"userland-proxy":false}` before starting Docker. Check
`docker info` against the guest's local daemon (no remote context).
Run containerd and Docker, with no SSH server, unrelated non-loopback
listeners, firewall managers or concurrent rule writers. Use only the local
root-owned `/run/docker.sock`, held by the guest `dockerd` identified by
`/run/docker.pid`. No TCP API, custom config path, `hosts`, direct routing,
docker-proxy or native Docker nftables backend. Use matching iptables,
iptables-save and iptables-restore alternatives (nft or legacy, never mixed).

## Guest console only: build a fixed-response image

Stop unless you have independently confirmed the isolation above. In an empty
guest working directory, use Bash and the installed Debian Python interpreter
and libraries. No registry, build service, bind mounts or socket access from
the container are needed.

```bash
set -euo pipefail
case "$(systemd-detect-virt)" in qemu|kvm) ;; *) exit 1 ;; esac
test "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU
if compgen -e SSH_ || compgen -e DOCKER_; then exit 1; fi
test "$(ls /sys/class/net | sort | xargs)" = "docker0 lo"
test -z "$(ip route show default)$(ip -6 route show default)"
docker() { command docker --host=unix:///run/docker.sock "$@"; }
docker info
test -z "$(docker ps -aq)"
mkdir -p rootfs/{lib64,lib/x86_64-linux-gnu,usr/bin,usr/lib}
cat >rootfs/web.py <<'PY'
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Web(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass

ThreadingHTTPServer(("", 8080), Web).serve_forever()
PY
cp /usr/bin/python3.13 rootfs/usr/bin/
cp -a /usr/lib/python3.13 rootfs/usr/lib/
cp -L /lib64/ld-linux-x86-64.so.2 rootfs/lib64/
python3 - <<'PY' | xargs cp -L -t rootfs/lib/x86_64-linux-gnu/
import http.server
with open("/proc/self/maps") as maps:
    print(*{s.split()[-1] for s in maps if "/lib/x86_64-linux-gnu/" in s}, sep="\n")
PY
ldconfig -n "$PWD/rootfs/lib/x86_64-linux-gnu"
tar -C rootfs -cf - . | docker import - policy-web:local
```

## Guest console only: establish the unfiltered baseline

Continue in the same isolated guest shell. Use only the connected TEST-NET
subnet. Do not add a default route or custom filter rules. Both published
ports must reach the **same** container port on the default bridge.

```bash
ip netns add lhm-client
ip link add lhm-in type veth peer name peer netns lhm-client
ip addr add 192.0.2.1/24 dev lhm-in
ip link set lhm-in up
ip -n lhm-client addr add 192.0.2.2/24 dev peer
ip -n lhm-client addr add 192.0.2.3/24 dev peer
ip -n lhm-client link set peer up
ip -n lhm-client link set lo up
docker run --pull=never --network bridge --name lhm-policy-web -d \
  -p 192.0.2.1:18080:8080/tcp -p 192.0.2.1:18081:8080/tcp \
  policy-web:local /usr/bin/python3.13 /web.py
docker port lhm-policy-web
iptables -t nat -S DOCKER
```

Check that both DNAT entries target the same bridge address and TCP 8080.
Once the service is ready, verify both sources against both ports (18081 is
the control). Each pair must return two HTTP/1.1 200 responses with body `ok`
on **one** source-bound TCP connection. Neither source is blocked at baseline.

```bash
ip netns exec lhm-client python3 - <<'PY'
from http.client import HTTPConnection

for source in ("192.0.2.2", "192.0.2.3"):
    for port in (18080, 18081):
        c = HTTPConnection("192.0.2.1", port, timeout=5, source_address=(source, 0))
        c.connect()
        sock = c.sock
        assert sock.getsockname()[0] == source
        for _ in range(2):
            c.request("GET", "/")
            r = c.getresponse()
            assert r.version == 11 and r.status == 200 and r.read() == b"ok"
            assert c.sock is sock and sock.fileno() >= 0
        c.close()
PY
```

## Guest console only: opt in and run

Before creating the sentinel, independently inspect the QEMU launch options
and guest mounts (`/proc/self/mountinfo`). Confirm no host paths, shared
mounts, passthrough, guest agent, virtio ports, vsock or external network.
Detach staging media. Check `ss -lntup`: the only non-loopback sockets
must be TCP listeners on `192.0.2.1:18080` and `192.0.2.1:18081`.
Docker 26 reserves both even without a proxy. The runner requires distinct
root-owned socket inodes held exclusively by the identified `dockerd` PID.
Check `ip -d addr` and `ip -n lhm-client -d addr`: guest links exactly
`lo`, `docker0`, its single container veth and `lhm-in` (.1); client links
only `lo` and the matching peer (.2 and .3). Neither namespace may have an
IPv4 or IPv6 default route. Confirm `/run/netns/lhm-client` and the daemon
socket are root-owned, not symlinks. Require just the mount-free fixture
container on the default NAT bridge. Check `iptables -S`: the first FORWARD
rule must be the sole jump to DOCKER-USER, empty or RETURN only.

Inspect `ip -n lhm-client -4 rule show` and both families' `route show table all`:

* IPv4 rules must be only `from all` lookups of local (0), main (32766)
  and default (32767). Require exactly seven kernel routes: local-table
  loopback `127.0.0.0/8`, `127.0.0.1` and broadcast `127.255.255.255`;
  local-table `peer` addresses `.2`, `.3` and broadcast `192.0.2.255`;
  main-table link route `192.0.2.0/24` on `peer` with preferred source
  `192.0.2.2`. No gateways, next hops or encapsulation.
* IPv6 permits only gateway-free kernel routes on `lo` or `peer` for
  `::1`, `fe80::/64`, `ff00::/8` or local link-local addresses.

Stop on any doubt. Only after all checks and the baseline above,
attest this boot with a fresh, single-link regular
file (root:root, 0400, exact boot ID including newline). The sentinel and
runner guards cannot prove isolation.

```bash
marker=/run/lhm-docker-policy-disposable
( set -C; umask 077; cat /proc/sys/kernel/random/boot_id > "$marker" )
chown root:root "$marker"
chmod 0400 "$marker"
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/bin/python3.13 -ISB /opt/lhm/integration/docker-policy/run.py --disposable-guest
```

The runner checks the fixture inventory against the planner. A detached
supervisor rechecks the fixture and forks a writer that calls apply twice to check
idempotence: a DOCKER-USER jump matches NEW TCP on `lhm-in` by conntrack
original destination `192.0.2.1:18080`, not the shared DNAT target.
A temporary chain returns `192.0.2.2/32` to Docker and drops other sources.
Expect a fresh .3 connection to time out and the DROP counter to rise,
while .2, the existing .3 connection and .3 on control port 18081 still work.

The supervisor handles cleanup independently of the probe parent and writer.
It must reap the writer and any orphaned restore children first. After 45
seconds it attempts to kill the writer process group, allowing 5 more seconds
to reap; it refuses cleanup if writers may still be active. Even a failed
or killed writer may have committed.

After reaping, a rollback request, writer failure, parent disconnect or
receive timeout (25 seconds per wait) triggers a cleanup attempt. Only an
exact read-back of the expected chain, jump and ordered rules with unchanged
underlying filter and NAT authorizes removal of those test entries alone.
Writes use `iptables-restore --test` then `--noflush` restore
(2-second lock wait, 5-second command timeout). Normal completion requires
matching filter/NAT snapshots, fixture revalidation and fresh connections
from both sources to 18080. These bounds are not a recovery guarantee:
supervisor death, command failure or rule drift can leave changes behind.

Exit `0` requires all checks to succeed; `77` means NOT RUN (arguments, guard,
lock or preflight failure); `1` means failure after arming, including probe,
interruption or rollback failure. Never assume cleanup on failure or missing
status. Discard the VM regardless of outcome; retry only on a clean copy.

## Offline guest evidence (2026-12-13)

Two separate runs inherited `SIGCHLD` set to ignore (SHA-256 prefixes:
`run.py 72795226d49f`, `client.py b1ee3bfd4afc`). The normal run exited `0`.
In the other run, after the full ruleset committed, an independent guest
observer used a pidfd to kill only the test writer, not the supervisor.
The runner exited `1` as expected. Independent checks after rollback found
normalized filter and NAT hashes unchanged from baseline and no residual
LHM chain or jump. Each of the four client/port pairs received two HTTP 200
responses on the same persistent connection. This tests neither supervisor
death nor production enforcement.

## Installed docker-policy checklist (NOT RUN)

Independent acceptance for the [manual lifecycle](../../README.md#manual-docker-policy-experimental),
not another `run.py` mode. Use fresh offline full VM copies with the isolation
above. Install the reviewed CLI with the official installer instead of staging
the fixture under `/opt/lhm`. Use the guest console and the unfiltered
two-port topology above. Never run these checks on the host or in production.

- [ ] Record revision, wheel and launcher hashes, kernel, Docker and backend
  versions. Independently capture container identity, bindings, normalized
  nft, filter and NAT snapshots and both sources' HTTP results on both ports.
  Hold a connection from `192.0.2.3` to `18080` open across installation.
- [ ] Use a trusted root-owned version 1 policy for `lhm-in`, TCP
  `192.0.2.1:18080`, source `192.0.2.2/32`. Verify initial `status` reports
  no state. Check refusal without writes for untrusted input/runtime, wrong
  console, cancelled confirmation and contention on each lock.
- [ ] Confirm `install` at the installed CLI. Check journal ownership, modes,
  `active`, target and chain against independent observations. Verify first
  jump and RETURN/DROP counters, allowed HTTP 200, denied new connections
  timing out, existing connection and control port usable beyond 60 seconds.
  Check `status`, no-op `recover`, duplicate install refusal and exclusion
  of temporary and UFW writers.
- [ ] On separate copies test Docker restart and reboot. Record actual rule
  loss and reachability before intervention; verify no automatic replay.
  With exact rules absent and unchanged target, verify failing `status`,
  measure the exposure gap, confirm manual `recover` and repeat fresh probes.
  Track any connection established during the gap separately.
- [ ] On fresh copies test changed container ID, binding drift, partial or
  reordered rules, unsafe or corrupt state and interruption before and after
  each live write. Record journal phase and actual rules independently.
  Verify no replay, adoption or cleanup on drift. Check that an unchanged
  snapshot restores the prior state and an exact commit can be verified
  despite a writer error. Inject transient identity drift at read-back and
  verify failure without a second probe. Inject one-shot `EIO` at final
  directory sync after rename and unlink; verify failure and restoration of
  the interrupted journal without a live probe. Only `EINTR` permits a sync
  retry. Verify no second firewall write and a manual intervention warning
  if journal restoration fails.
- [ ] For `pending` and `removing`, verify `recover` refuses. Confirm
  `remove` deletes only exact owned rules or, on a clean same-target
  baseline, clears only the journal with no firewall write. With absent
  rules and `active`, verify `remove` refuses and preserves state.
- [ ] Confirm `remove` on the clean lifecycle path. Verify no journal or LHM
  rules, baseline snapshots, all four fresh HTTP probes and released locks.
  Record failures and untested cases separately. Discard every VM.
