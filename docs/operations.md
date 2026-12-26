# Operating Meduza NP nodes: install, enroll, upgrade, recover

This guide covers nodes. The manager has its own guide: `packages/meduza-np-manager/deploy/podman/README.md`.
Each statement below names what has been verified. Anything not yet verified is marked as such.

## 1. Choose a deployment

| Host | How it runs | Updates | Status |
| --- | --- | --- | --- |
| Linux with Podman | `meduza-np-base-container`: updater + planner containers | updater, store backend, atomic switch | verified (bridge rootful + rootless, host rootful; amd64) |
| Linux without containers | store layout under `/var/lib/meduza-np/store`, systemd units | updater, store backend | verified with `tools/native-e2e.sh` (systemd, amd64) |
| OpenWrt | native packages (`.apk` on 25.12+, `.ipk` on 24.10), procd, optional LuCI app | updater, native package manager (not atomic) | verified on OpenWrt 25.12.6 (apk) and 24.10.8 (opkg) userspace, x86_64: install, updater upgrade + self-update, removal (`tools/openwrt-pkg-e2e.sh`); no real router yet |

Install only what the node should do. A feature exists only when its package is installed. It runs only once the
manager publishes configuration for it.

## 2. Install

### 2.1 Podman (recommended for Linux)

See `packages/meduza-np-base-container/README.md`. In short:

```sh
install -m 0600 deploy/podman/meduza-np.env.example /etc/meduza-np/node.env   # MEDUZA_NP_COMPONENTS=wireguard,cli,...
cp deploy/podman/meduza-np*.{container,volume,network} /etc/containers/systemd/
systemctl daemon-reload && systemctl start meduza-np-updater meduza-np-planner
```

On blank volumes the updater checks the signed channel and installs planner + the selected components (+ required
dependencies). The planner container waits for that, installs the Alpine packages those components need and
starts. Watch it with `podman logs -f meduza-np-updater`.

Routers (`frr` component): the planner container needs CAP_SYS_ADMIN (run.sh adds it; with Quadlet uncomment
`AddCapability=SYS_ADMIN`) and `net.ipv4.ip_forward=1` (`--sysctl`/`Sysctl=` in bridge mode, on the host in host mode).
mDNS (`avahi` component): CAP_SYS_CHROOT the same way (`AddCapability=SYS_CHROOT`). The planner container otherwise
runs with a fixed minimal capability set (`DropCapability=ALL` + the list in the unit), not Podman's defaults.
Without systemd units, `run.sh` enables `podman-restart.service` so the containers return after a reboot (the user unit when
run as a rootless user, with lingering). Rootless (bridge mode only): see the base-container README, section Rootless.

### 2.2 Linux without containers

1. Download the `meduza-np-updater` archive for your platform from the release named by the signed channel and
   check its SHA-256 against `releases/<group>/manifest.json`. That first check is the trust anchor: verify the
   manifest signature against the published release key with any Ed25519 tool, or compare the digest on a second
   machine.
2. Install the baseline updater, the trust store and the launcher:
   ```sh
   mkdir -p /tmp/u && tar -xzf meduza-np-updater_*_linux-amd64.tar.gz -C /tmp/u
   install -D -m 0755 /tmp/u/usr/bin/meduza-np-updater /usr/lib/meduza-np/baseline/meduza-np-updater
   install -D -m 0644 release-keys.json /etc/meduza-np/trust/release-keys.json
   ```
3. Install the components and link the system paths:
   ```sh
   MEDUZA_NP_COMPONENTS=wireguard,cli /usr/lib/meduza-np/baseline/meduza-np-updater apply
   /usr/lib/meduza-np/baseline/meduza-np-updater system-links /
   ```
   `apply` exits with code 75 because it also installed the updater package; the first start of the service
   finishes that takeover (recorded in the journal). `system-links` links `/usr/libexec/meduza-np`, `/usr/share/meduza-np/{packages,packaging,dashboard}`,
   `/usr/lib/meduza-np/{providers,updater-run}` and the installed `/usr/bin/meduza-np*` binaries into `/var/lib/meduza-np/store/current`. It refuses to replace real files.
4. Install the units from `/usr/share/meduza-np/packaging/{planner,updater}/systemd/` into `/etc/systemd/system/`, then
   `systemctl enable --now meduza-np-updater meduza-np-planner`.
   Optional settings go in `/etc/meduza-np/updater.env` (channel, window, `MEDUZA_NP_UPDATE_AUTO`).

Service software (wg, openvpn, frr, dnsmasq, …) comes from the distribution unless a `-pkg` provider is installed;
`meduza-np doctor` lists what is missing.

### 2.3 OpenWrt

1. Find the package architecture: `. /etc/openwrt_release; echo $DISTRIB_ARCH`. Release assets exist for `x86_64`,
   `aarch64_generic`, `aarch64_cortex-a53`, `aarch64_cortex-a72`, `aarch64_cortex-a76`, `arm_cortex-a7_neon-vfpv4`,
   `arm_cortex-a9_vfpv3-d16` and `arm_cortex-a15_neon-vfpv4` (static binaries; MIPS and FPU-less ARM are not
   supported yet). The LuCI app is architecture-independent (`_all.ipk` / `_noarch.apk`).
2. Download from the GitHub Release of the group and check each file's SHA-256 against
   `releases/<group>/manifest.json` (same trust anchor as §2.2). The packages are not signed with an opkg/apk feed
   key; the updater verifies the signed group instead.
3. Install `meduza-np-planner` first, then `meduza-np-cli`, the wanted plugins, `meduza-np-updater` and optionally
   `meduza-np-dashboard-openwrt` (LuCI → Services → Meduza NP):
   * OpenWrt 25.12 and later: `apk add --allow-untrusted ./meduza-np-planner_<version>_<arch>.apk …`
   * OpenWrt 24.10: `opkg install ./meduza-np-planner_<version>_<arch>.ipk …`

   The planner and updater services are enabled and started by the packages; an installed plugin is registered at
   once. The updater package carries the release trust store (`/usr/share/meduza-np/trust/release-keys.json`).
4. Service software is not pulled in automatically (an update never installs system packages). Install what the
   features need from the OpenWrt feeds, e.g. `wireguard-tools kmod-wireguard`, `tinc`, `openvpn-openssl` (or
   `meduza-np-openvpn-pkg`), `frr frr-zebra frr-mgmtd frr-bgpd frr-bfdd frr-ospfd frr-vtysh`; `meduza-np doctor` lists what is
   missing.
   mDNS (`meduza-np-avahi`) needs the D-Bus build of Avahi: `apk add avahi-dbus-daemon` (or `opkg install
   avahi-dbus-daemon`), then `/etc/init.d/dbus restart; /etc/init.d/avahi-daemon restart`. The dbus package starts
   its daemon before Avahi's bus policy is installed, and until dbus is restarted avahi-daemon is refused the name
   `org.freedesktop.Avahi` and exits (logread: "not allowed to own the service"). With the distribution's daemon
   running use avahi mode `system`; `managed` is refused while it runs (D54).

State lives in `/etc/meduza-np-state` (overlay), runtime files in `/var/run/meduza-np`. Every component derives these
paths itself, so no environment variables are needed. Optional updater settings go to `/etc/meduza-np/updater.json`
(`baseUrl`, `channel`, `autoApply`, `window`, `checkIntervalSeconds`). Removing the packages stops and disables the
services; state under `/etc/meduza-np-state` and `/etc/meduza-np` is kept.

The default signed update source is `https://cubesky.github.io/meduza-network-planner-v2`.
Older native updater builds default to an obsolete `meduza-np.github.io` URL that returns 404.
For those builds, set `baseUrl` in the existing `updater.json` (preserving its other options), restart
only `/etc/init.d/meduza-np-updater`, and use `meduza-np update check` to verify without installing.
An empty new updater store can also hide remote controls until its first jittered check in older
planner builds. A fresh local `meduza-np status --json` report with `update.remoteControl: true`
confirms planner support; refresh Manager after the next report or request `meduza-np sync`.

## 3. Enroll with the manager

1. In the manager: Nodes → create the node → "enrollment token" (single use, expires).
2. On the node, one of:
   * `meduza-np enroll --url https://manager.example.net --token <token> [--ca-file manager-ca.pem]`
   * unattended (containers, provisioning): `MEDUZA_NP_ENROLL_URL` and `MEDUZA_NP_ENROLL_TOKEN_FILE` (preferred over
     `MEDUZA_NP_ENROLL_TOKEN`) and optionally `MEDUZA_NP_MANAGER_CA_FILE` in the planner's environment. They are used
     only while the node is not enrolled yet.
3. The node creates its Ed25519 identity locally (`/etc/meduza-np/identity/` or the node volume). The private key never
   leaves the node. `meduza-np status` shows sync state, revisions and backoff.

Local dashboard (`dashboard` component): sign-in through the manager requires `MEDUZA_NP_DASHBOARD_PUBLIC_URL` (HTTPS,
TLS cert/key for non-loopback listening). Offline, `meduza-np dashboard-link` (root) prints a single-use link that is
valid for 10 minutes.

## 4. Upgrade

Manager node lists, node status/settings, and the dashboard overview/updates page show the updater's package
installation progress: current package, verified download count, actual downloaded bytes, install/activation and
registration phases, failure reason and next automatic check. Manager progress arrives with the node's normal
reports; the dashboard updates page polls every 3 seconds. An applied configuration can still have packages
waiting for installation. A 100% download is followed by installation, system dependency preparation and
registration checks before packages are ready. Older updaters expose phases/errors without invented byte counts.

Tinc mesh and active WireGuard/OpenVPN external connections automatically request `meduza-np-frr` in the planner's
component list, without requiring a handwritten FRR service. OpenVPN Access-only instances (unless FRR route push is enabled) and disabled connections
do not add this routing prerequisite. The manager continues to derive FRR's actual routing configuration from the
internal ASN, peers, external BGP and Anycast settings. The base image installs the Alpine `frr` dependency when the
new adapter arrives; FRR still needs `SYS_ADMIN` in the planner container (fixed when creating the container).

* The updater checks the channel every 6 h by default, with jitter and backoff on failure. It verifies
  pointer and manifest signatures, the digest binding, any explicit deadlines and the sequence to prevent rollback.
  Metadata stays valid by default even when a channel goes months without a release. Publishers can set
  `--expires-days N` to limit how long nodes will accept the same signed metadata. Signing key expiry and revocation
  always apply. The updater resolves only the installed or selected packages plus required dependencies.
* Transient download errors (connection/DNS failures, TLS stream interruptions, timeouts, HTTP 408/425/429 and
  5xx) retry the individual file automatically: at most four attempts, with 2/4/8-second exponential waits plus
  up to 20% random jitter. The original timeout/size limit applies to each attempt. Metadata downloads use the
  same policy. The progress panel shows the attempt number, failure reason and next retry time. After all attempts
  fail, the daemon's longer automatic backoff still applies; a download failure does not blacklist the group.
  Previously completed staging files are reused only after their size and SHA-256 match the signed manifest;
  partial/unverified files are downloaded again. Invalid signatures/digests, certificate trust errors, local I/O
  failures, oversized responses and permanent HTTP errors are not blindly retried within a pass.
* A normal update never adds packages. A new version that needs a package which is not installed is reported as
  blocked (`meduza-np update plan`).
* Store-backend apply: downloads are verified into staging without holding the planner maintenance lock. Then: planner maintenance lock → drain
  affected instances → switch → restart through the real owner (planner restart, or a rescan plus restart of affected
  instances only) → verify that every changed package is registered at its new version → unlock. Failure ⇒ previous
  generation and the same restarts; the group is remembered and not retried automatically (`meduza-np update apply`
  retries it explicitly).
* Offline import (`MEDUZA_NP_UPDATE_BASE_URL=file:///…`): copy a newer release site over the import directory **in
  place**; a replaced directory is not visible to an already running updater container until it restarts.
* Controls: `meduza-np update status|check|plan|apply|pause|resume`, `MEDUZA_NP_UPDATE_AUTO=0`,
  `MEDUZA_NP_UPDATE_WINDOW=02:00-05:00` (UTC), `MEDUZA_NP_GROUP_VERSION=vX` to pin a group.
* In Manager, open a node's **Packages and updates** card and use **Check for updates** or **Upgrade now**.
  Admin/operator sessions may submit requests; viewers see progress and request results. Check refreshes
  available versions without installing, even if automatic updates are enabled. Upgrade now uses that node's
  configured signed source/channel or pinned group, bypasses pause/window for this execution and allows a
  previously failed group to be retried; it does not change automatic-update settings. Requests expire after
  ten minutes if not received. Fixed nodes get the existing job notification; roaming nodes receive it on sync.
  Pending/delivered/accepted/failed/expired request states appear in the card. Accepted means scheduled, not
  installed: follow the separate node-reported progress for activation, updater takeover, completion or rollback.
  Remote controls require a new planner reporting `update.remoteControl`; older nodes display a disabled control
  with an upgrade explanation. Duplicate pending requests reuse the same job; node receipts survive planner
  replacement to avoid repeating an acknowledged command after report delivery fails.
* Manager node details show **Packages and updates** above the tabs; node lists and overview have an update
  column. Completed upgrades retain their group, download size/count and completion time. Missing updater
  reports are labelled unavailable rather than disappearing. Download 100% can still mean activation or
  registration checks are running; configuration application and tunnel health are shown separately. Current
  v0.1.5 node reports work with this display; newer nodes additionally report available versions and the last
  upgrade/check result. Dashboard uses the same progress presentation.
  Configuration failure and recovery failure are distinct: `sync.lastError` retains the desired revision's
  apply failure, while optional `sync.recoveryError` identifies the historical revision whose restore degraded.
  Manager shows a separate recovery warning and Dashboard lists both; successful recovery clears the latter.
* **Mihomo binary download** is a separate card in node details and Dashboard: it shows bytes, checksum/
  extraction/executable checks, activation, attempts and retry time. Installing `mihomo-pkg` alone does not mean
  its binary is ready. A failed configuration can stop its supervised preparer; the card labels interruption
  and shows the configuration error. Fix/apply configuration to start preparation; Download now requests an
  immediate retry of the applied preparer. Manual mode continues to avoid network acquisition.
* dnsmasq `listenAddresses` may be omitted or empty to serve all local interfaces. Supply addresses to restrict
  the listener. The default still detects port conflicts and local resolution loops; no DHCP is enabled.
* OpenWrt: download **one** complete ipk/apk to a private `/tmp/meduza-np-updater-<store-hash>/` directory,
  verify its signed size/SHA-256, install with the native package manager and immediately delete the archive
  before downloading the next. APK uses `add --allow-untrusted --no-cache`; project signature/digest checks
  remain mandatory. This is **not** an atomic group switch. Network downloads do not hold the planner
  maintenance lock; local installation, owner restart and verification use a per-package pause.
  Persistent state holds the target plan, attempted/completed entries and bounded verified artifact metadata,
  so power-loss recovery can re-fetch missing tmpfs archives and resume incomplete packages safely.
  `/tmp` normally consumes RAM: checks budget the largest changed archive plus 8 MiB on tmpfs and Linux
  MemAvailable, plus unpacking headroom on the system install filesystem (estimated at three times that
  archive plus 1 MiB and rechecked per package). These are estimates, not a measured 128 MiB device guarantee;
  installed binaries still require overlay space and the native package manager can reject an installation.
  Rollback downloads old packages again using previously accepted URL/size/digest records. It requires the
  source to remain available; missing legacy metadata or an unreachable source is reported as recovery failure,
  not successful rollback. A download failure that successfully restores the original set remains eligible
  for automatic retry/backoff. Update `meduza-np-updater` to enable the flow and planner to report tmpfs byte
  progress correctly; the previous updater's pending bulk handoff is migrated on takeover.
* Old downloads are cleaned before update checks, after completed/failed upgrades and during startup recovery,
  including when no new version is installed. Store objects/views keep the current set and one valid rollback
  baseline; OpenWrt keeps artifact metadata for those versions, clearing old archive caches and staging except
  files protected by an unresolved legacy repair. Running/adoptable executables and pending self-update files remain
  protected. Failed attempts do not erase the last successful rollback baseline. Mihomo auto-download cleans
  recognized obsolete archives and failed candidates, keeping its current and one previous binary. Manual
  binaries and unknown user files are preserved. Cleanup shares the download/transaction lock and does not
  traverse internal symlinks. No manual cache cleanup is needed after an ordinary failed transfer.
* The OpenVPN provider builds LZO and LZ4 into its static executable. Compression/framing options such as
  `lzo-asym` and `lzo-no` work with legacy peers without installing compression libraries on the host or changing
  the base image. Per-connection policy still controls use: the pinned OpenVPN 2.7 accepts compressed traffic
  asymmetrically and does not send compressed packets. Replacing an older compression-disabled provider needs
  a newly released `meduza-np-openvpn-pkg`; rebuilding only the service adapter does not add binary capabilities.
* Mutual updates: if updater changes, planner first invokes a short-lived helper that activates **only updater**.
  Its independent launcher (container entrypoint or `updater-run` under systemd/procd) starts the new updater,
  which immediately resumes the staged transaction and upgrades planner and the remaining packages. No second
  channel check is needed. Store-backend packages are already staged; OpenWrt downloads the other packages
  individually after takeover. Until then the installed group remains the previous group and progress
  says `self-restart`. If takeover fails, planner stays on its original version; if the subsequent planner/package
  update fails, rollback preserves the successfully started new updater. An unavailable or previous-version
  planner uses the independent bootstrap/compatibility helper. Unchanged package versions may be reused across
  group tags: for example v0.1.7 explicitly reuses planner/updater 0.1.6, so that is not a missed upgrade.

Verified on Podman (bridge): bootstrap, re-creation with state kept, a planner-only upgrade with restart, and a
broken release rolled back (`tools/container-e2e.sh`). Verified in the multi-node lab (`tools/lab/`): fleet upgrades
with planner restart, plugin upgrade and updater self-update cost 0 packets on WireGuard tunnels. Daemon-based
services (OpenVPN, FRR, dnsmasq, tinc) keep running across a planner-only upgrade and are adopted by the new
planner (D32); they restart when their own package, binary or configuration changed, and `systemctl stop`/`restart`
of the planner service (or the procd init script) stops them.

## 5. Recover

| Situation | What happens / what to do |
| --- | --- |
| Manager unreachable | planner keeps running the last good configuration and backs off; local status still works (CLI, dashboard via break-glass link, LuCI) |
| External VPN peer unreachable | the configuration still applies; OpenVPN Site2Site instances (client and server roles) keep reconnecting, including after repeated process exits (jittered exponential waits, at most 60 seconds); WireGuard retries handshakes when traffic/keepalive requires it. Connection health stays down/starting/degraded until recovery; local file/provider/check/interface failures still fail apply |
| WireGuard endpoint DNS fails | local interface/keys/peers still apply; an instance-owned runner resolves each hostname separately and retries with jitter capped at 60 seconds. A failed peer keeps its old endpoint while other peers/services continue. Successful names refresh every 60 seconds. Manager Connections and Dashboard Instances show the failure on the corresponding row, without marking the revision failed; no republish is needed after DNS recovery |
| Power loss during an update | on start the updater reads its journal: before the switch ⇒ nothing changed; after ⇒ verify, else roll back |
| Power loss during a config apply | planner finds the pending-apply journal and reconciles to the last good configuration |
| Update keeps failing | `meduza-np update status` shows the last journal and reason; fix the cause, then `meduza-np update apply` |
| `metadata-expired` | Check the node clock and both signed files. If only the pointer expired, re-sign and publish it with `meduza-np-release sign-pointer`. If the manifest also expired (including the former 30-day default), publish a new group with a higher sequence from a new tag, then run `meduza-np update check`. Existing signed manifests are immutable. |
| Release key rotation | releases are signed with old + new key while nodes receive the new trust store through the updater package |
| Container re-created / base image replaced | volumes keep identity, config, installed set, journal and provider data; nothing is re-downloaded |
| New base image (Podman) | `deploy/podman/base-image.sh plan`, then `replace`: verified digest from the signed group, store check by the new image, health check, automatic restore of the previous image; `rollback` returns to it later (base-container README) |
| Stop a service for maintenance | `meduza-np maintenance start --reason … --minutes 30 --pause-apply`, then `meduza-np instance stop …` |
| Remove a component (container) | disable/remove its services in the published manager configuration and drop it from `MEDUZA_NP_COMPONENTS`, then re-create containers with `run.sh --again` (or restart the Quadlet services); identity, configs and manual provider files stay |
| Uninstall | stop the services, remove the packages or units; delete `/var/lib/meduza-np` (or the volumes) only if the node identity should go too |

### Tinc keys and recovery

Each enabled member of the internal mesh uses one key pair. All enabled members must use the same
`keyFormat`. The default is RSA. Ed25519 needs the Tinc 1.1 control tool on every participating node.
Manager checks the member, its key type and the public material before publishing, including automatic
publication after generation. A mixed mesh fails preview without changing any node's desired revision.

1. If an older revision failed at `services/tinc/hosts/…/publicKey`, disable Tinc on the conflicting
   member and apply. Check that the other nodes have recovered. A host index belongs to a particular
   recipient's peer list and can differ across nodes.
2. Update Manager first, then Planner and the Tinc adapter on the affected nodes. Check the node's
   applied revision before replacing a key. A disabled member keeps its settings in Manager.
3. Open **Node → Settings → Features → Tinc → Keys**. Choose the mesh format, select **New…** and
   enter the node's existing key ID. Confirm **Change format** to replace an idle key pair on the node.
   Reusing the ID with the same format keeps the current key. To keep an active key available for
   rollback, generate under a different ID and switch references together in one publication.
4. Enable the member, review and apply. If its package is missing, the key request waits for installation.
   Peers receive the member's public key automatically once it is ready. Check **Diagnostics → Jobs**
   if generation fails.

Administrators can filter **Global settings → Keys and secrets** or **Node → Settings → Keys and secrets**
by **Unused only**. Remove references from saved changes and published settings, including disabled
features, and wait for nodes to apply the removal. Deleting a key is independent of the Apply button.
Manager cancels undelivered requests and waits for the holding Planner to confirm private key removal
before releasing an issued key's ID. An offline node keeps the request pending. After a failed or
expired request, check the node and retry. For a revoked node, **Remove record** explicitly clears
only the Manager entry. Retire the private key on that host separately. Rolling back a configuration
cannot recover a replaced or deleted node-local private key.

## 6. Routing roles (D17, D18, D24, D25)

- There are no FRR settings to write. Internal LANs: every Tinc mesh member always runs iBGP + BFD with all the
  other members, and only with them (D25), once Global settings has an internal ASN (BFD timers and ECMP paths are
  global too). External networks: set `bgp` on the WireGuard peer or OpenVPN Site2Site instance that carries the
  session — remote ASN, accepted prefixes, what to advertise (`exportInternal` advertises the whole internal AS);
  `noTransit` and `noForward` are on by default. A node outside the internal network sets its own AS (node
  `routing.asn`, Network tab).
- Anycast: declare the pool and services once in the cluster document (`routing.anycast`, a /30 each) and choose
  the nodes per service in Global settings (stored as each node's `routing.anycast`). The service must listen on a
  wildcard address (its /30 addresses exist only while it is healthy) and answer the health probe on 127.0.0.1 unless
  `health.host` says otherwise. Every mesh member routes the pool, also without local services.
- Roaming nodes join the Tinc mesh like the others (D27), without publicAddresses: they dial out to the static
  members. Their iBGP sessions use no BFD and the timers 3/9 automatically; what they only transit is the last
  resort. If a roaming node also has an eBGP session, give it short timers too (`keepalive` 3, `hold` 9): the hold
  timer is what detects a lost roaming peer.

### Mihomo DNS and TPROXY on a side router

Mihomo can serve its native panel at `http://<controller-address>:<controller-port>/ui/`.
In the node's Mihomo settings, **Web panel** offers `auto` (inherit the subscription's panel), `enabled`
(use the subscription/custom URL, or MetaCubeXD if none is provided) and `disabled`. The optional archive
URL overrides the subscription. For example, merge this into the existing service, preserving its API secret:

```json
{
  "webUi": { "mode": "enabled" },
  "api": { "address": "0.0.0.0", "port": 9090, "secretRef": "<existing-per-node-secret>" }
}
```

Set the API address explicitly when LAN access is wanted; its default remains loopback. After saving and
applying, open `/ui/` on that API address and configure the panel with the same API endpoint and node secret.
Mihomo downloads/unpacks the panel and keeps it in persistent storage for offline restarts. Subscription
paths are replaced with an owned cache directory. A source change switches to a new cache, removing the
previous one only after the replacement is ready. Download failures leave the proxy running; inspect the
Mihomo process log for its native UI downloader error. Updates of an unchanged source can use the panel's
native UI update function. The project does not bundle panel files into the adapter package.

Dashboard and LuCI show **Open Mihomo panel** only while Mihomo and its native panel are enabled.
The Dashboard login page also shows this entry and permits direct connection without signing in, as
requested: anyone who can access this enabled Dashboard entry can use the Mihomo controller credential.
Clicking it (or using LuCI with write access) opens the native panel and supplies its endpoint,
port and secret using MetaCubeXD's setup fragment. The secret is fetched on demand and never added
to the general report or public availability response. Wildcard listeners use the browser's node hostname,
including IPv6; loopback-only listeners require a local browser or an explicit LAN API address.
The panel must finish downloading before the credential connection becomes available. Upgrade planner,
cli, mihomo and the selected dashboard package together for this button. Custom panels need to understand
the MetaCubeXD setup-link format to auto-connect.

Mihomo DNS is configured explicitly in the node's Mihomo settings. Subscription DNS is replaced, including its
listener and upstreams. Enabling TPROXY alone does not enable Mihomo DNS or install/enable dnsmasq. A fragment
to merge into an existing Mihomo service (keep its API secret and subscription settings) is:

```json
{
  "mode": "tproxy",
  "socksPort": 7891,
  "dns": {
    "enabled": true,
    "listen": "127.0.0.1:1053",
    "nameservers": ["https://doh.pub/dns-query"],
    "defaultNameservers": ["119.29.29.29"],
    "proxyServerNameservers": ["119.29.29.29"],
    "fakeIp": true,
    "fakeIpFilter": ["*.lan", "+.local"]
  }
}
```

Enable the client-facing dnsmasq with its listener; no backend list is needed:

```json
{
  "enabled": true,
  "listenAddresses": ["10.42.10.12"]
}
```

The front end automatically discovers enabled, installed MosDNS and Mihomo DNS services and uses their actual
listener addresses/ports (wildcard backend listeners are queried over loopback). MosDNS is preferred, then Mihomo.
DNS queries must succeed before a backend is added. Failure removes it; recovery adds it again. Disabling/removing
a service removes it on reload, and moving its listener requires fresh successful probes. These changes update
the servers-file with SIGHUP and keep the front-end process running. The status panel shows the discovered
backends, actual addresses, readiness and current upstreams. OpenClash integration requires `dnsIntegration` and
uses the DNS port reported by its adapter, following port changes without taking control of OpenClash.

Fallback defaults to `119.29.29.29` and `1.0.0.1`, so it works before any backend is ready; set `fallbackServers`
only to override these defaults. An unset or empty list uses the defaults. With no healthy backend, fallback is
restored automatically. Legacy manual `backends` entries are ignored and no longer appear in the configuration
form. Enabling the front end does not install or enable any backend service.

The main router's DHCP advertises `10.42.10.12` as gateway and DNS to clients.
The container itself keeps its main-router gateway (`10.42.10.1`) and independent system DNS (`119.29.29.29`);
planner/updater and subscription downloads are never redirected through TPROXY. Mihomo only intercepts forwarded
IPv4 traffic from the selected LAN sources. It declares IPv4 forwarding even when no NAT rules are configured.

Leaving Mihomo DNS `nameservers` empty preserves the v1 startup behavior: inherit the subscription's DNS
resolution policy, or the core defaults for keys absent from that subscription. No duplicate node resolver
list is required before downloading. A nonempty node `nameservers` list selects custom DNS instead. The
project always controls DNS enable/listen/IPv6 and checks the effective inherited policy for DNS loops before
accepting an update. Failed subscription refreshes keep the previous usable subscription/configuration.

The DNS resolver-policy tab supports `fallback`, `fallbackFilter`, `nameserverPolicy`, `proxyServerNameservers`,
`proxyServerNameserverPolicy`, `directNameservers`, `directNameserverFollowPolicy` and `respectRules`; the Fake-IP
tab sets its range, filter and filter mode. Policy maps accept a resolver string or an array per domain. All
resolver groups are checked against the enabled dnsmasq front end and Mihomo's own DNS listener. `respectRules`
requires proxy-server resolvers in the effective subscription/custom policy to bootstrap proxy hostnames.
Empty node bootstrap lists are omitted so they do not suppress core defaults. These options map to the corresponding
[Mihomo DNS keys](https://wiki.metacubex.one/en/config/dns/).

For legacy MosDNS configurations referring to SOCKS port `7891`, set `socksPort: 7891`; the etcd importer does this
automatically. New configurations open the optional dedicated SOCKS port only when configured (the mixed listener
also supports SOCKS). `tproxy.excludePortRules` preserves the previous `[(in|out):][(tcp|udp):]port` syntax:
`in:tcp:80` excludes destination TCP port 80, `out:udp:123` excludes source UDP port 123, and bare `53` excludes
both directions of both selected protocols. Existing `excludePorts` keeps its destination-only meaning.
`excludeInterfaces` complements the automatic mesh/VPN device exclusions. Imported subscription DNS needs explicit
configuration because the etcd export does not include the downloaded subscription's DNS settings.

### Managing binary resources

Node Settings → Features presents **Mihomo binary resource**, **MosDNS binary resource** and **OpenVPN binary
resource** with the same installation-request controls, installed package version badge and resource status
columns. The component package version and the upstream binary version are separate. Installed resources can
be expanded even without Manager configuration; in that case the panel shows status without preparation actions.

Mihomo keeps its manual-file / pinned-download source settings and check/activate/download actions. Its extra
source, preparation, platform, verification and download-stage fields appear below the common status table.
These actions are offered once its package is registered and its configuration is enabled. The package remains
a lightweight acquisition adapter; it does not bundle Mihomo itself. Older reports' binary version fields remain
readable; the actual active provider requires the updated adapter's report and is not guessed from source metadata.

Node Settings → Features includes **MosDNS binary resource** and **OpenVPN binary resource**, independently of
the service adapter settings. Add/enable the installation request and apply the working copy to let the updater
install the corresponding `meduza-np-mosdns-pkg` / `meduza-np-openvpn-pkg` component. These packages contain pinned
binaries; they do not use Mihomo's separate manual-file/download preparation flow or start an extra daemon.

The resource panel shows the component package version, bundled upstream version, actual active provider, binary
path and any resolution failure. Installed resources can be inspected even without a Manager installation request.
They register their binary slots independently of whether the service adapter has been installed. A missing binary
is reported as unavailable, rather than silently advertised as a healthy system fallback.

Stopping/removing the request stops asking the updater for that component. It does not forcibly uninstall a package
retained by `MEDUZA_NP_COMPONENTS` or the updater's existing installed-set selection; change that deployment/selection
when removing such a package. The reported active provider remains the source of truth. Runtime restarts belong to
the Mihomo/MosDNS/OpenVPN service instances, not these binary resources. Mihomo's actual download-preparer
process retains its process restart control.

### Navigating the topology

The initial view frames managed nodes and all configured direct connections, including down or unreported
neighbors. Learned remote AS-path nodes remain in the graph without expanding that initial frame. AS clusters
spread outward in three dimensions by hop count from managed nodes; more distant ASes continue along their
upstream branches. Spacing defaults to 2× and retains any existing browser preference. Auto-rotation is off by default. Background
drag rotates with a fixed up direction and bounded tilt; Shift-drag or right/middle drag pans in screen directions.
The wheel zooms towards the pointer, and manual navigation is not corrected by automatic fitting. Dragging a node
continues across periodic report refreshes. Touch supports two-finger pan and pinch zoom.

Use **Fit graph** for the complete current topology, **Focus selection** (or double-click a cluster) for a local
view, and **Reset view** to restore the initial orientation and direct-connection frame. **Fit graph** includes
the learned remote AS paths and is intentionally a wider view. Window resizing preserves the chosen scope.
The canvas also supports arrows to rotate,
Shift+arrows to pan, `+`/`-` to zoom and `0` to reset. Cluster spacing is remembered in this browser. Selecting a
node/link/cluster emphasizes its connections without restarting the settled layout. Node labels use the same
centered translucent depth-sorted panels as AS labels, with no leader lines. Zoom in for node labels, or hover
or select a node/link/cluster to reveal its relevant labels immediately. Labels themselves remain hoverable
and clickable; dragging a node by its label preserves the pointer offset. Node/router labels attach directly
to the right of their projected glyph, vertically centered with a fixed gap. They never choose another side,
move away from a crossing link, or shift to make room for another label. AS panels avoid the already anchored
node labels instead. At the viewport edge the canvas clips the panel instead of moving its attachment.
AS numbers and names remain on separate lines and reserve their full bounds when avoiding other labels. Zoom thresholds use hysteresis to
keep detail labels from flickering around the boundary.

On a node's **Connections** tab, WireGuard and OpenVPN restart controls appear at the end of each peer/session
row. Confirmation names the owning instance: restarting an instance briefly disconnects all of its peers or
sessions. Viewers cannot restart instances.

The **Diagnostics** package list includes the running `meduza-np-base-container` image even though updater does
not install it into the package store. Its image version is independent of the updater version. Older images
without their own version record show **unknown version** in the installed column; a new planner report is
required for this detection to reach Manager.

## 7. Checks to run after changes

Manager's node **Status** page and Dashboard's overview/packages show **Package resource usage**. Package disk
and persistent service/provider data are separate; disk measurements refresh every 60 seconds and include
retained store versions. Expand each package's process section for OpenVPN instances, FRR daemons, child PIDs
and RSS. Independent updater/Dashboard containers report their own samples through the shared runtime volume;
upgrade these components as well as planner and Manager. A sample expires after 30 seconds without refresh.
**Not measured** means unavailable, never zero. RSS includes shared pages; binary providers are not charged a
second copy of their service's RSS. Instances share package files. Kernel memory, shared system dependencies,
download archives and OCI layers are outside this per-package accounting. The base image shows an explanation.

```sh
meduza-np status
meduza-np doctor
meduza-np update status
```

Planner logs: `podman logs meduza-np-planner` (container), `journalctl -u meduza-np-planner` (systemd; levels map
to journal priorities, so `journalctl -u meduza-np-planner -p warning` shows only warnings and errors), `logread -e
meduza-np-planner` (OpenWrt; INFO/DEBUG as `daemon.info`, WARN/ERROR and daemon output as `daemon.err`). Set
`MEDUZA_NP_LOG=debug` for more detail.

For a support request, attach the redacted support bundle (status report, doctor checks, packages, applied
instances, last applied configuration with a dry-run validation, recent planner logs; credentials removed, at most
192 KiB):

```sh
meduza-np support-bundle -o /tmp/meduza-np-support.json
```

The same bundle is the result of **Collect diagnostics** on the node's Diagnostics tab in the manager (with a
Download button under Jobs) and of **导出支持包** on the dashboard's diagnostics page. Read it before you send it:
redaction covers secret-like keys, PEM private keys and credentials in URLs/log text, not host names or addresses.

### OpenVPN reports `process not running` with no startup log

First distinguish missing software, native process failure and a plan that was never generated:

```sh
meduza-np --json doctor
meduza-np --json instances
meduza-np logs -n 100
```

On OpenWrt the system `openvpn-openssl` package normally supplies `/usr/sbin/openvpn`; use the actual
`provider:openvpn.binary` doctor result to verify which executable planner resolved. Compare the running
planner's PATH with the shell if necessary. A registered adapter and a working system provider do not
prove any OpenVPN instance was scheduled.

If `applied`/`processes` contain no OpenVPN instance and the current generation has no OpenVPN directory,
inspect only the held-back feature names in persistent state:

```sh
jsonfilter -i /etc/meduza-np-state/config/last-good.json -e '@.heldBack[*]'
```

D94 fixes an OpenWrt incident where eight enabled tunnels never start because three disabled instances
retain secret references. Manager correctly omits the disabled instances' secrets, but the old planner
collects those references and holds back the whole OpenVPN feature. Other services and the revision can
still be applied, while OpenVPN probes report `process not running`. This happens before OpenVPN is
executed, so replacing the system binary or retrying peer connections does not address that gate.

Upgrade planner with D94 and reapply/restore the configuration. If an immediate workaround is needed,
remove only the unused disabled instance entries in this node's Manager configuration and apply it;
preserve any configuration you intend to reuse. Do not enable those instances or deliver their private
keys just to bypass the old scanner. Genuine missing secrets in enabled instances still require repair.
Verify actual process startup and tunnel/peer state afterward; a successful read-only `plan` alone does
not verify the native binary's runtime compatibility or establish a tunnel.

## 8. Side-router cutover: real gateway traffic, recovery and DNS privacy

Test from a separate authorized client whose actual gateway is the planner's LAN address. A working
SOCKS listener verifies Mihomo's outbound path but does not verify transparent interception. Compare
real gateway HTTPS with SOCKS, and separately test front-end DNS, external UDP/TCP DNS and private
routed destinations. Keep the administrator's workstation gateway and production host routes intact.

If transparent TCP times out while SOCKS works, inspect all three parts inside the planner namespace:

```sh
podman exec meduza-np-planner nft list table inet meduza_np_mihomo
podman exec meduza-np-planner ip -4 rule show
podman exec meduza-np-planner ip -4 route show table 4626
podman exec meduza-np-planner ip -4 route show table 4627
podman exec meduza-np-planner ip -4 route get 1.1.1.1 mark 0x4d4e
```

The defaults are configurable; use the actual plan's marks and tables. TPROXY requires a local default
route in its policy table. Side-router replies require a separate default route to the main router.
`FIB table does not exist` is missing kernel state, even when persistent ownership and applied revision
look correct. D90 makes the next apply/startup restore those owned routes automatically.

For the diagnosed deployment, the following are the minimal recovery commands **after confirming the
ownership journal, current mark rules, gateway and deployment authorization**:

```sh
podman exec meduza-np-planner ip -4 route replace local 0.0.0.0/0 dev lo table 4626
podman exec meduza-np-planner ip -4 route replace default via 10.42.10.1 table 4627
```

These restore the two routes already declared by Meduza, without restarting a container. Verify that
the proxy mark resolves locally and the reply mark uses table 4627, then repeat HTTPS tests from the
separate client. For a different deployment, derive the values from its plan. Do not flush route tables.
For source verification on a disposable privileged Linux client, build the planner example and run
`unshare -n ./route_recovery_probe --isolated`; it refuses the initial network namespace and creates
only throwaway links/routes in the new namespace.

DNS privacy needs its own review:

- Front-end `no-resolv` prevents silently using the container resolver. `strict-order` enforces the
  generated backend priority. Health-based removal and plaintext fallback deliberately preserve DNS
  availability, but a healthy listener alone does not prove upstream policy or privacy.
- An operator-supplied MosDNS `pluginsYaml` pipeline controls its own upstreams and fallback. A remote
  primary with a domestic secondary can disclose the queried name to that secondary when fallback
  starts. For strict remote resolution, use remote encrypted upstreams through the intended proxy and
  keep domestic fallback out of that branch. Check every remote upstream, not just the first entry.
- The audited custom pipeline includes an Apple DoH entry without SOCKS and a 1000 ms domestic fallback
  for its `try-resolve@!cn` branch. Several foreign-domain rules bypass that branch and use remote
  resolution directly; the fallback risk does not mean every foreign query uses domestic DNS.
- Mihomo can inherit DNS policy from its subscription. Check the final DNS configuration, including
  nameserver policies, fallback filters and proxy-server bootstrap, rather than assuming the node's
  empty override removes subscription behavior. DoH encryption alone does not choose a proxy route.
- Distinguish queries for resolver/proxy hostnames from client domain queries. During this investigation
  two public plaintext resolvers returned loopback for a remote DoH hostname, while the front-end and
  main router returned a public address. Do not fix bootstrap by routing it back into a dependent
  front end or by sending all client names to an unrelated plaintext resolver.
- TPROXY's configured port 53 exclusion permits ordinary routed DNS. DHCP pointing clients at the
  front end does not prevent a client choosing another DNS/DoH provider. DNS interception, egress
  restrictions and browser secure-DNS policy require an explicit policy beyond DHCP configuration.
- TCP-only interception preserves the previous selected protocol scope; UDP/QUIC remains direct.
  Enable UDP interception only with the required UDP routing/proxy support and separate validation.

Custom policy changes belong in Manager configuration, not generated files under `/run`. Recheck
Google/Bing HTTPS, domestic HTTPS, DNS answers and latency after both routing and policy changes.

### Correct tables but transparent TCP still times out: marked source validation (D91)

The post-upgrade retest recovered tables 4626/4627 and their marked lookups, but the same separate
client still timed out on all five gateway HTTPS targets while SOCKS succeeded. The actual Compose
file retained `net.ipv4.conf.all.src_valid_mark: '1'`. A real transparent TCP listener in isolated
client/router namespaces reproduces this failure: all=1 blocks, all=0 with ingress=0 connects, and an
ingress override of 1 blocks again. Disabling `rp_filter` alone also remains blocked.

The mark is for local delivery in one direction. Linux's source validation must look up the reverse
route without that mark. Its effective `src_valid_mark` is the maximum of all and the ingress interface;
see the [kernel sysctl reference](https://docs.kernel.org/networking/ip-sysctl.html).

For the diagnosed `/var/standalone/meduza/compose.yml`, edit the existing `planner.sysctls` mapping,
preserving its other settings:

```yaml
services:
  planner:
    sysctls:
      net.ipv4.ip_forward: '1'
      net.ipv4.conf.all.src_valid_mark: '0'
      net.ipv4.conf.default.src_valid_mark: '0'
```

After reviewing the actual file, recreate only planner from that directory:

```sh
podman compose up -d --no-deps --force-recreate planner
podman exec meduza-np-planner sh -c 'for i in all default eth0; do echo "$i"; cat /proc/sys/net/ipv4/conf/$i/src_valid_mark; done'
```

The expected values for this deployment are all zero. Use the actual ingress name in other deployments;
an existing explicit per-interface override of 1 must also be corrected. Package upgrades, an ordinary
restart and editing generated Mihomo files do not replace container creation parameters. Recreating
planner briefly interrupts its network services; updater and host routes need no change. Check the
owned policy tables again after the namespace is recreated, then retest from the isolated client.

Updated `run.sh` and both independent-network Quadlets use zero for all/default. Host-network units
still leave host sysctls under administrator control. Run
`sudo python3 tools/container-network-test.py --real-tproxy` on an authorized disposable Linux test
device with nftables and TPROXY support to exercise real handshakes and both effective-value cases.
This command creates throwaway namespaces; it does not change the test device's primary network.

In the diagnosed deployment, after the user changes Compose and recreates planner, both owned tables
are automatically restored and all/ingress values read zero. Two rounds of real-gateway HTTPS to all
five targets and SOCKS controls pass, along with front-end and ordinary external UDP/TCP DNS. That
verifies the observed IPv4 TCP outage is repaired; it does not change the DNS privacy policy above.

### WireGuard and OpenVPN instance failures

A configuration can be `in-sync` while an individual tunnel is down or degraded. Inspect the named
instance in Manager or Dashboard: its reason identifies a missing dependency, invalid configuration,
native check, resource, reload or process-start failure. The same row includes `applyErrorCode`,
`attempt` and `retryAtUnix` in its diagnostic details. Other instances continue applying and running.

Missing keys and failed native checks retain that instance's previously applied configuration where
available. A failed runtime delivery cleans only that instance. Failed instances retry automatically
with backoff capped at sixty seconds; healthy instances keep their processes. Use the instance's
start/restart action to retry immediately after fixing a key, dependency or host condition. Maintenance
and a pending/failed global revision defer these retries. Peer availability errors remain runtime
health observations under connection supervision.

An explicitly disabled WireGuard/OpenVPN service, instance or peer is excluded from runtime validation,
secret delivery, probing and failure retries. Disabled drafts may retain unfinished settings; enabling
them restores validation. An applied disable stops the owned instance processes/resources or removes
the WireGuard peer from native configuration. Its status becomes `disabled` without stale errors or
retry details. Restart actions cannot override this configuration: enable and apply the entry first.

### System OpenVPN without management

Some system binaries omit management, and small builds may omit the full --help output too. A native
error naming `management` is independent of a `persist-key` deprecation warning. The adapter now makes
only management optional; crypto/key/config errors remain required, per-instance failures. After
updating meduza-np-openvpn, reapply the configuration (the normal package rescan/retry can also do so).
Do not edit a generated config as a persistent fix.

Without management, PID ownership, device presence and fresh native status counters remain observable.
Precise p2p session state is explicitly unavailable rather than guessed from a running process. For
full session observations and selective client disconnection, use a management-enabled provider;
meduza-np-openvpn-pkg already includes management support. No provider is automatically replaced just
because a system binary has reduced monitoring capabilities.

### Full retained BGP paths in Manager

Upgrade Manager and each observing node's meduza-np-frr adapter, then open Topology → BGP paths.
The default table includes every received IPv4/IPv6 candidate currently saved in FRR's post-policy
unicast RIB, including non-best and invalid paths. It excludes routes rejected before storage and
does not enable extra Adj-RIB-In retention. Search by node, peer, prefix, AS number/name or next hop;
use the state filter and page controls to inspect the complete report. The table preserves original
AS prepends, sets and confederation notation alongside prefix, family, flags and next hops.

The graph continues AS paths beyond already-known ASNs, including observations learned through
managed peers or iBGP. An AS-level inferred link does not establish which physical router inside
that AS forwards the route. Unordered AS sets do not imply ordered links. Reset still frames managed
nodes and configured direct peers; Fit all includes remote path nodes.

An older node displays an upgrade notice. Query failures, timeouts or output exceeding the existing
four-MiB/five-second query limits display incomplete collection; inspect the reported family/error
instead of treating missing records as an empty RIB. Existing plugin-response bounds also apply, so
full Internet tables may exceed this transport. Neither the view nor the adapter changes BGP policies,
neighbor configuration or forwarding state.

### LDAP settings rejected with HTTP 422

For ldap:// URLs, enable StartTLS and ensure the directory supports it. Alternatively use ldaps://
with StartTLS disabled, since TLS is already established by that protocol. Disabling certificate
verification does not permit plaintext LDAP. Prefer a trusted CA and certificate verification.
Saving settings does not itself prove that the directory connection succeeds; use the connection
test after saving the corrected configuration.

Manager now explains incompatible transport choices beside URL and blocks save before changing the
bind password. Older interfaces may display undefined for a textual validation problem; inspect the
response's problems array or update Manager to obtain the actual reason. Backend rejection leaves
the previous LDAP settings intact.

### Access clients reach the node but LAN TCP handshakes stall

Check the client OPTIONS for the pushed route, then check the actual LAN destination and port. A LAN
server in SYN_RECEIVED while the same client reaches the Meduza Dashboard can indicate misrouted
replies. With the affected Mihomo side-router rules, replies receive the upstream mark before private
or routing-system exclusions. Compare `ip route get CLIENT_IP` with
`ip route get CLIENT_IP mark 0x4d50` inside the planner container; adjust the mark to the configured
fwmark plus two. If only the marked lookup sends the VPN destination to the main router, update
meduza-np-mihomo to the D101 fix and reapply. This retains the original OpenVPN client profile.

For the specifically diagnosed .9 deployment, the operator can temporarily restore replies to its
configured bypass destinations without a service restart:

```sh
podman exec meduza-np-planner nft insert rule inet meduza_np_mihomo not_proxied ip daddr @bypass_v4 return
```

This command assumes the existing owned table, chain and bypass_v4 set observed on that deployment.
It restores its 10.42.49.0/24 client return path; a later Mihomo apply replaces this temporary rule.
The packaged fix also preserves public-prefix VPN routes when bypassRouted is enabled. No workstation
gateway, host routes, NAT or broader firewall access changes are needed for this defect.

The standalone real regression uses only synthetic generated tables and isolated namespaces:

```sh
cargo run --locked -q -p meduza-np-mihomo --example reply-routing-fixture > /tmp/reply-fixtures.json
sudo python3 tools/mihomo-reply-network-test.py /tmp/reply-fixtures.json
```

### Site2Site static-key peers connect over TCP but fail to decrypt

The D102 OpenVPN adapter restores v1's default bidirectional static-key behavior. Leave
`staticKeyDirection` blank (or null/absent in JSON) to emit `secret ".../static.key"` without a
direction. Set it explicitly to 0 or 1 only when the other peer uses the complementary direction.
This is independent of `tls.keyDirection`, which controls tls-auth. The native preflight uses the
same static direction as the running configuration. Both Manager and Dashboard expose the field
in the certificate/key section, with zero retained as an explicit value.

For the diagnosed xuzhou-b1/lemon instance, TCP 20100 is reached and then fatal decryption errors
repeat. The v1 export has no direction, whereas the old v2 adapter forced server direction 0.
Update meduza-np-openvpn and reapply with the new field unset to restore the v1 behavior; confirm
the peer's direction and shared key if decryption still fails. No port/NAT or TLS policy changes
are required for this compatibility correction. Manager's v1 importer preserves explicit legacy
key_direction in staticKeyDirection and keeps an omitted direction absent.

If a peer was configured for the previous v2 adapter's automatic 0/1 convention, explicitly set
the corresponding staticKeyDirection before upgrading only one side, or coordinate both sides'
configuration. Previously imported explicit static key directions under tls.keyDirection must be
moved to staticKeyDirection. This release does not reinterpret the TLS field in static mode.

### Advertise OpenVPN Access return routes to BGP peers

In the node's **Settings → Network** tab, enable **Advertise OpenVPN Access routes to BGP**.
This advertises the client address pools of all enabled OpenVPN Access servers on that node so
BGP peers can route back to VPN clients. It defaults to off and requires the node's BGP routing
and peering to be configured. Save/apply; added or disabled Access servers follow the setting
automatically on subsequent applies. Disabling the switch withdraws those originated pools.

The Manager document stores `nodes.<id>.routing.originate.access`. Manager expands it to the
existing `routing.originate.accessPools` instance list and each peer's export policy, so the
feature uses the existing node protocol. The updated FRR package additionally excludes disabled
or non-Access entries when resolving manually written instance lists. The control is removed
from individual WireGuard/OpenVPN BGP forms. Earlier connection switches or explicit pool lists
migrate to the node setting; an explicitly disabled new setting takes precedence.

This setting advertises Access pools to BGP peers; the following setting sends FRR routes to
VPN clients. Select them independently for the required traffic direction.

### Push FRR routes to OpenVPN Access clients

In Manager or Dashboard, edit the Access instance, open its Access tab and enable
"Push installed FRR IPv4 routes (refresh on reconnect)" under Push routes. The JSON option is
`services.openvpn.instances[].access.pushRoutes.frr`; it defaults to false. Keep the existing LAN,
Private LAN, mapping and extra-prefix choices as needed. FRR routing must already be enabled on
that node (derived routing configuration or explicit services.frr); this option does not create an
ASN, neighbor, NAT rule or remote return route. Publish/apply, then reconnect the client.

The client-connect hook queries the node's owned FRR meduza pathspace after authentication. It pushes
selected, installed IPv4 BGP/OSPF/static routes, deduplicating covered prefixes and excluding defaults,
loopback/link-local/multicast addresses, blackholes and prefixes inside any active Access pool.
Kernel/connected routes are not imported; use the existing LAN/Private LAN options for local networks.
The complete snapshot is cached for five seconds across connections. Route additions/withdrawals reach
clients on reconnection; existing connections are not forcibly restarted or updated in place.

Queries are bounded (five-second vtysh, four MiB output, 4096 eligible source prefixes, 256 final dynamic
push routes). Aggregate routes in FRR if the result exceeds these limits. Query failure, incompatible
plugin versions, or excess routes rejects that client connection with an explicit hook/planner error
rather than sending a partial or stale set. Other running sessions and configuration application remain
independent. Upgrade planner, meduza-np-frr and meduza-np-openvpn together before enabling the option;
update Manager/Dashboard for the field and Access-first lists. An old planner response without a route
list is rejected when the option is enabled. The option left off retains the previous connect protocol.

Both consoles show Access before Site2Site in OpenVPN settings and status, including disabled Access
entries. The ordering is only visual; stored array indexes and instance IDs remain unchanged.

If enabling FRR push leaves Access degraded with `FRR route push requires enabled FRR configuration`
while FRR is configured and running, check the Access instance error, not only the node's `in-sync`
revision. Older planner releases discard other service configuration during isolated tunnel
preparation; Access is rejected and its previous process/configuration is retained without the new
FRR hook flag. Update planner with the D106 context fix, reapply the configuration, then reconnect
clients. OpenVPN declares `services.frr` as consumed context. The diagnosed xuzhou-b1 v0.4.2 FRR
plugin exports 61 eligible routes successfully; changing client pull options or restarting the old
Access configuration does not repair the planner validation error.

### LookingGlass independent API (D107)

Install `meduza-np-lookingglass` and update planner. Enable LookingGlass in its package settings;
`services.lookingglass.enabled` controls the process and `listen` defaults to `0.0.0.0:18080`.
Planner supervises `lookingglass/api` separately from Dashboard, restarts it on failure or listener
changes, stops it when disabled and checks its TCP port. No Dashboard package, login or webpage is
required. The API has no `/ilg` or root page. For IPv6 listening use e.g. `[::]:18080`.

The executable can also be launched manually as
`/usr/libexec/meduza-np/plugins/lookingglass serve --listen 0.0.0.0:18080`; with no explicit argument,
`MEDUZA_NP_LOOKINGGLASS_LISTEN` overrides its default. Do not run a manual copy alongside the
planner-managed process on the same address. Both modes use planner's local socket under
`MEDUZA_NP_RUN_DIR` and require live LookingGlass registration/executable presence.

Endpoints on the LookingGlass port (not the Dashboard port):

- `GET /api/ilg/status` — package availability.
- `POST /api/ilg/query` — JSON `{ "operation": "ping", "target": "10.0.0.1" }`.
  Operations are `ping`, `mtr`, `tcping`, `iperf`, `bgp`; BGP also accepts e.g. `AS65000`.
  TCPing and iPerf accept `IPv4:port` or `[IPv6]:port`; ports must be 1..65535. Bare IPs use
  TCPing port 80 or iPerf port 5201. IPv6 with an explicit port always needs brackets.

| Operation | Example target | Meaning |
| --- | --- | --- |
| `tcping` | `10.42.10.1:443` | TCP connect probes to port 443 |
| `tcping` | `[fd42::1]:8443` | TCP connect probes over IPv6 |
| `iperf` | `10.42.10.45:5202` | iperf3 client using server port 5202 |
| `iperf` | `[fd42::45]:5203` | iperf3 client over IPv6 using port 5203 |

Example API request:

```sh
curl http://NODE:18080/api/ilg/query \
  -H 'Content-Type: application/json' \
  -H 'X-Meduza-LookingGlass: query' \
  -d '{"operation":"bgp","target":"AS65000"}'

curl http://NODE:18080/api/ilg/query \
  -H 'Content-Type: application/json' \
  -H 'X-Meduza-LookingGlass: query' \
  -d '{"operation":"tcping","target":"10.42.10.1:443"}'

curl http://NODE:18080/api/ilg/query \
  -H 'Content-Type: application/json' \
  -H 'X-Meduza-LookingGlass: query' \
  -d '{"operation":"iperf","target":"10.42.10.45:5202"}'
```

The response has `results`, each containing `command`, `arguments`, `stdout`, `stderr`, `exitCode`,
`timedOut` and `truncated`. Unavailable package is 404, rejected request header is 403, invalid
parameters or non-private IP targets are 400, busy/rate-limited is 429, and unavailable tool/planner is 503. Tool exit failure
is a diagnostic result. When bridge networking is used, expose/publish this additional port explicitly;
macvlan/host deployments use the configured node listener directly.

TCPing uses built-in Rust TCP connections and needs no `tcping` executable or raw-socket capability.
It makes four connections, closes each immediately without application data, waits one second
between attempts and allows two seconds per connect (at most roughly eleven seconds total).
Its result also includes `target`, numeric `port`, `durationMs`, `samples` and `statistics`.
Each sample has `sequence`, `connected`, `latencyMs`, `error` and `timedOut`. Statistics contain
`sent`, `received`, `lossPercent` (failed connection percentage), `minMs`, `avgMs` and `maxMs`.
Only successful connects contribute latency; with no success all latency statistics are null.
The common `stdout` contains readable probe lines and a summary; `exitCode` is 0 if any connect
succeeds, otherwise 1. A refused or timed-out connection is a diagnostic result, not an HTTP error;
sample timeouts do not set the overall execution `timedOut` field.

Client source addresses are unrestricted: public, private, loopback and proxied clients may use the
API without signing in. The restriction applies to **destination IPs**, checked both at the HTTP
entry point and before the plugin executes a command. Only RFC1918 (`10/8`, `172.16/12`,
`192.168/16`) and RFC4193 (`fc00::/7`) targets are accepted. IPv4-mapped IPv6 targets are normalized
to IPv4 before validation and execution; e.g. `::ffff:10.0.0.1` becomes `10.0.0.1`, while
`::ffff:8.8.8.8` is rejected. Public, loopback, link-local, CGNAT, unspecified and multicast targets
are rejected. Forwarded headers cannot change the target policy. The same rule applies to Ping,
MTR, TCPing, iperf3 and BGP IP lookups. Numeric/AS-prefixed ASN queries read the local BGP table only and
remain available; their returned paths may include public prefixes without probing those prefixes.

Ping and MTR accept numeric IPv4/IPv6 addresses, never DNS names. BGP accepts a numeric ASN,
`AS65000`, or an IP lookup; ASN queries cover both FRR IPv4 and IPv6 unicast paths containing that
ASN, including non-best paths retained by FRR. Queries use the existing `meduza` FRR pathspace;
this package does not install/configure a BGP daemon or change routes. iPerf is **iperf3 client**
mode: the target must run a server on TCP 5201, or the explicit target port; one stream runs for five seconds. It measures
node-to-target throughput, not browser-to-node throughput, and never starts an iperf server.

Use system `ping` (iputils) and `vtysh` from the existing FRR installation. Install the
optional `meduza-np-mtr-pkg` for a static MTR with its matching packet helper. Update planner and
LookingGlass together: planner passes the registered `mtr.binary` and `frr.daemons` providers to
queries. LookingGlass prefers packaged MTR and sets `MTR_PACKET` to its sibling `mtr-packet`; it
does not overwrite `/usr/bin/mtr`. Missing/damaged packaged executables or an unresolved installed
provider produce an error rather than silently falling back. Without this package, system `mtr`
remains supported. Native OpenWrt users supply system tools through their own repositories as needed.
The base container adds `iputils mtr iperf3` for LookingGlass, skipping system `mtr`/`iperf3`
dependencies when the corresponding project provider package is installed. Packaged MTR still
needs root/CAP_NET_RAW at runtime.

Install optional `meduza-np-iperf3-pkg` for static iperf3 3.22 with pinned OpenSSL 3.5.9, equivalent
to the OpenSSL-enabled `iperf3-ssl` variant. It registers `iperf3.binary` at
`/usr/lib/meduza-np/providers/iperf3/bin/iperf3`. Update planner and LookingGlass together to use the
provider automatically; a missing/broken installed provider fails explicitly without system fallback.
Without the package, system iperf3 remains supported. The installation-request/resource UI shows
its actual provider, version and path. It does not replace `/usr/bin/iperf3` or start a server.

The package includes OpenSSL/RSA authentication support and licenses, not a new LookingGlass
authentication API or HTTPS transport. LookingGlass keeps its existing fixed client arguments;
use the standalone binary for iperf3 authentication options. Build gates require HAVE_SSL, the
authentication feature, a real RSA-authenticated loopback transfer and wrong-password rejection.
Only the static iperf3 executable is shipped, without runtime shared OpenSSL libraries or the
build-only OpenSSL CLI. Source archives and the Alpine builder are pinned; generic/OCI and native
OpenWrt packages use the normal provider release matrix.

MTR 0.96 and its helper are built statically from the SHA-256-pinned official source, without GTK,
curses, JSON libraries or IP-info lookups; standard report mode remains available. Its package has
an installation-request setting and reports its provider/version/path as a binary resource. Source,
licenses, build info, generic archives/OCI and native OpenWrt packages use the normal release pipeline.

If BGP returns exitCode=0 with empty stdout and `Configuration file ... processing failure` in
stderr, update LookingGlass with D108. Queries now run `vtysh -u -N meduza -d bgpd -H /dev/null -c ...`:
user mode avoids parsing a nonexistent integrated configuration and history is disabled. The FRR
plugin uses the same read-only mode for its status/route queries. A configuration/CLI/connect error
is reported as `bgp-query-failed` (HTTP 502) even when vtysh exits zero. Empty stdout without errors
can still mean no matching ASN: read-only live validation on .9 found no AS65001 match, while
AS65024 returned 53 routes / 241 paths. No configuration file creation or BGP restart is needed.

One query at a time per node, with at least two seconds between starts. Ping is capped at four
packets/10 seconds; MTR at three cycles, 16 hops/20 seconds; iperf at 12 seconds including connect;
BGP at eight seconds per family. Each command keeps at most 128 KiB stdout and 64 KiB stderr;
timeout, exit status and truncation are explicit results. Targets cannot specify ports, CLI options,
shell fragments or arbitrary FRR regular expressions. Browser queries require a same-origin custom
header and bodies are limited to 1 KiB with a three-second read limit. No diagnostic request reads
or forwards node configuration or secrets. Manual startup does not require an applied configuration;
automatic startup requires the LookingGlass service to be configured and enabled. At most eight
HTTP connections are active, with bounded headers and no persistent keep-alive.
