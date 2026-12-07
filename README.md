# PacketPulse

**English** · [Русский](README.ru.md)

> **Quick start:** `make up`, then `make agent-sudo`, then open http://localhost:8080. Details in [How to run it](#how-to-run-it).

A web app that shows your computer's network in the browser, in four tabs:

- **Map**: the MacBook, its connection (Wi-Fi or cable), the router, the ISP and the internet, with the current speed, and below them a live list of devices on the local network. Clicking the MacBook opens the "Computer" tab, clicking Wi-Fi opens the "Wi-Fi" tab. Clicking the router shows its MAC, manufacturer, ping, DHCP and DNS, open ports and a link to its web interface. Clicking the ISP shows the public IP, who owns it (registry, ASN, contacts) and the route to the internet (traceroute). Clicking a device shows its IP, MAC, manufacturer, name, when it was first and last seen, how many packets it sent to this Mac, and the packets themselves.
- **Firewall**: how macOS protection works, the application firewall settings (on or off, block all incoming, signed apps, stealth mode, MDM management), per-app rules, the pf packet filter, and which apps are waiting for incoming connections and who can reach them.
- **Wi-Fi**: everything macOS reports about the adapter and the network: standard, band, channel and width, security, signal and noise, SNR, link speed, MCS, IP settings and DHCP, hardware and private MAC, chip and firmware, supported channels and nearby networks.
- **Computer**:
  - the computer's **network cards**: name, MAC, IP addresses, MTU, state, download and upload speed, byte and packet counters, a 2-minute mini chart. Clicking a card explains what it is: physical or virtual, who created it and why, and which apps use it right now;
  - **which apps send and receive packets**: process, PID, download/upload speed, total bytes and packets, grouped by app (for example, every "Google Chrome Helper" is grouped under "Google Chrome");
  - **where packets go**: clicking an app opens its window in a new tab with all its connections: server address and name (reverse DNS), port and service (HTTPS, QUIC, DNS…), internet or local network, which card, state, speed, bytes, packets and latency (RTT).

Data refreshes every 2 seconds (Wi-Fi every 5–8 seconds). The interface language (Russian or English) is switched with the **EN / RU** button in the top right corner.

### Live device list

The list refreshes itself every 3 seconds. The agent finds devices in three ways:

1. **The Mac's ARP table**: everyone the Mac has recently exchanged packets with.
2. **Subnet sweep**: every 5 minutes while the map is open (and with the "Find devices now" button), the agent sends an empty UDP packet to port 9 of every address in the subnet, in two passes. To send it, the Mac asks over ARP "who has this address?", and every device that is on answers. A network larger than /22 is cut down to the /24 around the Mac's address.
3. **Listening to the network** (only when the agent runs with `sudo`): ARP requests and replies, Bonjour announcements (mDNS, which gives names like `iPhone-Ivan`) and any packets from neighbors.

A device is marked "new" if it appeared in the last 10 minutes, and "offline" if it dropped out of the ARP table and has shown no sign of life for 3 minutes. After a day without news the agent forgets it. With `sudo`, a "Local network packets" feed appears next to the list: which neighbors send what to this Mac (mDNS, SSDP, ARP, DNS, ping, etc.), and each device card shows a mini chart of packets over the last minute.

On large shared networks (office, building-wide Wi-Fi) the access point may hide other people's devices, so the list shows only part of the network.

In the app window:

- clicking an **IP address** shows who owns it: the organization and its address, the registry network and range, the registration date, the autonomous system (ASN), and contacts, including abuse contacts. The data comes from the official registries over RDAP (rdap.org → ARIN/RIPE/APNIC/LACNIC/AFRINIC) and from the Team Cymru DNS service. A request is made only when you click, and the answer is cached for a day;
- the **connection state** (Established, etc.) has a tooltip explaining it;
- clicking the **number of incoming or outgoing packets** shows every captured packet: time, from and to, size, TCP flags, sequence numbers, window, TTL, which site the connection goes to (SNI from TLS), DNS queries and answers, and the first bytes in hex. This needs administrator rights for the agent (see below).

### Wi-Fi network names (SSID and BSSID)

Since macOS 14.4 the system shows Wi-Fi names and access point addresses only to apps with Location access; everyone else gets `<redacted>`. The agent runs in the Terminal and cannot get that access, so the names come from a small helper, **PacketPulse Wi-Fi** (`helper/wifi`, written in Swift, with no window or Dock icon). It asks for Location access, scans the air with CoreWLAN and writes the result to `~/Library/Application Support/PacketPulse/wifi.json`, and the agent reads that file. Your location is not used, and the helper scans only while the agent asks for it, at most once every 10 seconds.

Build and start it once (needs Xcode or the Command Line Tools):

```bash
make wifi-helper
```

macOS asks for Location access: click **"Allow"**. If no prompt appeared or you clicked "Don't Allow", turn access on manually: **System Settings → Privacy & Security → Location Services → PacketPulse Wi-Fi**. After that, `make agent` and `make agent-sudo` start the helper automatically.

There is also a fallback that works for the current network only (not nearby ones): `sudo ipconfig setverbose 1` (undo with `sudo ipconfig setverbose 0`).

### Viewing individual packets

macOS reports packet counters without administrator rights, but packet contents can only be read through the `/dev/bpf*` devices, which belong to root. So for this feature the agent is started like this:

```bash
make agent-sudo
```

The agent still listens only on `127.0.0.1`. Packets are visible from the moment the agent starts: the last 200 packets of each connection are kept in memory (up to 400 connections), and nothing is written to disk. HTTPS and QUIC contents are encrypted, so you see headers, sizes and the site name, but not the data itself.

## How it works

Docker Desktop on macOS runs containers inside a Linux virtual machine. A container cannot see the Mac's network cards or its processes. So the app has two parts, both built from one Go binary:

```
 ┌──────────────── Mac ────────────────┐
 │                                      │
 │  PacketPulse agent  (127.0.0.1:9100) │  ← reads network cards and nettop
 │          ▲                           │
 │          │ host.docker.internal      │
 │  ┌───────┴──── Docker ───────────┐   │
 │  │ PacketPulse UI  (:8080)       │   │  ← serves the page and proxies /api
 │  └───────────────────────────────┘   │
 └──────────────────────────────────────┘
          ▲
   browser: http://localhost:8080
```

- The **agent** (`-mode=agent`) runs directly on the Mac. It reads network cards with the Go standard library and [gopsutil](https://github.com/shirou/gopsutil), and per-process traffic with the built-in macOS tool `nettop`. No administrator rights are needed for that. The agent listens only on `127.0.0.1`, so it is not reachable from outside.
- The **UI** (`-mode=ui`) runs in Docker, serves the web page and forwards `/api/*` requests to the agent.

The agent can also serve the interface itself: open http://127.0.0.1:9100 and skip Docker.

## Requirements

- macOS (tested on macOS 27, Apple Silicon)
- Go 1.26+
- Docker Desktop
- Xcode or the Command Line Tools, only for the Wi-Fi helper

## How to run it

PacketPulse has two parts, and both must run: the **agent** on the Mac itself (collects data) and the **web interface** in Docker (shows the page). The order does not matter, but the page shows data only when both parts are running.

### Once, before the first run

1. Install [Go](https://go.dev/dl/) 1.26+ and [Docker Desktop](https://www.docker.com/products/docker-desktop/).
2. Start Docker Desktop and wait until it has loaded (the whale icon in the menu bar stops animating).
3. Optionally, to see Wi-Fi network names (see the Wi-Fi section above):

   ```bash
   make wifi-helper
   ```

   and click "Allow" in the Location prompt.

### Every run

Open the Terminal and go to the project folder:

```bash
cd ~/Documents/PacketPulse
```

**Step 1. Web interface in Docker.** This builds the image (about a minute the first time) and starts it in the background:

```bash
make up
```

**Step 2. Agent on the Mac.** There are two options, pick one:

- full, with individual packets and pf rules (asks for the administrator password):

  ```bash
  make agent-sudo
  ```

- without administrator rights: everything except packet contents and pf rules:

  ```bash
  make agent
  ```

The agent runs as long as the Terminal window is open. Do not close it.

**Step 3.** Open http://localhost:8080 in the browser.

### How to stop

1. In the Terminal window with the agent, press `Ctrl+C`.
2. Stop the web interface:

   ```bash
   make down
   ```

### Troubleshooting

- **The page does not open:** Docker Desktop is not running or `make up` was not run. Check: `docker ps` should list the `packetpulse` container.
- **The page says "no connection to the agent":** the agent is not running (step 2). Check: `curl http://127.0.0.1:9100/healthz` should answer `ok`.
- **"address already in use":** the agent is already running in another window. Stop it there (`Ctrl+C`) or run `pkill -f "packetpulse -mode=agent"` (if the agent runs with sudo, `sudo pkill -f "packetpulse -mode=agent"`).
- **Wi-Fi network names are hidden:** the Wi-Fi helper is not running or has no Location access. The Wi-Fi tab explains what to do.
- **Without Docker:** the agent can serve the page itself, open http://127.0.0.1:9100

## Settings

| Flag | Environment variable | Default | What it does |
|---|---|---|---|
| `-mode` | `PP_MODE` | `agent` | `agent` or `ui` |
| `-listen` | `PP_LISTEN` | agent: `127.0.0.1:9100`, ui: `:8080` | HTTP server address |
| `-agent` | `PP_AGENT_URL` | `http://host.docker.internal:9100` | where the UI finds the agent |
| `-interval` | | `2s` | how often the agent measures |

## API

- `GET /api/snapshot`: the latest measurement, `interfaces[]`, `processes[]` and `network` (main interface and gateway).
- `GET /api/wifi`: Wi-Fi details.
- `GET /api/connections?pid=123,456`: connections of the selected processes.
- `GET /api/ipinfo?ip=1.2.3.4`: who owns an address.
- `GET /api/lan`, `/api/router`, `/api/isp`, `/api/firewall`: network devices, router, ISP, firewall.
- `GET /api/lan/packets?ip=192.168.1.5`: recent packets between the Mac and a device (without `ip`: the whole network feed; needs `sudo`).
- `POST /api/lan/scan`: search the subnet for devices right now.
- `GET /api/iface?name=en0`: what a network card is and who uses it.
- `GET /api/packets?proto=tcp4&laddr=…&lport=…&raddr=…&rport=…&dir=in|out`: captured packets of a connection.

The agent writes its texts in Russian; in English mode the page translates them with the dictionary in `web/i18n-en.js`.

## Project layout

```
cmd/packetpulse/        entry point, agent and ui modes
internal/collector/     data collection
  interfaces.go         network cards (shared code for all OSes)
  processes_darwin.go   per-process traffic on macOS (nettop)
  wifi_darwin.go        Wi-Fi on macOS (system_profiler, ipconfig, networksetup)
  wifihelper_darwin.go  Wi-Fi network names from the helper
  conns_darwin.go       a process's connections on macOS (nettop -p)
  extras.go             Wi-Fi cache, connection speeds, reverse DNS
  ipinfo.go             IP owner: RDAP, ASN (Team Cymru), DNS
  lan.go, lan_darwin.go network devices (ARP), router, ISP, traceroute
  lanstore.go           device memory, subnet sweep, neighbors' packets
  ifacedetail*.go       what each network card is and who uses it
  firewall_darwin.go    macOS firewall, pf and listening ports
  capture_darwin.go     packet capture and decoding (libpcap)
  *_other.go            stubs for Linux and Windows
internal/server/        HTTP: API, proxy, serving the page
web/                    pages (main and app window), embedded into the binary
  lan.js                live device list, packet feed, device window
  i18n.js, i18n-en.js   language switch and the English dictionary
helper/wifi/            PacketPulse Wi-Fi helper (Swift): Wi-Fi network names
```

## Limitations of the first version

- `nettop` counts TCP and UDP traffic per process. Traffic not tied to a process (for example, ICMP) is not shown in the app table, but it is counted on the network cards.
- Only processes that had some traffic are shown.
- Per-process traffic is collected only on macOS for now.

## Plans: Linux and Windows

The code is already split by OS. A new platform needs the `readProcessCounters` function in a file with the right build tag:

- **Linux**: the agent can run directly in Docker with `network_mode: host` and `pid: host`, reading data from `/proc` or via eBPF.
- **Windows**: the agent runs on the host, data via `GetExtendedTcpTable` and ETW.

## What goes out to the internet

Everything is computed locally, except:

- the public IP: `api.ipify.org` (for the ISP card);
- the owner of an IP address: `rdap.org` and the Team Cymru DNS service, only when you click an address or the ISP;
- the device manufacturer by MAC: `api.macvendors.com`, which receives only the first 3–4 bytes of the MAC (the vendor code), at most one request per second.
