# PacketPulse

**English** · [Русский](README.ru.md)

> **Quick start:** `make up` (`make start` next time), then `make agent-sudo`, then open http://localhost:8080. To do without the Terminal after that, install the [menu bar icon](#menu-bar-icon): `make menu`. Details in [How to run it](#how-to-run-it).

A web app that shows in the browser what is happening on your network. Five sections:

- **Home**: whether everything is fine and what to do, see [Home screen](#home-screen).
- **Network**: what is around this Mac.
  - **Map**: the MacBook, the router, the ISP and the internet, with the other devices on the local network under the router. One line at the top says whether the internet is working well. The dashes on the links run faster when there is more traffic, and a yellow link shows where the problem is. Below are a 2-minute speed chart and the apps that use the network the most right now. Clicking the MacBook opens the "Apps" tab, clicking the Wi-Fi name opens the "Wi-Fi" tab. Clicking the router shows its MAC, manufacturer, ping, DHCP and DNS, open ports and a link to its web interface. Clicking the ISP shows the public IP, who owns it (registry, ASN, contacts) and the route to the internet (traceroute). The "Full map" button above the map shows every node on the way to the internet, see [Full map](#full-map). Clicking a device shows its IP, MAC, manufacturer, name, when it was first and last seen, how many packets it sent to this Mac, and the packets themselves.
  - **Wi-Fi**: everything macOS reports about the adapter and the network: standard, band, channel and width, security, signal and noise, SNR, link speed, MCS, IP settings and DHCP, hardware and private MAC, chip and firmware, supported channels and nearby networks.
  - **Connection**: latency and loss to the router and to the internet on a chart, a verdict on where the problem is, and an internet speed test.
  - **Cameras on the network**: devices that look like IP cameras are marked, with the reasons, see [Cameras on the network](#cameras-on-the-network).
- **Computer**: what the Mac itself is doing.
  - **Apps**:
    - the computer's **network cards**: name, MAC, IP addresses, MTU, state, download and upload speed, byte and packet counters, a 2-minute mini chart. Clicking a card explains what it is: physical or virtual, who created it and why, and which apps use it right now;
    - **which apps send and receive packets**: process, PID, download/upload speed, total bytes and packets, grouped by app (for example, every "Google Chrome Helper" is grouped under "Google Chrome");
    - **where packets go**: clicking an app opens its window in a new tab with all its connections: server address and name (reverse DNS), port and service (HTTPS, QUIC, DNS…), internet or local network, which card, state, speed, bytes, packets and latency (RTT);
    - **camera, microphone and calls**: whether the camera and microphone are on and which app uses them, and the audio and video streams over the network (calls, AirPlay, RTP), see [Camera, microphone and calls](#camera-microphone-and-calls).
  - **History**: traffic for the last hour, day or week and the apps that used the most.
  - **Firewall**: how macOS protection works, the application firewall settings (on or off, block all incoming, signed apps, stealth mode, MDM management), per-app rules, the pf packet filter, and which apps are waiting for incoming connections and who can reach them.
- **Events**: what changed and who connected to whom.
  - **Events**: a log of what changed on the network, with search, filters and an HTML or PDF report.
  - **Log**: every connection, including closed ones, with search by app, site or address.
- **Analysis**: a breakdown of traffic: the Mac's connections, beacons and signs of attacks, see [Traffic analysis](#traffic-analysis).
  - **Packets**: a Wireshark-style packet analyzer: capture on chosen network cards with a BPF filter, a colored packet list, a protocol tree, hex, display filters, Follow Stream, analysis with conclusions, a "who talks to whom" graph, statistics, opening and saving `.pcap`/`.pcapng`, see [Packets tab](#packets-tab-like-wireshark).

The bell in the header shows notifications: a new device on the network, suspicious activity, an unusually large upload, the internet going down, a dangerous device vulnerability, a newly opened port and, if you turn it on, a daily digest. You can mark your own devices as trusted, and then they cause no pop-up notifications, see [Trusted and unwanted devices](#trusted-and-unwanted-devices).

While text is selected on the page, that block is not refreshed, so you can copy it calmly. Clear the selection and the data catches up at once.

Data refreshes every 2 seconds (Wi-Fi every 5–8 seconds). The interface language (Russian or English) is chosen in the **Settings** window (the gear in the top right corner).

Handy things:

- **⌘K** (or `/`) opens quick search across apps, devices, network cards and tabs; the digits **1–5** switch sections, **Esc** closes windows.
- The theme is chosen in the same **Settings** window: same as system, light, dark.
- The "Apps" tab shows only the cards that carry traffic. The "show unused" checkbox reveals the rest.
- The page adapts to a narrow window and to a phone.

### Home screen

The page opens with the answer to two questions: is everything fine, and what to do. The verdict is one line at the top. Below is the **What to do** list, most urgent first: a poor connection, dangerous device vulnerabilities and ports, weak Wi-Fi protection, a firewall that is off, and events you have not dealt with yet. Every item says what exactly to do. You can mark a new device as trusted or unwanted right there, and the **Done with it** button removes an item. If the problem changes, the item comes back.

The **What was checked** block shows what the verdict is based on. The page says "Everything is fine" only when everything could be checked. If something could not, for example not all devices, it says "No problems seen" and what is missing.

### Full map

The switch above the map: "Standard map" or "Full map". The browser remembers the choice.

The full map shows every node on the way to the internet: the Mac, the router, the ISP's equipment, the next networks and the server 1.1.1.1. Nodes are grouped by network, each with its step number, address, name and latency, and the ISP also has the public IP. It sends nothing new to the network: this is the same route as in the ISP window, and the agent refreshes it at most once every 2 minutes.

- A private address (10.x, 172.16–31.x, 192.168.x) **right behind the router** usually means a second router or the ISP's modem, that is, double NAT.
- A private address **after a public address of the ISP** is the ISP's internal network. It does not mean double NAT, and the router window no longer warns about it.
- A "hidden node" does not answer the check. This is normal.
- Only the first 8 steps are visible. If a VPN is on, the path inside it is shown.

### Live device list

The list refreshes itself every 3 seconds. The agent finds devices in three ways:

1. **The Mac's ARP table**: everyone the Mac has recently exchanged packets with.
2. **Subnet sweep**: every 5 minutes while the map is open (and with the "Find devices" button), the agent sends an empty UDP packet to port 9 of every address in the subnet, in two passes. To send it, the Mac asks over ARP "who has this address?", and every device that is on answers. A network larger than /22 is cut down to the /24 around the Mac's address.
3. **Listening to the network** (only when the agent runs with `sudo`): ARP requests and replies, Bonjour announcements (mDNS, which gives names like `iPhone-Ivan`), DHCP requests (a device names itself when it gets an address — this is how we learn phones with a randomized MAC, for example `realme-GT-NEO-3T` or `POCO-F5`, the same name the router's client list shows) and any packets from neighbors.

A device is marked "new" if it appeared in the last 10 minutes, and "offline" if it dropped out of the ARP table and has shown no sign of life for 3 minutes. After a day without news the agent forgets it. With `sudo`, a "Local network packets" feed appears below the map: which neighbors send what to this Mac (mDNS, SSDP, ARP, DNS, ping, etc.), and each device card shows a mini chart of packets over the last minute.

**"Analysis"** above the "Recent packets" table in the device window gathers everything these packets show in one window (up to 60 latest ones, which the agent keeps in memory):

- **conclusions** with a rating: the device is trying the ports of this Mac, looks for others on the network over ARP, sends data over Telnet or FTP without encryption, broadcasts too often. It says separately when the Mac itself caused the packets while PacketPulse was checking ports. Vulnerabilities and dangerous ports found earlier are included too;
- **graph**: sender → what packets → port → recipient. Click a node to keep only its packets, and their list appears under the graph;
- **statistics**: directions, kinds of packets, volume, packets over time and who the device talked to. If you watched the device's traffic, its destinations for the week are listed below with their rating.

The window does not update by itself; the "Refresh" button takes fresh packets. The Mac sees only what the device sends to it and to everyone on the network, so "nothing suspicious" is only about these packets. The window does not recognize a scan of the Mac's ports from 49152 up: it looks like replies to the Mac's own connections.

On large shared networks (office, building-wide Wi-Fi) the access point may hide other people's devices, so the list shows only part of the network.

In the app window:

- clicking an **IP address** shows who owns it: the organization and its address, the registry network and range, the registration date, the autonomous system (ASN), and contacts, including abuse contacts. The data comes from the official registries over RDAP (rdap.org → ARIN/RIPE/APNIC/LACNIC/AFRINIC) and from the Team Cymru DNS service. A request is made only when you click, and the answer is cached for a day;
- the **connection state** (Established, etc.) has a tooltip explaining it;
- clicking the **number of incoming or outgoing packets** shows every captured packet: time, from and to, size, TCP flags, sequence numbers, window, TTL, which site the connection goes to (SNI from TLS), DNS queries and answers, and the first bytes in hex. This needs administrator rights for the agent (see below).

### Device passport and watching its traffic

While the map tab is open, the agent builds a "passport" for each device: it gently probes a few common TCP ports, listens for UPnP/SSDP, and asks for the NetBIOS name. From the open services, the vendor, the replies and the DHCP vendor class (option 60, e.g. `android-dhcp-14` → Android, `MSFT 5.0` → Windows) it infers the device **type** (phone, computer, printer, camera, speaker, router…), the **operating system** and the model — and the device window explains which clue each came from. A quiet device (modern phones usually open nothing) is honestly shown as "type unknown". You can also set the type by hand in the device window — a manual type wins over the detected one.

The device window has a **"Watch traffic"** button — a manual, clearly warned way to see where another device goes (the agent must run under `sudo`). Such traffic is normally invisible; on the button the Mac briefly becomes a **middleman** between the device and the router (ARP) and shows the destinations: IP, site names (SNI and DNS), services and volume. This is intrusive: the device may have brief connection drops, and it only works on your home network. ARP is restored on stop, the watch turns itself off after 10 minutes, and if the agent is stopped (Ctrl-C, terminal closed) ARP is restored on the termination signal.

While the watch is on, the device's destinations are **saved to the database** (a table like the journal, the same 7 days), and from the domains it talks to the agent infers the **type, OS and brand** even for a device with a randomized MAC and no open ports: HeyTap/ColorOS → OPPO/Realme/OnePlus, Samsung, Xiaomi, Huawei, Apple domains, Google/Android services, Windows. This shows in the device passport with the reason.

### Cameras on the network

A device that can capture and serve video is marked **camera** on its card (**camera?** when the signs are weak), and the device window shows a "Looks like a camera" / "May be a camera" panel listing exactly why. The signs, each worth points:

- open video ports: RTSP `554` and `8554`, Dahua `37777`, XMeye recorders `34567`; `2020` (ONVIF on TP-Link Tapo) counts only together with another sign;
- a reply to the **ONVIF** search (WS-Discovery, one multicast `Probe` for `NetworkVideoTransmitter` per passport round, the same request any camera viewer sends), with the name and model the camera gives;
- the UPnP device type (`DigitalSecurityCamera`, `NetworkVideo…`) and the UPnP `SERVER` line;
- what the device's web page says about itself: the `Server` header, the `<title>` and where it redirects (`App-webs`, `DNVRS-Webs`, Hikvision's `/doc/page/login.asp`, Dahua, Reolink, Amcrest, Foscam…), from one `GET /` on port 80 or 8080 per passport round; routers, printers, computers and phones are not asked;
- banners and titles found by the manual port check;
- the MAC vendor, if it makes almost only cameras (Hikvision, Dahua, EZVIZ, Uniview, Axis, Hanwha, VIVOTEK, Reolink…);
- the name or model (`IPC`, `NVR`, `DVR`, `…cam…`, `Tapo_C200`; Tapo plugs and bulbs are not cameras).

Three points or more mean "looks like a camera" and, if the type was not known for sure, the device type becomes camera; two points mean "may be". A type you set by hand wins: if you say the device is not a camera, the mark goes away.

The mark means the device **can** stream video, not that it is streaming now: other devices' cameras usually send video to their own recorder or to the cloud, past this Mac, so that cannot be seen from here. If this Mac itself is receiving a stream from the device right now, the panel says so. PacketPulse never tries passwords, never opens RTSP or the video and does not probe cameras more often than the rest of the passport (once every 10 minutes per device).

### Device ports and vulnerabilities

The device window has **"Ports"**, **"Vulnerabilities"** and **"Audit"** tabs:

- **Check ports**: 86 well-known TCP ports plus the port the device itself announced over UPnP, a few seconds. For every open port it says what the service is, what it is for and whether keeping it open is dangerous.
- **Check all ports**: all 65535 TCP ports and the same UDP services, up to 5–10 minutes. The check can be stopped. The regular check then keeps looking at the ports found this way.
- **What changed**: every port check is compared with the previous one, and the top of the tab shows which port opened and which closed. The "Earlier changes" button keeps the last 20 checks where something changed. A port that stayed silent is not called closed, and a port that was never checked before is marked "found for the first time". If a previously open port does not answer, the agent tries it once more, because a packet may have been lost.
- **UDP**: both checks ask 18 well-known UDP services (DNS, NTP, SNMP, UPnP, mDNS, VPN and others), each with its own harmless request and no passwords. A UDP port that stays silent is not called closed: it may not have understood the request, or a firewall may block it. That is why the app does not go through all 65535 UDP ports: the result would not be reliable.
- **Check vulnerabilities**: the agent learns the apps and versions from the services' replies (SSH, web server, DNS, UPnP and others) and looks them up in the public [NVD](https://nvd.nist.gov/) database. It then asks the device itself for its model, firmware and app versions: Samsung TVs, AirPlay receivers and UPnP devices answer this without a password. It searches by app versions, model and firmware code, and for TVs also by brand: those entries about similar devices are listed separately and are not counted. Each entry shows the CVE number, severity score, description, and a mark if the vulnerability is already used in attacks (according to CISA).

Many devices do not name their model. Then enter it yourself on the "Vulnerabilities" tab: it is on the label and in the device settings. A model you enter wins over the detected one.

**Audit**: the **"Check settings"** button looks at how safely the services on the open ports are set up. It usually takes one or two minutes. It checks:

- web pages: a password without encryption, an open list of files, protection of the sign-in page;
- TLS: outdated versions, weak ciphers, the certificate's expiry date and key;
- SSH: the first version of the protocol and outdated algorithms;
- SMB (file sharing): the old SMBv1 and optional signing;
- forgotten files and service pages: 21 well-known addresses, such as `/.git/HEAD`, `/.env`, `/backup.zip`, `/phpinfo.php`. A find counts only if the content matches, and the agent neither stores nor shows the content.

The audit runs only on the button and only for devices on your network, never automatically. The agent does not guess passwords, sign in to the device or change anything, but its requests may remain in the device log. It leaves unfamiliar printer ports alone and checks at most six web ports. A clean result is not a guarantee: the check only looks at the most common problems.

**What to fix first**: the button above the device list gathers the most important results from the checks of all devices into one list, the most urgent first: vulnerabilities already used in attacks (according to CISA), dangerous open ports, critical vulnerabilities, ports that opened recently, ports better closed, and audit findings. All the holes of one program take one line, because one update closes them. Every line says what to do and has a button that opens the device. The list does not start new checks and shows how many devices have been checked.

**Automatically**, the agent does the same (well-known ports and vulnerabilities) once a day, one device at a time, even when the page is closed. The switch is above the device list. It is on in the network PacketPulse saw first and off in new networks until you turn it on: the agent does not touch other people's devices unasked. There are no automatic checks on networks larger than /24. A new dangerous vulnerability (score 9.0 or higher, or already used in attacks) triggers a notification. So does a port that opened since the previous check, and the device card then shows a "new ports" mark.

Keep in mind:

- A version match means "possibly vulnerable". The agent does not guess passwords or try vulnerabilities on the device.
- An empty list does not guarantee safety: many home devices do not report app versions, so there is nothing to compare.
- Linux distributions (Debian, Ubuntu) ship fixes without changing the version number, so some entries may already be fixed.
- The agent sends nothing to printing ports, otherwise the printer would print the request.

### Wi-Fi network names (SSID and BSSID)

Since macOS 14.4 the system shows Wi-Fi names and access point addresses only to apps with Location access; everyone else gets `<redacted>`. The agent runs in the Terminal and cannot get that access, so the names come from a small helper, **PacketPulse Wi-Fi** (`helper/wifi`, written in Swift, with no window or Dock icon). It asks for Location access, scans the air with CoreWLAN and writes the result to `~/Library/Application Support/PacketPulse/wifi.json`, and the agent reads that file. Your location is not used, and the helper scans only while the agent asks for it, at most once every 10 seconds.

Build and start it once (needs Xcode or the Command Line Tools):

```bash
make wifi-helper
```

macOS asks for Location access: click **"Allow"**. If no prompt appeared or you clicked "Don't Allow", turn access on manually: **System Settings → Privacy & Security → Location Services → PacketPulse Wi-Fi**. After that, `make agent` and `make agent-sudo` start the helper automatically.

There is also a fallback that works for the current network only (not nearby ones): `sudo ipconfig setverbose 1` (undo with `sudo ipconfig setverbose 0`).

### Security of your Wi-Fi network and evil twins

On the **"Wi-Fi"** tab the agent assesses the network the Mac is connected to: encryption (an open network, WEP and the first WPA are dangerous), the old TKIP cipher, WPS, protection against forged disconnect commands (802.11w), a factory name and how busy the channel is. Every item says what to fix in the router. The agent does not learn or guess the network password.

At the top is the overall **"Security score"**: 0 to 100 points and a low, medium or high risk. Every weakness takes points away, and the "What to fix" list starts with the most important one. Anything that could not be checked is named separately: the real score may then be lower. If even the encryption is unknown, there is no score.

- **"Check the network password"**: enter the password of your own network and the page estimates how long it would take to guess. The password does not leave the page; the button that checks known leaks sends only the first 5 characters of its hash. "Use in the network score" adds the verdict, not the password itself, to the score. It is kept only until the page is reloaded.
- **"Router"**: the manufacturer, model, firmware and dangerous known vulnerabilities from the last check of the router. The tab itself asks the router nothing: the check runs once a day or with a button in the router window, which "Open the router" opens. Routers rarely report their firmware and exact model; you can enter the model by hand. A dangerous vulnerability lowers the overall score.
- **"⤓ HTML report"** and **"PDF report"**: the score, what to fix, all checks, access points with your network name, the router and the connection details. The report has the network name and its weak spots, but not the password.

Next to it is the **"Evil twin"** block: someone else's access point can take your network's name so that devices connect to it. The agent remembers the access points of your network and warns on the page and with a notification (every 5 minutes, even when the page is closed):

- **dangerous**: an access point with the same name has weaker protection than your network;
- **attention**: a new access point with the same name appeared. A new router or extender looks the same: click "This one is mine" and the agent remembers it;
- **attention**: one access point address is seen on two channels for more than a minute.

On a new network the agent silently remembers its access points for the first 10 minutes, except those with weak protection. If a new access point has almost the same address as your router, the page says so, but you still have to confirm it: an address can be forged. There are at most 5 notifications of each kind an hour, then one general one. A full copy with the same name, address, channel and protection cannot be told apart this way.

The agent only listens to the air and sends nothing to the network. It needs the PacketPulse Wi-Fi helper. To see WPS, TKIP and 802.11w, run `make wifi-helper` once after the update; macOS may ask for Location access again. Names and addresses of your network's access points are stored in the database on this Mac.

### History, log and notifications

While the agent is running, it writes to a SQLite database at `~/Library/Application Support/PacketPulse/packetpulse.db` (it used to be in `data/` and is moved automatically), even when the page is closed.

- **History**: traffic for an hour, a day or a week, and apps by volume. It counts the internet and the local network; traffic inside the computer (`lo0`) is left out. With a VPN on, traffic may be counted twice: for the app and for the VPN itself.
  - **App window.** Click an app in the table. "Packets": a list of received and sent packets with the site, address, protocol and size. "Analysis": conclusions (suspicious destinations, unencrypted connections, addresses that did not answer, incoming connections), traffic over time and a table of destinations. "Graph": app → kind of packets → port → destination, or the connections for the selected period. Click a node of the graph to keep only its links.
  - **Which packets are visible.** The database holds only volumes and connections, not the packets themselves. The list shows the latest packets from the agent's memory: up to 200 per connection and 1000 in total, since the agent was started and only with `sudo`. Packets of connections shorter than half a second and of ports shared by several apps may have no known app: the window says how many there are. The analysis and the graph for the period work without `sudo`.
- **Log**: every connection with its app, site, duration and volume, including closed ones. Connections are measured twice a second, so the last fraction of a second of a closed connection may be missed. With `sudo`, packet capture adds shorter TCP connections, but their app cannot be determined.
  - The search understands several words at once: `chrome google` finds entries that contain both, `-word` excludes, `:443` searches for a port. Next to it are filters: period, TCP or UDP, internet or local network, size, open only. The CSV is downloaded with the same search and filters.
- **Events**: all events in one feed by day, for a day, 7 days or 31 days. Besides the notifications listed below, closed ports and the Mac moving to another network are recorded here without a pop-up.
  - The search looks for all the words at once, including your device names and MAC addresses. Next to it are a filter by kind of event and the "hide trusted devices" checkbox.
  - "HTML report" downloads the events found as one page that opens without PacketPulse and without the internet. "PDF report" opens the print dialog with the same report: choose "Save as PDF" there. The report contains names and addresses of your devices, so do not send it to strangers.
  - Click an event here or in the bell to see its details: what it means and what to do, the app (where it is, who signed it, who started it), the address, ports, volume, time and connections from the log. Buttons lead to the device, the app, the log and the connection graph.
  - The agent saves the details together with the event, so they remain after the app closes. Events recorded before this update show only what could be found in their text and in the connection log.
- **Notifications** (the bell and macOS system notifications):
  - a new device on the network. Devices are remembered separately for each network (by the router's MAC). On an unfamiliar network the agent silently remembers everyone for the first 10 minutes;
  - an unusually large upload: an app sent more than 100 MB to the internet in 10 minutes and at least 5 times more than is usual for it (based on 7 days of history). At most once every 6 hours per app;
  - suspicious activity, at most once a day for the same thing:
    - an app connects to an internet address on an unsafe port: Telnet, FTP, SMB, NetBIOS, RDP, MySQL, PostgreSQL;
    - it looks like a scan: within a minute an app opened TCP connections to 20 or more ports of one address, or to 30 or more addresses on one port (on the internet, common ports such as 443 do not count). PacketPulse's own port checks are not counted. A second running copy of PacketPulse causes a normal notification, and the details say that it is a copy. The agent recognizes an identical copy by the code hash in the macOS kernel, and another build only by a label in its file, which is easy to fake;
    - the router may be spoofed (ARP spoofing): the router address started answering with the MAC of another device on this network. Replacing the router with a mesh node can look the same.

    - it looks like password guessing against this Mac: 10 or more connections in 5 minutes from one address to SSH, screen sharing or file sharing. The agent sees the connections, not the passwords, and blocks nothing;
    - an app contacts an internet address on an unusual port at equal intervals (once every 7 days for the same thing);
    - with `sudo`: an unencrypted HTTP request has signs of an attack on a site (see "Attack signs" on the Packets tab). The notification contains the page address without its parameters. There are at most 10 of these an hour for incoming and as many for outgoing requests, then one general notification.

    These are hints, not an antivirus: the agent may miss connections shorter than half a second, and a torrent client or an app that works with a cloud database can cause a false alarm.
  - the internet went down and came back: three failed checks in a row, which is about 20–30 seconds;
  - a possible dangerous device vulnerability found by the automatic check;
  - a possible Wi-Fi evil twin or a new access point with your network name (details above);
  - a port opened on a device that was closed at the previous check (also from the automatic check);
  - the **daily digest**, if you turn it on in the **Settings** window and pick a time (it is off at first). One notification covers new devices, newly opened ports, new and changed autostart entries, suspicious links of this Mac and internet outages since the previous digest. The "Open digest" button in the bell shows the details, along with earlier digests for 31 days. If the Mac was asleep or the agent was not running at that time, the digest comes later and covers the missed time, up to 7 days. The "Show digest" button in the settings builds one for the last 24 hours right away. Opened ports get into the digest only where automatic device checks are on;
  - a new or changed autostart entry (checked once a minute, macOS only);
  - the camera or microphone turned on, and a call or another audio/video stream started (see below).
- **Site names** in connections and in the log are read from the start of the TLS connection (SNI) and from DNS answers. This needs `make agent-sudo`; without it only reverse DNS is available. Names appear for connections opened after the agent started. If an app encrypts DNS and SNI, there is no name.

The database shows which sites your apps opened, so the file is readable only by you (mode 0600) and never goes into git. The log is kept for 7 days, history and events for 31 days, speed tests for a year. To erase everything, stop the agent and delete the `packetpulse.db*` files in `~/Library/Application Support/PacketPulse` (after `make install-agent-sudo` they are in `/Library/Application Support/PacketPulse`). Your custom device names and marks are erased along with the history. To delete only part of the data, use the Database management window (see below).

### Phone notifications

In the **Settings** window you can turn on sending notifications to Telegram, Slack or WhatsApp. You get the same alerts that pop up on the Mac, and only while you are away from it: the screen is locked or the Mac has not been touched for 5 minutes. You can also choose "always". Everything is off at first.

- **Telegram**: the easiest, and free. Create a bot with [@BotFather](https://t.me/BotFather), paste its token, press Start in the chat with the bot and then "Find chat".
- **Slack**: free. Create an app at [api.slack.com/apps](https://api.slack.com/apps), turn on Incoming Webhooks and paste the webhook address. You need permission to add apps to your Slack.
- **WhatsApp**: the hardest. There is no official way for a personal WhatsApp, so it needs a Meta business account: a Phone number ID, a permanent token and an approved Utility template with one variable `{{1}}`. Messages may cost money, see [Meta's prices](https://developers.facebook.com/documentation/business-messaging/whatsapp/pricing).

Good to know:

- A sleeping or switched-off Mac sends nothing. Events arrive when it wakes up, but not older than a day. If you are already back at the Mac, they are not sent: you will see them there.
- Several events come in one message, at most one message a minute.
- If the internet goes down, the message about it arrives after it comes back.
- The text of notifications passes through the servers of the service you choose, and it can contain names of devices, apps and sites. The "titles only" checkbox removes them.
- Tokens are kept in the agent's database (mode 0600), are never sent back to the page and are not logged. The "Delete settings" button erases them.

### Checking your own password (gear)

**Password check** shows whether a password is strong and whether it has leaked:

- **Strength** is worked out by the page itself: it looks for common words, keyboard rows, repeats and dates, and says what to fix. It is a rough estimate.
- **Leaks** are checked on a button press in the [Have I Been Pwned](https://haveibeenpwned.com/Passwords) database. The browser computes the SHA-1 of the password, and only the first 5 of its 40 characters go out. The database answers with hundreds of hashes that start this way, and the page compares them.
- The password never reaches the agent, the database, the log or the internet.

### Checking your own domain (gear)

If you have a site or mail on your own domain, **Domain check** shows what everyone can see about it and what is worth fixing:

- **Mail**: SPF, DKIM and DMARC, which stop others from sending mail in your name, and MTA-STS. DNS has no list of DKIM keys, so the agent tries well-known names; you can enter your own.
- **Site certificate**: whether it is for the right name, ends soon, is trusted by browsers, and whether the encryption is outdated.
- **Names from certificate logs**: all subdomains that have valid certificates. This is how forgotten sites are found.
- **DNS and registration**: addresses, name servers, DNSSEC and the date until which the domain is paid.

The agent reads only public records and the site certificate and guesses nothing. The check runs only on the button, and its result is not saved anywhere. If a server did not answer, the page says so: that is not the same as "no record".

### Database management (gear)

The gear in the top right corner opens the settings menu with **Database management**:

- **Where the database is.** The path to the file on this Mac. The SQLite database belongs to the agent, not to the Docker container: the container only serves the page and forwards requests to the agent. So `make down`, `make up` and rebuilding the image never touch the history; only cleaning it here or deleting the file removes it.
- **Size**: total on disk, the file itself, the WAL journal (recent changes SQLite has not yet moved into the file) and free space left by deleted records.
- **Size by table**: what each table stores, how many records and how much space it has, the period the data covers and how long the agent keeps it on its own.
- **Structure**: each table's columns with types, primary keys and indexes.
- **Cleanup**: tick the kinds of data (traffic, connection log, notifications, connection quality, device checks, vulnerability cache and so on) and the age: older than 1, 7 or 30 days, or all records. The window shows in advance how many records will go and roughly how much space it frees. Deleting needs a confirmation and cannot be undone. Cleanup never touches your device names, types, models and marks, the list of known devices or the automatic check settings.
- **Compacting (VACUUM).** After deleting, SQLite only marks the space as free. The "compact the file after deleting" box or the "Compact now" button rewrites the file without the free space, so it gets smaller. While it runs, the agent holds history writes for a couple of seconds.

### App card and autostart

Click an app on the Computer tab: its window starts with **"What this app is"**. The card shows where the file is, who signed it, who started it (the whole chain), when and as which user, which autostart entries launch it, and the SHA-256 of the file. The agent notes when an app has no signature, does not match its signature, or sits in a temporary, shared or hidden folder. Launch arguments are not shown, because they may contain passwords.

The **"Autostart"** button on the same tab lists what macOS starts on its own: launchd agents and services from `/Library` and your home folder, and your cron. Entries worth a look come first, for example a command that downloads code, or an administrator service whose file can be replaced without a password. The agent only reads the list and turns nothing off. Files only an administrator can read are listed separately; run the agent with `sudo` to see them. Login items and background helpers inside apps are not in the list: macOS shows them in System Settings, General → Login Items & Extensions.

These are hints, not an antivirus: malware can have a valid signature, and a developer's own app may have none.

### Camera, microphone and calls

The agent notices audio and video in two independent ways. While something is on, a strip above the tabs shows it on every tab; details are at the top of the "Computer" tab.

- **The Mac's own camera and microphone.** Every 2 seconds the agent asks macOS (CoreMediaIO and CoreAudio) whether the camera and microphone are working right now and which devices they are. This only reads their state: it does not need camera or microphone permission and does not record anything. Since macOS 14.2 the system also says which app is recording audio. macOS does not say which app turned the camera on, so the page shows the apps that are recording audio at the same moment and marks the name as a guess ("probably"). If no app is recording audio, it says that the OS does not report the app.
- **Audio and video streams over the network** (calls, AirPlay, broadcasts). A call is a long, steady UDP stream: dozens of packets per second in both directions. The agent looks at every connection twice a second and calls it a stream when an app sends or receives at least 32 kbit/s and 15 packets per second for 6 seconds in a row. For each stream it shows the app, the peer, the direction, the speed and what it is:
  - **Call**: Zoom ports (8801–8810), STUN/TURN and WebRTC (3478–3481, 5349, Google Meet 19302–19309), or a calling app (Zoom, FaceTime, Teams, Telegram, WhatsApp, Discord, Slack, Skype and others);
  - **AirPlay**: ports 7000/7100 or the AirPlay system processes;
  - **Broadcast**: RTSP (554, 8554) and RTMP (1935), the only ones counted over TCP;
  - **Stream**: any other steady UDP stream, for example RTP on 5004/5005.
  - **Audio or video** is guessed by the speed and packet size: voice is up to about 200 kbit/s in small packets, video is more.
  - With `make agent-sudo` the agent also reads the packet headers and marks streams that really are RTP (RFC 3550) with "RTP ✓". Without `sudo` the guess is made by speed and ports only.
  - Not counted as streams: DNS, NTP, mDNS, SSDP, QUIC on port 443 (that is ordinary websites and video sites), VPN tunnels (WireGuard, OpenVPN, IPsec, Tailscale and similar apps) and traffic inside the computer.

The camera or microphone turning on and a new call are also sent as notifications (the bell and macOS). About the same call app, at most once every 10 minutes.

### Traffic analysis

The **"Analysis"** tab looks at the Mac's own connections over an hour, a day or a week and labels each destination **normal**, **needs attention** or **suspicious**, with a plain reason: a new destination, an unusual or unsafe port, a large upload, or frequent repeated connections. Findings from other parts of the app count too (see below). Alongside are charts of apps and services by volume and which countries traffic goes to (country and network come from ASN lookups for the larger internet destinations). At the top you can pick a **device**: not only the Mac itself, but any device whose destinations have already been saved through "Watch traffic". It is a hint, not a verdict: you can see why a flow is labeled that way. The tab remembers the chosen device, period and rating and opens with them next time.

The same tab lists **"Contact at equal intervals"** ("beacons"): apps that opened a connection to one destination at least 9 times at almost the same interval, from 15 seconds to 6 hours. This is how mail and updates are checked, but malware waits for commands the same way. The "check" label marks internet destinations on an unusual port. A connection that stays open is not counted as a beacon.

The search field and the rating list above the table keep only the rows you need: by app, service, destination, port (`:443`), country or network, for example only the suspicious ones.

**Service names.** Next to an address there is a tag with a familiar name: YouTube, Instagram, Telegram, iCloud, Steam and about a hundred more. It appears on the Analysis tab, in the log, in an app's connections, in the device window and on the Packets tab. The name comes from the site name the agent already knows (DNS, TLS SNI) and a list inside the program. Without a site name it comes from the owner of the address, and the tag is then paler: the owner is only where the service is hosted. For example, "Amazon AWS" or "Cloudflare" can mean any site in their cloud. If only reverse DNS is known, the pale tag has a question mark: the server's owner writes that name and it can be false, so it is left out of the chart and the graph. This makes no new requests to the internet. Without `sudo` fewer site names are known, so fewer services are recognized.

**"Relationship graph"** shows the same connections as a picture: app → service → site or IP address → owner of the address. Line thickness is the volume, yellow and red come from the rating. Click a node to keep only its links; an address has a link to details about its owner. The picture holds 40 links: suspicious ones first, then the largest; search and filters find the rest. The filters above the graph: whose traffic (this Mac or a device), period, app, service, country, address owner and rating. The period and the device are shared with the tab. Above the picture is the **"Suspicious links"** list with the reasons: click a row and the graph shows only that link. The graph makes no new requests to the internet, so the owner and country of small connections may be unknown.

Besides the simple rules, the rating of a connection in the table and on the graph uses what the agent has already found:

- **contact at equal intervals** with an internet destination on an unusual port;
- **signs of attacks** in unencrypted HTTP requests currently held in the Packets tab (an opened file does not count: it holds someone else's network);
- **autostart**: the app's entry appeared or changed in the chosen period, or it has a serious remark. Scripts are not counted: their connections show up under the name `python` or `bash`;
- **a dangerous vulnerability, setting or port** of a home network device the connection goes to.

A sign of an attack or a dangerous autostart entry makes a connection suspicious at once. The other findings give "needs attention", and "suspicious" only together with another finding or a new destination.

### Connection quality

The "Connection" tab: every 3 seconds the agent pings the router and `1.1.1.1` and charts latency and loss for an hour, a day or a week. From the last 5 minutes it works out where the problem is: between the Mac and the router (Wi-Fi, cable) or further on (the ISP, a VPN). No administrator rights are needed. The data is kept for 31 days.

The **speed test** is on the same tab: the "Measure speed" button shows download, upload and latency, both while the network is free and while the test keeps it busy. For about 20 seconds the agent downloads and uploads meaningless data in 4 streams through a Cloudflare server. One test uses up to 350 MB. The regular pings stop during the test so that they do not spoil the latency chart. Earlier tests are shown on a chart and in a table and are kept for a year. In the **Settings** window you can turn on a scheduled test: every 6 or 12 hours or once a day. The schedule is off at first. If you run the test often, the server may ask you to wait a few minutes.

### Trusted and unwanted devices

The device window on the map has a **Mark**:

- **Trusted**: your own device. The agent reports it quietly: the event is in the bell and on the "Events" tab, but no macOS notification pops up. The agent still warns about danger: a dangerous vulnerability, a dangerous port that opened, suspicious activity.
- **Unwanted**: the agent warns you every time the device appears on the network (if it was away for more than 30 minutes). PacketPulse cannot disconnect a device, only the router can: block this MAC there and change the Wi-Fi password.

You can also mark a new device right in the event log. The "Trust everyone online now without a mark" button in the **Settings** window marks them all at once. The same window sets what pops up: everything (the default) or **only the unknown and suspicious**. In the second case internet outages, the camera, the microphone, calls and long recording do not pop up. The daily digest always pops up if you turned it on.

The mark is tied to the MAC address: if a phone changes its random MAC, it becomes unknown again.

### Custom device names

Click a device on the map, type a "Custom name" and save it. The name is stored in the database, tied to the MAC address, and shown everywhere, including in notifications. An empty name brings the original one back. If a phone uses a random MAC and changes it, you will have to name it again. In the same window you can pick the device **type** (phone, camera, speaker…) — it is tied to the MAC too and wins over the detected one. A name is also filled in automatically: from DHCP (the same one the router's client list shows), and when there is none, from mDNS, NetBIOS and reverse DNS; a custom name beats them all.

### Export

- "History" → **CSV**: traffic by time and by app for the selected period.
- "Log" → **CSV**: every entry that matches the search and the filters.
- "Packets" → **⤓ .pcapng** or **⤓ .pcap**: the packets visible with the current filter.
- "Log" → **Packets .pcapng**: the latest packets of all apps (up to 40 MB) for Wireshark. Needs `make agent-sudo`.
- In a connection's packet window → **Save .pcap**: this connection only.

Packets live only in the agent's memory, and the file gets the first 4096 bytes of each. They may contain private data (for example, unencrypted pages), so do not send such a file to strangers.

### Viewing individual packets

macOS reports packet counters without administrator rights, but packet contents can only be read through the `/dev/bpf*` devices, which belong to root. So for this feature the agent is started like this:

```bash
make agent-sudo
```

The agent still listens only on `127.0.0.1`. It picks up new network cards (for example, a VPN) within 10 seconds. Packets are visible from the moment the agent starts: the last 200 packets of each connection are kept in memory (up to 400 connections), and nothing is written to disk until you turn on "Long recording". HTTPS and QUIC contents are encrypted, so you see headers, sizes and the site name, but not the data itself.

### Packets tab (like Wireshark)

A separate packet analyzer. It does not get in the way of the other tabs: it has its own capture and its own memory.

- **Capture.** Pick network cards in the "Cards" list, optionally type a **capture filter** in BPF/tcpdump syntax (`port 53`, `host 192.168.1.1 and tcp`) and press "Start capture". The filter field turns green or red as you type. The "other devices' packets, if they arrive" box turns on promiscuous mode. The "show the app" box turns on macOS PKTAP (like `tcpdump -k`): every packet gets an "App" column with the process name and PID. Needs `make agent-sudo`.
- **What is visible.** The tab shows the traffic of this Mac and messages sent to the whole network (ARP, mDNS, SSDP), not the whole network: what a phone exchanges with the router usually never reaches the Mac, and Wireshark would not see it either. A one-line hint above the list says so. You can expand or hide it, and the "What is visible here?" button brings it back. To see your own phone's traffic: share the internet with it from the Mac, the "Phone through the Mac" button helps with that (below); turn on port mirroring on the router or switch; or record a `.pcap` on the router itself, for example with tcpdump on OpenWrt, and open the file here. HTTPS content stays encrypted.
- **Phone through the Mac**: a four-step helper. It shows where the Mac itself gets the internet and whether it can be shared, how to turn on Internet Sharing, which devices have connected, and starts a capture on the sharing card (usually `bridge100`). The "Show traffic" button next to a device keeps only its packets in the list, and the service names are in the "Analysis" window. You turn sharing on and off yourself in the macOS settings: PacketPulse only looks at its state. If the Mac gets the internet over Wi-Fi, it cannot be shared over Wi-Fi too: you need a cable or a USB to Ethernet adapter. Capturing needs `make agent-sudo`.
- **Packet list** with number, time since start, addresses, protocol, length and info, like in Wireshark. Rows are colored by protocol: DNS, HTTP, TLS/QUIC, ARP, ICMP, start and end of a TCP connection; damaged packets and resets (RST) are red. The list copes with hundreds of thousands of packets: only visible rows are drawn. The ↑ ↓ arrows move between packets.
- **Protocol tree**: frame, Ethernet/VLAN, Loopback, ARP, IPv4, IPv6 with extension headers, ICMP, ICMPv6, IGMP, TCP with flags and options, UDP, DNS/mDNS/LLMNR, HTTP and SSDP, TLS (records, Client/Server Hello, SNI, ALPN, versions), DHCP, NTP, QUIC (headers), PKTAP. Next to it, **hex and ASCII**: the selected field is highlighted in the bytes, and clicking a byte selects its field.
- **Display filter** in Wireshark syntax: `ip.addr == 192.168.1.10 && tcp.port == 443`, `dns || arp`, `!(mdns || ssdp)`, `http.host contains "example"`, `tls.handshake.extensions_server_name matches "(?i)google"`, `tcp.port in {80 443}`, `ip.src == 10.0.0.0/8`, `frame contains 16:03:01`. The field suggests field names and shows errors right away. The field selected in the tree has "Filter", "…and", "…or" and "Hide these" buttons. The "Examples" button offers ready-made filters.
- **Follow Stream**: a double click on a packet or the "TCP/UDP stream" button puts the whole conversation of a connection together in the right order, without repeats, marking missing bytes. Shown as text or hex, both sides or one.
- **Attack signs**: the button shows HTTP requests that look like an attempt to hack a site: SQL injection, leaving the site folder, running commands, script injection, Log4Shell, Shellshock, PHP code. You see who sent the request to whom, what exactly matched and what the server answered. Double encoding and inserted comments are removed first. Only unencrypted requests are checked, and the agent never sends such requests itself. A match does not mean the attack worked.
- **Files from traffic** (like "Export Objects" in Wireshark): the "Files" button shows everything sent without encryption over HTTP (downloads, submitted forms and files) and FTP: name, server, type, size. Download files one by one or all at once as a `.zip`. Gzip and deflate compression is removed, out-of-order packets are put back in place, and if some packets are missing from the capture the file is marked "damaged". The filter applies: connections where at least one packet matches it are used. Files cannot be taken from HTTPS, and "From agent memory" cuts large packets, so capture on this tab to get files. The page never opens the files: they can contain anything.
- **File analysis** (the job of Binwalk and Foremost): the "Analyze a file" button for a file from disk up to 100 MB, or "Analyze" in the "Files" list. It shows what the file really is, whatever its name says, its SHA-256, what is hidden inside and where (pictures, archives, documents, databases, Windows, Linux and macOS programs, parts of router firmware, private keys), the list of files in a ZIP, web addresses, and a chart of byte randomness: tall bars are compressed or encrypted data. Every part found can be downloaded. It warns when a program pretends to be a picture or a document, a file has a double extension, a document contains macros, or extra data is appended after the end of the file. This is not an antivirus: "no warnings" does not mean "safe". The file is analyzed on your computer, nothing in it is run, it is not sent to the internet or written to disk, and it stays in the agent's memory for 15 minutes at most.
- **Analysis**: the "Analysis" button looks at the packets visible with the current filter (a capture, an opened file or agent memory) and writes conclusions in plain words: port and address scans, one IP with several MACs, Telnet and FTP, a password in unencrypted HTTP, signs of attacks, connections without an answer, repeated TCP packets, DNS errors, too frequent broadcasts, malformed packets. Almost every conclusion has a "Show packets" button that sets a filter in the list. Below are statistics: volume, packets over time, protocols, services, the most active addresses and apps (if the capture shows apps). PacketPulse's own checks are marked separately and are not an alarm. These are hints: only TCP scans are looked for, and only fast ones (from 10 ports or 15 addresses within 10 seconds), and HTTPS contents are not visible.
- **Graph**: the "Graph" button draws the same packets as a picture: who started the conversation → protocol → port → with whom (the service, the site name from TLS, HTTP or DNS, the name of a device on your network, or the address). Apps can replace addresses on the left if the capture shows them. Line thickness is the volume, links from the conclusions are yellow and red. Click a node to keep only its links; below the picture is a table of links with a "Show" button. The picture holds up to 40 links: suspicious ones first, then the largest; search and the protocol and rating filters find the rest. Neither the analysis nor the graph sends anything to the network.
- **Statistics** (respecting the filter): protocol hierarchy, IP/TCP/UDP conversations, IP/TCP/UDP endpoints and a packets-over-time graph. Clicking a row sets a filter for that conversation or endpoint.
- **Files**: "Open file" reads `.pcap` and `.pcapng` (for example from Wireshark or tcpdump, up to 200 MB), "⤓ .pcapng" saves the packets visible with the current filter. "⤓ .pcap" does the same in the older format, but it holds packets from one kind of card only (Wi-Fi and VPN together do not fit): in that case keep one card with the filter `frame.interface_name == "en0"`. "From agent memory" shows packets the agent has already captured for the other tabs (the first 4096 bytes of each).
- **Long recording**: writes packets to disk for hours and days, like `tcpdump -C -W`, even when the page is closed. You set how much space to use (from 500 MB to 100 GB), how long to record and what to do when the space runs out: delete the oldest files of this recording or stop. You can save only the first 128 bytes of each packet. The cards and the capture filter come from the tab. The agent stops recording if less than 2 GB is left on the disk, and sends a notification if the recording ended by itself. Recording does not start again by itself after the agent restarts.
  The `.pcapng` files, up to 100 MB each, are next to the database, usually in `~/Library/Application Support/PacketPulse/captures`, only you can read them (mode 0600), and they are not deleted by themselves: open them on the tab, download or delete them in the same window. They hold packet contents, including private data.

Packets live only in the agent's memory: up to 300,000 packets or 256 MB. When space runs out, capture stops and the page offers to save the packets or clear the list. Linux and Windows have no live capture yet, but files open and are decoded.

The dissector is written for damaged and deliberately crafted packets and files (Wireshark fixes bugs like that in every release): every read checks bounds, every loop has a limit, compressed DNS names cannot loop, lengths in files are checked before memory is allocated, and regular expressions in filters run in linear time. If decoding still trips, the packet is marked "[malformed packet]" and the agent keeps running. The dissector, filters and file reading are covered by fuzz tests:

```bash
go test -fuzz=FuzzDissect ./internal/wire
go test -fuzz=FuzzReadCapture ./internal/wire
go test -fuzz=FuzzFilter ./internal/wire
go test -fuzz=FuzzObjects ./internal/wire
```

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

The agent can also serve the interface itself, without Docker: open the `http://127.0.0.1:9100/?token=…` link it prints in the Terminal at startup.

### API protection

- The agent and the UI answer only requests addressed to `localhost`, `host.docker.internal` or an IP address. A request with any other host name gets 403, so a website in your browser cannot read the data through DNS rebinding.
- API requests that the browser sent from another website get 403. The page forbids the browser to run foreign code and to embed the page in other sites (Content-Security-Policy).
- Under `sudo` the agent opens the database only if its folder belongs to you and no links were planted in place of the files. The check runs at start and is not full protection against programs running under your account. `make install-agent-sudo` is safer: there the database is in a folder only the administrator can write to.
- The agent's API requires a token. On the first run `make up`, `make agent` and `make agent-sudo` create it in the `.env` file (not in git), and Docker and the agent read it from there. To change the token, delete `.env` and restart both parts.
- On macOS the page on `localhost:8080` is open without a password to programs on the same computer. On Linux there is no such page: the agent opens only through a link with the token.

## Requirements

- macOS (tested on macOS 27, Apple Silicon). Linux has its own requirements and way to run, see [Linux](#linux)
- Go 1.26+
- Docker Desktop
- Xcode or the Command Line Tools, only for the Wi-Fi helper and the menu bar icon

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

**Step 1. Web interface in Docker.** This builds the image from the current code (about a minute the first time) and starts it in the background:

```bash
make up
```

You need `make up` the first time and after code changes. After that nothing has to be rebuilt: the container runs with `restart: unless-stopped`, so it comes back by itself when Docker Desktop starts, unless you stopped it by hand. If you did, start the already built image without rebuilding: `make start`.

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

### Starting the agent automatically

To avoid keeping a Terminal window open, stop the agent (`Ctrl+C`) and pick one option:

```bash
make install-agent
```

runs as your user, starts when you log in, needs no password; or

```bash
make install-agent-sudo
```

runs as root, starts when the Mac boots, sees packets and site names. It asks for the administrator password. With this option the program and the database are in `/Library/Application Support/PacketPulse`, which only root can write to.

If the agent crashes, it starts again by itself. To update it after code changes, run the same command again. `make agent-status` shows its state, `make uninstall-agent` removes autostart and keeps the history. Logs: `~/Library/Logs/PacketPulse.log` or `/Library/Logs/PacketPulse.log`. macOS may ask to give `packetpulse` access to the local network: allow it, otherwise it will not see any devices. launchd does not start the Wi-Fi helper: add `bin/PacketPulseWiFi.app` to Login Items if you need network names.

### Menu bar icon

To do without the Terminal every day, run this once:

```bash
make menu
```

It builds a small app, asks for the administrator password, installs the app in `/Library/Application Support/PacketPulse` and starts it. Only root can write to that folder: the icon asks for the password, so another program must not be able to replace it. A shortcut appears in the Applications folder in your home folder. An icon appears in the menu bar: bright when the agent is running, dimmed when it is stopped. The menu has:

- **Open PacketPulse**: opens the page. If the container is stopped, it is started first, and so is Docker Desktop if needed.
- **Start, Stop, Restart agent.** If autostart is not installed yet, "Start agent…" offers to install it: with packets (`make install-agent-sudo`) or without (`make install-agent`). You do this once, in a Terminal window. After that the Terminal is not needed. For the agent with packets, macOS asks for the administrator password in its own window each time; the app never sees the password.
- **Update PacketPulse…**: opens a Terminal window with `make update`.
- The menu language and quitting. The agent keeps running after you quit the icon.

An agent stopped from the menu starts again after the Mac restarts (the one without packets, the next time you log in), because autostart stays installed. "Stop" also works on an agent started with `make agent` or `make agent-sudo`, but such an agent cannot be restarted from the menu: it lives in its Terminal window.

To show the icon when you log in, open **System Settings → General → Login Items**, click "+", press Cmd+Shift+G, paste `/Library/Application Support/PacketPulse` and choose `PacketPulse`. If you move the project folder, run `make menu` again. To remove the icon: `make uninstall-menu`.

The same actions exist in the Terminal: `make agent-start`, `make agent-stop`, `make agent-restart`.

### Updating

After merging a pull request, or when there is a new version:

```bash
make update
```

It switches to the `main` branch, downloads the changes, builds the agent, rebuilds the page in Docker and restarts the agent the way it was running. An agent with autostart is updated in place. An agent from a Terminal window is stopped and started again in the window where `make update` runs: do not close it. The Wi-Fi helper and the menu bar icon are rebuilt only if their code has changed. If the agent runs as administrator or the icon is updated, you need to enter the password.

You can run it as many times as you like. If the folder has uncommitted changes or Docker is not running, it changes nothing and tells you what to do. If the build fails, the old agent keeps running.

### Docker commands

| Command | What it does | When you need it |
|---|---|---|
| `make up` | builds the image from the code and starts the container | the first time and after code changes |
| `make start` | starts the already built image, no rebuild | after `make stop`, `make down` or stopping it in Docker Desktop |
| `make stop` | stops the container without removing it | to turn the page off for a while |
| `make restart` | restarts the container | if the page hangs |
| `make down` | stops and removes the container, the image stays | for a full cleanup |
| `make logs` | shows the container log | when something fails |
| `make link` | prints the link to the page of the agent itself (the only way in on Linux) | when you need the link |
| `make status` | shows whether the container and the agent are running | to check |

A container you stopped by hand (`make stop` or the "Stop" button in Docker Desktop) does not start by itself: run `make start`. If Docker Desktop should start when you log in, turn on **Settings → General → Start Docker Desktop when you sign in** in Docker Desktop.

Docker only serves the page; the agent on the Mac collects the network data (step 2). You need both parts. `make agent-sudo` builds the agent from the code each time (this is fast) and runs while the Terminal is open. To avoid starting it every time, set up autostart (see above).

### How to stop

1. In the Terminal window with the agent, press `Ctrl+C` (or choose "Stop agent" in the menu bar; `make uninstall-agent` removes autostart completely).
2. Stop the web interface:

   ```bash
   make stop
   ```

### Troubleshooting

- **The page does not open:** Docker Desktop is not running or the container is stopped. Run `make start` (`make up` the first time). Check: `make status` or `docker ps` should list the `packetpulse` container.
- **The page says "no connection to the agent":** the agent is not running (step 2). Check: `curl http://127.0.0.1:9100/healthz` should answer `ok`.
- **"address already in use":** the agent is already running in another window. Stop it there (`Ctrl+C`) or run `pkill -f "packetpulse -mode=agent"` (if the agent runs with sudo, `sudo pkill -f "packetpulse -mode=agent"`).
- **Wi-Fi network names are hidden:** the Wi-Fi helper is not running or has no Location access. The Wi-Fi tab explains what to do.
- **Without Docker:** the agent can serve the page itself, open the link with the token that it prints at startup.
- **"the token did not match":** the two parts were started with different tokens. Run `make up` and restart the agent. If you opened the page of the agent itself (port 9100, always so on Linux), open it through the link from `make link`.

## Linux

The first version for Linux: the core features work, the rest is macOS only for now. It was tested in a Linux virtual machine (Docker Desktop, ARM) and has not been run on a regular Linux computer yet.

You need Linux with kernel 4.2 or newer, `make`, and the regular Docker Engine with the Compose plugin. Docker Desktop and rootless Docker will not do: the computer's own network and programs are not visible from them. Go is not needed.

```bash
make up
```

The command prints a link like `http://localhost:9100/?token=…`; open it in the browser. The link works as a password: the agent sees the apps of every user of the computer, so it gives no data without it. The browser stays signed in until you close it; to see the link again, run `make link`. The agent serves the page itself and runs in one container (`docker-compose.linux.yml`); there is no need for `make agent-sudo`. It starts together with Docker. The other commands are the same: `make start`, `make stop`, `make logs`, `make status`, `make down`. To update: `git pull`, then `make up`. The history is kept in the Docker volume `packetpulse_data`; `make down` does not delete it.

**What works**: network cards, their speed and description; TCP traffic per app, app connections, history and the log; the app card (file, SHA-256, who started it); the network map with device discovery, the router, port and vulnerability checks; connection quality and the speed test; analysis of connections; notifications in the bell and on the phone; opening `.pcap` files.

**What is missing for now**:

- UDP traffic per app: the kernel does not count UDP bytes per socket. QUIC (HTTP/3) in the browser, calls and DNS show up only in the network card counters. For the same reason the agent does not notice calls over UDP;
- per-app traffic of containers with their own network: it is visible on the `docker0`, `br-…` and `veth…` cards;
- packet capture: the Packets tab only opens files, and technical server names are shown instead of site names;
- the Wi-Fi and Firewall tabs, Internet Sharing, watching another device's traffic, program autostart, the camera and microphone;
- the route to the internet (traceroute) and the DHCP server address;
- system pop-up notifications, the menu bar icon and `make update`;
- some texts on the page say "Mac" instead of "computer".

**What rights the agent has.** The agent's container sees the computer's network and processes (`network_mode: host`, `pid: host`) and runs as root with three capabilities: `SYS_PTRACE` and `DAC_READ_SEARCH`, to find out which app a connection belongs to, and `NET_RAW` for ping. The AppArmor profile is off for it, because the standard one forbids looking at other processes. With these rights the agent can read the data of any program on the computer, so build the image only from code you trust. The computer's disks are not mounted into the container, and the agent and the page listen only on `127.0.0.1`.

Without Docker you can run the agent with `make agent` (needs Go). As a regular user it sees only your own programs and shows the rest as "Unknown app"; with `make agent-sudo` it sees all of them. The database is then in the project's `data/` folder.

## Settings

| Flag | Environment variable | Default | What it does |
|---|---|---|---|
| `-mode` | `PP_MODE` | `agent` | `agent` or `ui` |
| `-listen` | `PP_LISTEN` | agent: `127.0.0.1:9100`, ui: `:8080` | HTTP server address |
| `-agent` | `PP_AGENT_URL` | `http://host.docker.internal:9100` | where the UI finds the agent |
| `-env-file` | `PP_TOKEN` | | file with `PP_TOKEN`, the secret shared by the agent and the UI (without the flag the variable is used) |
| `-db` | `PP_DB` | `~/Library/Application Support/PacketPulse/packetpulse.db`, on Linux `data/packetpulse.db` | history file |
| `-lan-scan` | | `true` | look for new devices in the background every 5 minutes and allow automatic port and vulnerability checks (only on networks of /24 or smaller) |
| `-interval` | | `2s` | how often the agent measures |

## API

Direct requests to the agent need the header `Authorization: Bearer <PP_TOKEN>`.

- `GET /api/snapshot`: the latest measurement, `interfaces[]`, `processes[]` and `network` (main interface and gateway).
- `GET /api/wifi`: Wi-Fi details.
- `GET /api/wifi/router`: the router model, firmware and known vulnerabilities.
- `POST /api/wifi/trust` `{ssid, bssid}`: mark an access point as yours.
- `GET /api/media`: the camera and microphone (on, since when, apps, devices) and the audio/video streams over the network.
- `GET /api/history?range=hour|day|week`: traffic over time and apps by volume.
- `GET /api/journal?q=chrome&before=123`: connection log, newest first. Filters: `proto=tcp|udp`, `scope=internet|lan`, `range=hour|day|week`, `open=1`, `min=` (bytes). They also work in `journal.csv`.
- `GET /api/events`, `POST /api/events/read`: notifications, mark them as read.
- `POST /api/events/done` with JSON `{"ids":[123]}`: these events are dealt with, do not show them on the home screen, at most 200 at a time.
- `GET /api/phone`, `POST /api/phone`: the phone notification settings. Tokens are never returned. `POST /api/phone/test` with JSON `{"channel":"telegram"}`: send a test message. `POST /api/phone/chats`: who wrote to the Telegram bot.
- `GET /api/events/log?days=7&after=123`: the event log for 1–31 days, newest first, at most 5000. `after=`: only newer than this record.
- `GET /api/events/item?id=123`: details of one event: the app, device, ports and connections from the log.
- `POST /api/lan/mark` with JSON `{"mac":"…","mark":"trusted"}`: a device mark, `trusted`, `blocked` or empty. `POST /api/lan/mark/online` with JSON `{}`: trust everyone online now without a mark.
- `GET /api/notify`, `POST /api/notify` with JSON `{"mode":"unknown"}`: what macOS notifications pop up about, `all` or `unknown`.
- `GET /api/speed`: speed test progress, earlier tests and the schedule. `POST /api/speed/run` with JSON `{}`: start a test. `POST /api/speed` with JSON `{"every":12}`: the schedule, 0, 6, 12 or 24 hours.
- `GET /api/digest`, `POST /api/digest` with JSON `{"on":true,"time":"20:00"}`: the daily digest setting and the list of earlier ones. `GET /api/digest/show?id=`: one digest, without `id` for the last 24 hours.
- `GET /api/share`: whether the Mac shares the internet, through which card and who is connected.
- `GET /api/password/range?prefix=5BAA6`: endings of the SHA-1 of leaked passwords that start this way and how many times each was seen. Accepts only 5 characters.
- `POST /api/domain` with JSON `{"domain":"example.com","selector":""}`: domain summary (DNS, registration, certificates, mail protection).
- `GET /api/db`: where the database is, its size, tables, columns and indexes.
- `GET /api/db/clean?tables=conns,traffic&days=7`: how many records and how much space a cleanup would remove (deletes nothing). `days=0`: all records.
- `POST /api/db/clean` with JSON `{"tables":["conns"],"days":7,"vacuum":true,"confirm":true}`: delete the records and, with `vacuum`, compact the file. Without `"confirm":true` the request is refused.
- `POST /api/db/vacuum` with JSON `{}`: compact the file without deleting anything.
- `GET /api/quality?range=hour|day|week`: latency and loss to the router and the internet, and the verdict.
- `GET /api/export/history.csv?range=…`, `GET /api/export/journal.csv?q=…`: CSV tables.
- `GET /api/export/packets?proto=…&laddr=…&lport=…&raddr=…&rport=…`: pcap of one connection; without parameters, a pcapng with all packets.
- `POST /api/lan/name` with JSON `{"mac":"…","name":"…"}`: custom device name.
- `POST /api/lan/type` with JSON `{"mac":"…","type":"…"}`: manual device type (empty clears it).
- `POST /api/lan/model` with JSON `{"mac":"…","model":"…"}`: set the device model by hand (empty resets it).
- `GET /api/lan/check?ip=…`: the device's ports, vulnerabilities and audit, and the progress of a check.
- `POST /api/lan/check` with JSON `{"ip":"…","what":"ports|full|vulns|audit|stop"}`: check well-known ports, all ports, vulnerabilities or settings, or stop the check.
- `GET /api/lan/fixes`: what to fix first, based on the latest checks of all devices.
- `POST /api/lan/autocheck` with JSON `{"on":true}`: automatic checks on the current network.
- `GET /api/connections?pid=123,456`: connections of the selected processes.
- `GET /api/process?pid=123,456`: what these apps are: path, signature, who started them.
- `GET /api/autostart`: what macOS starts on its own.
- `GET /api/ipinfo?ip=1.2.3.4`: who owns an address.
- `GET /api/lan`, `/api/router`, `/api/isp`, `/api/firewall`: network devices, router, ISP, firewall.
- `GET /api/lan/packets?ip=192.168.1.5`: recent packets between the Mac and a device (without `ip`: the whole network feed; needs `sudo`).
- `POST /api/lan/scan`: search the subnet for devices right now.
- `GET /api/iface?name=en0`: what a network card is and who uses it.
- Packets tab: `GET /api/wire/status`, `GET /api/wire/ifaces`, `GET /api/wire/fields` (fields for the filter), `GET /api/wire/bpf?expr=` and `GET /api/wire/filter?expr=` (check filters), `GET /api/wire/list?filter=&from=&count=` (list rows, `from=-1`: the last ones), `GET /api/wire/packet?no=` (tree and bytes), `GET /api/wire/follow?no=`, `GET /api/wire/stats?kind=protocols|conv-ip|conv-tcp|conv-udp|end-ip|end-tcp|end-udp|io&filter=`, `GET /api/wire/save?filter=` (pcapng, or classic pcap with `format=pcap`), `GET /api/wire/attacks?filter=` (attack signs), `GET /api/wire/review?filter=` (conclusions, statistics and links for the graph), `GET /api/wire/objects?filter=` (files from traffic), `GET /api/wire/object?id=` (one file), `GET /api/wire/objects.zip?filter=` (all at once). File analysis: `POST /api/file/analyze?name=` with the file as the body and `Content-Type: application/octet-stream`, or `?object=ID` for a file from traffic, `GET /api/file/part?id=&off=` (download a part that was found). Actions: `POST /api/wire/start` with JSON `{"ifaces":["en0"],"filter":"port 53","promisc":false,"pktap":true}`, `POST /api/wire/stop`, `POST /api/wire/clear`, `POST /api/wire/memory` with JSON `{}`, `POST /api/wire/open?name=file.pcapng` with the file as the body and `Content-Type: application/octet-stream`.
- Long recording: `GET /api/record` (state and files), `GET /api/record/file?name=` (download), `POST /api/record/start` with JSON `{"ifaces":["en0"],"filter":"","pktap":true,"limitMB":2048,"hours":0,"ring":true,"headers":false}`, `POST /api/record/stop`, `POST /api/record/delete` and `POST /api/record/open` with JSON `{"name":"rec-….pcapng"}`.
- `GET /api/packets?proto=tcp4&laddr=…&lport=…&raddr=…&rport=…&dir=in|out`: captured packets of a connection.

The agent writes its texts in Russian; in English mode the page translates them with the dictionary in `web/i18n-en.js`.

## Project layout

```
cmd/packetpulse/        entry point, agent and ui modes
internal/collector/     data collection
  interfaces.go         network cards (shared code for all OSes)
  processes_darwin.go   per-process traffic on macOS (nettop)
  wificheck.go          assessment of your Wi-Fi network and the search for evil twins
  wifirouter.go         the router on the Wi-Fi tab: model, firmware, vulnerabilities
  wifi_darwin.go        Wi-Fi on macOS (system_profiler, ipconfig, networksetup)
  wifihelper_darwin.go  Wi-Fi network names from the helper
  procinfo*.go          app card: path, signature, who started it
  eventinfo.go          event details: the app, MAC, a PacketPulse copy
  samecode_darwin.go    whether it is the same code as the agent (kernel code signature)
  autostart.go          autostart: launchd and cron entries
  conns_darwin.go       a process's connections on macOS (nettop -p)
  extras.go             Wi-Fi cache, connection speeds, reverse DNS
  ipinfo.go             IP owner: RDAP, ASN (Team Cymru), DNS
  pwned.go              database of leaked passwords (Have I Been Pwned)
  domain.go             checking your own domain (DNS, certificates, mail)
  lan*.go               network devices (ARP), router, ISP, traceroute
  lanstore.go           device memory, subnet sweep, neighbors' packets
  devcheck.go           device checks: by button and automatic
  portdiff.go           comparing checks: which ports opened and closed
  audit.go              settings audit: web, TLS, forgotten files
  auditproto.go         SSH and SMB audit
  fixes.go              the "What to fix first" list
  portscan.go, ports.go port probing and the port reference
  udpscan.go            asking well-known UDP services
  devabout.go           what the device says about itself: model, firmware, versions
  camdetect.go          marking network cameras: ports, ONVIF, UPnP, web page, MAC
  vulns.go              app recognition and NVD lookups
  ifacedetail*.go       what each network card is and who uses it
  firewall_darwin.go    macOS firewall, pf and listening ports
  capture_darwin.go     packet capture and decoding (libpcap)
  export_darwin.go      raw packets in memory and writing .pcap
  quality.go            pings to the router and the internet, the verdict
  names.go              custom device names
  share*.go             Internet Sharing on the Mac: the card and connected devices
  monitor.go            background work: writing history and events
  media.go              calls and streams over the network, camera and microphone events
  sensors_darwin.go     camera and microphone on macOS (CoreMediaIO, CoreAudio)
  sampler.go            per-minute traffic and the log, from connection samples
  alerts.go             notification rules
  beacon.go             beacons, password guessing against the Mac, notifications about HTTP attacks
  sites_darwin.go       site names from TLS (SNI) and DNS
  processes_linux.go    per-process TCP traffic on Linux (/proc and kernel counters)
  sockdiag_linux.go     connections and their counters from the Linux kernel (netlink)
  net_linux.go          cards, the route and network neighbors on Linux
  *_other.go            stubs: what Linux or Windows does not have yet
internal/brand/         service name from a site name or an address owner
internal/wire/          Packets tab: protocol decoding, filters, streams, statistics, .pcap/.pcapng
internal/carve/         file analysis: format signatures, embedded files, entropy
  dissect*.go           protocol dissectors (field tree and the bytes of every field)
  filter.go, fields.go  Wireshark-syntax display filter and the field list
  session.go            packets in memory, stream numbers, filter cache
  follow.go, stats.go   Follow Stream and statistics
  review.go             conclusions, statistics and links for the Analysis and Graph windows
  pcapfile.go           reading .pcap/.pcapng and writing .pcapng
  live_darwin.go        live capture (libpcap, BPF, PKTAP)
  record*.go            long recording to disk
  *_test.go             tests, fuzz tests and the English translation check
internal/phone/         phone notifications: Telegram, Slack, WhatsApp
internal/store/         SQLite database
  file*.go              the database file: permissions and protection from planted links
  admin.go              database size, structure and cleanup (Database management window)
internal/server/        HTTP: API, proxy, serving the page, host and token checks (guard.go)
  digest.go             daily digest
  eventitem.go          details of one event
  phone.go              phone notification settings
  rules.go              event log, device marks, notification rules, speed test
web/                    pages (main and app window), embedded into the binary
  home.js               home screen: is everything fine and what to do
  phone.js              phone notification settings
  scheme.js             network map, speed chart, most active apps
  route.js              full map: route nodes to the internet by network
  search.js             quick search and keys
  password.js           checking your own password
  wifi-report.js        Wi-Fi security score, network password and report
  domain.js             checking your own domain
  graph.js              relationship graph (a window on the Analysis tab)
  app-traffic.js        app window on the History tab: packets, analysis, graph
  lan-analyze.js        "Packet analysis" window of a device: conclusions, graph, statistics
  db.js                 gear menu and the Database management window
  settings.js           Settings window: language, theme, notifications, digest, speed test
  rules.js              notification and speed test settings
  digest.js             daily digest: the setting and the window
  theme.js              light and dark theme
  lan.js                live device list, packet feed, device window
  check.js              device ports, vulnerabilities and audit
  fixes.js              the "What to fix first" window
  autostart.js          the Autostart window
  history.js            history, log, notifications
  events.js             event log and report
  eventinfo.js          the "Event details" window
  media.js              camera, microphone and calls
  quality.js            connection quality
  speed.js              speed test
  wire.js               Packets tab
  share.js              the "Phone through the Mac" helper (a window on the Packets tab)
  attacks.js            attack signs in HTTP (a window on the Packets tab)
  review.js             packet analysis and graph (a window on the Packets tab)
  record.js             long recording (a window on the Packets tab)
  objects.js            files from traffic (a window on the Packets tab)
  file.js               file analysis (a window on the Packets tab)
  i18n.js, i18n-en.js   language switch and the English dictionary
test/                   tests of the page's calculations (node --test)
scripts/agent-service.sh  autostart through launchd, starting and stopping the agent
scripts/update.sh       make update: updates the code, the page and the agent
scripts/menu-install.sh  installs the menu bar icon
scripts/page-start.sh   starts the page container from the menu
.github/workflows/ci.yml  automatic checks on GitHub
helper/wifi/            PacketPulse Wi-Fi helper (Swift): Wi-Fi network names
helper/menu/            menu bar icon (Swift)
```

## Automatic checks on GitHub

After every push to any branch GitHub Actions checks the code. The result is on the **Actions** tab and in the pull request:

- **Linux**: formatting, `go vet`, tests with the race detector, builds for Linux and Windows, JavaScript syntax;
- **macOS**: `go vet`, tests including the macOS code, the agent build, a check of the Wi-Fi helper and the menu bar icon;
- **Docker**: builds the image, starts the container and checks that the page opens.

Live packet capture and the look of the page cannot be checked this way; that is done on a Mac.

## Limitations of the first version

- `nettop` counts TCP and UDP traffic per process. Traffic not tied to a process (for example, ICMP) is not shown in the app table, but it is counted on the network cards.
- Only processes that had some traffic are shown.
- On Linux only TCP is counted per app, see [Linux](#linux). On Windows per-app traffic is not collected yet.

## Plans: Linux and Windows

- **Linux, next step**: packet capture (AF_PACKET). It will bring per-app UDP traffic, site names, the Packets tab and device names from DHCP. Then Wi-Fi (nl80211), open ports and the firewall (nftables), program autostart (systemd), and the camera and microphone: the `readSensors` function (see `sensors_other.go`) using the open `/dev/video*` files and `/proc/asound/*/pcm*c/sub*/status`.
- **Windows**: the agent runs on the host, data via `GetExtendedTcpTable` and ETW: the `readProcessCounters` and `readAllConnections` functions. Camera and microphone: the `CapabilityAccessManager\ConsentStore` registry key.

## What goes out to the internet

Everything is computed locally, except:

- connection quality: one ping to `1.1.1.1` every 3 seconds;
- the connectivity check: every 10 seconds the agent opens and immediately closes a connection to `1.1.1.1:443` and `8.8.8.8:443`, with no data;
- the speed test: `speed.cloudflare.com`, only on the "Measure speed" button or on a schedule if you turned it on. Empty data goes both ways, up to 350 MB per test. Cloudflare sees your public IP, as any site does;
- phone notifications, only if you turned them on: `api.telegram.org`, `hooks.slack.com` or `graph.facebook.com` (WhatsApp). They receive the text of the notification;
- the public IP: `api.ipify.org` and `api64.ipify.org`, while the map is open, at most once every 2 minutes. Along with it the agent looks up the ISP (`rdap.org` and the Team Cymru DNS service) and the route (traceroute to `1.1.1.1`);
- the owner of any other IP address: `rdap.org` and the Team Cymru DNS service, only when you click an address;
- server names: reverse DNS queries to your DNS server;
- the device manufacturer by MAC: `api.macvendors.com`, which receives only the first 3–4 bytes of the MAC (the vendor code), at most one request per second;
- device vulnerabilities: `services.nvd.nist.gov`, on the button and during the daily automatic check. It receives only the app name and version (for example, OpenSSH 8.4) or the device model, brand or firmware code, with no addresses, names or serial numbers. Answers are kept for a day.
- password leaks: `api.pwnedpasswords.com` (Have I Been Pwned), only on the "Check the leak database" button. It receives the first 5 characters of the password's SHA-1, never the password or the whole hash.
- the domain check, only on the "Check domain" button: queries to your DNS server, `rdap.org` and the registry of that zone (registration), `api.certspotter.com` (certificate log), the Team Cymru DNS service (whose network the site addresses are in) and a connection to the site itself on port 443 to read the certificate. Only the domain name and its addresses leave your Mac.
