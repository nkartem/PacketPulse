# CLAUDE.md

Guidance for Claude Code sessions working in this repository.

## What this is

PacketPulse shows, in the browser, what is happening on the owner's home network: network cards, which apps send and receive packets, devices on the LAN, history, alerts. It runs on macOS; Linux has the core features (no packet capture yet), Windows has stubs only. User documentation is in `README.ru.md` (Russian) and `README.md` (English).

## Architecture

One Go binary (`cmd/packetpulse`) with two modes:

- **agent** (`-mode=agent`) runs on the Mac itself, `127.0.0.1:9100`. It collects data and owns the database. On macOS it cannot run in Docker: a container there sees neither the Mac's network cards nor its processes. On Linux it runs in Docker with the host network and PID namespace (`docker-compose.linux.yml`, chosen by the Makefile) and serves the page itself, behind the token link from `make link`. Do not add the ui container there: it attaches the token for anyone who can reach its port, and that agent sees the apps of every user.
- **ui** (`-mode=ui`) runs in Docker on macOS, `127.0.0.1:8080`. It serves the page and proxies `/api/*` to the agent.

Where things are:

- `internal/collector/`: data collection. macOS code is in `*_darwin.go`, Linux code is in `*_linux.go` (netlink and `/proc`, no external tools: the image is distroless), stubs are in `*_other.go` and `net_other.go`. It runs system tools (`nettop`, `arp`, `ping`…) and libpcap.
- `internal/store/`: SQLite (traffic, connections, devices, events, quality, device names). The database file lives on the host next to the agent, never in the container. `admin.go` backs the gear menu's Database management window; a new time-based table goes into its `kinds` list (cleanup and retention) and every table needs a title in `tableTitles`.
- `internal/phone/`: phone notifications (Telegram, Slack, WhatsApp). It sends only when the owner is away. Secrets stay in the settings table: never return them to the page and never put them into an error or a log.
- `internal/server/`: HTTP API, proxy, export. `guard.go` checks the Host header, the token and that the request does not come from another site, and sets the Content-Security-Policy: no inline scripts and no `on…=` attributes in the page.
- `internal/wire/`: the Packets tab (Wireshark-like): pure-Go dissector, display filter, sessions, Follow Stream, statistics, pcap/pcapng. It works on any OS; only `live_darwin.go` needs libpcap. Every read is bounds-checked and every loop has a limit; keep it that way and keep the fuzz tests passing. New dissector text needs EN entries too: `i18n_test.go` checks this.
- `internal/brand/`: service names (YouTube, Instagram…) from a site name or an address owner. A name found only by the owner is a guess and is shown paler.
- `internal/carve/`: analysis of one file (what it is, embedded files, entropy, warnings). The same rules as in `wire`: bounds, limits, fuzz test, EN entries for every text.
- `web/`: plain JavaScript and CSS, no framework and no build step, embedded into the binary by `embed.go`. `index.html` is the main page (sections and their tabs are in `SECTIONS` of `app.js`), `home.js` is the home screen, `process.html` is the window of one app.
- `helper/wifi/`: Swift helper that reads Wi-Fi names (needs Location access).
- `helper/menu/`: menu bar icon (Swift). `model.swift` holds the menu and its texts in both languages and is covered by `make test-menu`; `main.swift` runs copies of the scripts from the app's Resources. The app asks for the administrator password, so it is installed root-owned in `/Library/Application Support/PacketPulse` (`scripts/menu-install.sh`) and runs scripts with a clean environment; keep it that way.
- `scripts/agent-service.sh`: launchd autostart, start/stop/restart. Text passed to `as_root` runs as root: only constants there, never a file from the project folder.
- `scripts/update.sh`: `make update`.

## Commands

```bash
make up            # build and start the UI in Docker
make agent         # run the agent without administrator rights
make agent-sudo    # run the agent with packet capture (asks for the password)
make down          # stop the UI
make test          # go test ./...
make update        # switch to main, pull, rebuild, restart the agent
make menu          # build and install the menu bar icon
```

Before committing:

```bash
go vet ./... && GOOS=linux go vet ./... && go test -race ./...
for f in web/*.js; do node --check "$f"; done
make test-web      # node --test, calculations of the page
make test-menu     # texts and items of the menu bar icon (macOS)
```

- `.github/workflows/ci.yml` runs the same checks on Linux and macOS and builds the Docker image after every push.
- The page is embedded, so after a change in `web/` run `make up` again (and restart the agent if you open the page from port 9100).
- After a change in the collector, the store or the agent's API, restart the agent.
- Only the calculations of `web/lan-analyze.js`, `web/app-traffic.js`, `web/review.js` and `web/home.js` and the text of `web/eventinfo.js` have automated tests (`test/`). Check the page itself in the browser in Russian and English, in the light and dark themes, and at phone width.
- `make agent-sudo` and `make install-agent-sudo` need the owner's password: ask the owner to run them. Without `sudo` there are no packets, no site names and no pf rules, so say so when a change there was not checked live.

## Interface text: Russian first, English through the dictionary

- All interface text, including texts sent by the agent, is written in Russian in the source.
- In English mode `web/i18n.js` replaces text right on the page using `I18N_EN` in `web/i18n-en.js`. Every new or changed Russian string needs an entry there.
- Keys are pieces of text matched as whole words, longest first. Markup splits a text into separate pieces, and each piece needs its own key. The attributes `title`, `placeholder` and `aria-label` are translated too.
- Use `tr()` for strings that do not go through the page, such as `alert()`.
- To check, switch to EN, open every tab and look for leftover Cyrillic.

## Code conventions

- The agent runs all day: do not add tools that start every second. The `interface` column makes `nettop` four times heavier, so it is asked for once in 10 seconds.
- Code comments are in Russian, commit messages are in English.
- Keep dependencies few. The page loads nothing from the internet: no CDN, no web fonts.
- Colors come from the CSS variables at the top of `web/style.css`, which has a light and a dark set. Do not hard-code colors.
- Escape everything that comes from the network with `esc()` before putting it into HTML: device names, host names and SNI are controlled by other people. Update regularly refreshed blocks with `setHTML()`, so that focus and animations survive.

## Security and privacy

- Never commit `.env` (token), `data/`, databases or packet captures. The GitHub repository is public: no real IP or MAC addresses, network names or host names in code, tests, docs or commits.
- Keep the agent on `127.0.0.1` and keep the Host and token checks. Do not log the token.
- The database shows which sites the owner opened. Its file mode must stay 0600.
- The agent may run as root while the folder of the database belongs to the user. Open files there without following links (`internal/store/file_unix.go`, `readHelperFile`).
- If you add a request to the internet, list it in the last section of both READMEs.

## Git

- Work on a new branch from an up-to-date `main`. Do not commit to `main` directly.
- Ask the owner before pushing, opening a pull request or merging.
- Keep both READMEs in step: a change in behavior goes into `README.ru.md` and `README.md` in the same commit.
