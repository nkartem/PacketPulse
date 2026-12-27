// PacketPulse в строке меню: запустить, остановить и перезапустить агента,
// открыть страницу, обновить программу.
//
// Сам ничего с правами root не делает: команды выполняет agent-service.sh
// (копия лежит в Resources), пароль спрашивает системное окно macOS. Всё, что
// собирает код (установка, обновление), открывается в Терминале, где виден ход
// работы. Состояние узнаёт запросами /healthz к 127.0.0.1, без новых процессов.

import AppKit

let agentURL = URL(string: "http://127.0.0.1:9100/healthz")!
let pageHealthURL = URL(string: "http://127.0.0.1:8080/healthz")!
let pageURL = URL(string: "http://127.0.0.1:8080/")!

final class Menu: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let status = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    let menu = NSMenu()
    var state = State()
    let project = Bundle.main.object(forInfoDictionaryKey: "PPProject") as? String ?? ""
    let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 2
        c.connectionProxyDictionary = [:] // системный прокси к 127.0.0.1 не нужен
        return URLSession(configuration: c)
    }()

    var lang: Lang {
        get { UserDefaults.standard.string(forKey: "lang").flatMap(Lang.init) ?? defaultLang(Locale.preferredLanguages) }
        set { UserDefaults.standard.set(newValue.rawValue, forKey: "lang") }
    }
    var t: Text { Text(lang: lang) }

    func applicationDidFinishLaunching(_ n: Notification) {
        menu.delegate = self
        menu.autoenablesItems = false
        status.menu = menu
        redraw()
        refresh()
        let timer = Timer(timeInterval: 10, repeats: true) { _ in self.refresh() }
        timer.tolerance = 3
        RunLoop.main.add(timer, forMode: .common) // обновлять и при открытом меню
        startWiFiHelper()
    }

    func menuWillOpen(_ m: NSMenu) { refresh() }

    // MARK: Состояние

    func refresh() {
        let fm = FileManager.default
        let plist = "io.packetpulse.agent.plist"
        if fm.fileExists(atPath: "/Library/LaunchDaemons/" + plist) {
            state.install = .root
        } else if fm.fileExists(atPath: NSHomeDirectory() + "/Library/LaunchAgents/" + plist) {
            state.install = .user
        } else {
            state.install = .none
        }
        redraw()
        check(agentURL) { self.state.agentUp = $0 }
        check(pageHealthURL) { self.state.pageUp = $0 }
    }

    func check(_ url: URL, _ set: @escaping (Bool) -> Void) {
        session.dataTask(with: url) { _, r, _ in
            let ok = (r as? HTTPURLResponse)?.statusCode == 200
            DispatchQueue.main.async { set(ok); self.redraw() }
        }.resume()
    }

    func redraw() {
        let groups = menuGroups(state, t)
        let img = NSImage(systemSymbolName: "waveform.path.ecg", accessibilityDescription: "PacketPulse")
        img?.isTemplate = true
        status.button?.image = img
        status.button?.appearsDisabled = !state.agentUp
        status.button?.toolTip = "PacketPulse. " + groups[0].map(\.title).joined(separator: ". ")

        let flat = groups.map { $0.map(Optional.some) }.joined(separator: [nil]).map { $0 }
        // Открытое меню не пересобираем, а меняем на месте: иначе сбилось бы выделение.
        if menu.items.count != flat.count {
            menu.removeAllItems()
            for i in flat { menu.addItem(i == nil ? .separator() : NSMenuItem(title: "", action: nil, keyEquivalent: "")) }
        }
        for (view, item) in zip(menu.items, flat) {
            guard let item = item else { continue }
            view.title = item.title
            view.isEnabled = item.enabled
            view.target = self
            view.action = item.action == nil ? nil : #selector(clicked(_:))
            view.representedObject = item.action
        }
    }

    // MARK: Действия

    @objc func clicked(_ sender: NSMenuItem) {
        guard let action = sender.representedObject as? Action else { return }
        switch action {
        case .openPage: openPage()
        case .start where state.install == .none: install()
        case .start: run("agent-service.sh", ["start"], action) { _ in self.startWiFiHelper() }
        case .stop: run("agent-service.sh", ["stop"], action)
        case .restart: run("agent-service.sh", ["restart"], action)
        case .update: update()
        case .language: lang = lang == .ru ? .en : .ru; redraw()
        case .quit: NSApp.terminate(nil)
        }
    }

    func openPage() {
        run("page-start.sh", [], .openPage) { code in
            if code == 0 { NSWorkspace.shared.open(pageURL) }
            if code == 21, self.ask(self.t("Страница ещё не собрана", "The page is not built yet"),
                                    self.t("Собрать её сейчас? Откроется Терминал с командой make up, это займёт около минуты.",
                                           "Build it now? A Terminal window opens with make up, it takes about a minute."),
                                    [self.t("Собрать", "Build")]) == 0 { self.terminal("up") }
        }
    }

    func install() {
        let choice = ask(
            t("Агент ещё не установлен", "The agent is not installed yet"),
            t("Установка нужна один раз: дальше агент запускается сам и управляется отсюда, без Терминала.\n\n"
                + "С пакетами: видны отдельные пакеты и имена сайтов, агент работает с правами администратора, Терминал спросит пароль. "
                + "Без пакетов: пароль не нужен.\n\nИстория сохранится. Убрать автозапуск: make uninstall-agent.",
              "You do this once: after that the agent starts by itself and is controlled from here, without the Terminal.\n\n"
                + "With packets: individual packets and site names are visible, the agent runs as administrator, the Terminal asks for the password. "
                + "Without packets: no password needed.\n\nThe history is kept. To remove autostart: make uninstall-agent."),
            [t("С пакетами", "With packets"), t("Без пакетов", "Without packets")])
        if choice == 0 { terminal("install-agent-sudo") }
        if choice == 1 { terminal("install-agent") }
    }

    func update() {
        if ask(t("Обновить PacketPulse?", "Update PacketPulse?"),
               t("Откроется Терминал с командой make update: она скачает новую версию из ветки main, пересоберёт страницу и перезапустит агента.",
                 "A Terminal window opens with make update: it downloads the new version from the main branch, rebuilds the page and restarts the agent."),
               [t("Обновить", "Update")]) == 0 { terminal("update") }
    }

    /// Номер нажатой кнопки, nil — отмена.
    func ask(_ title: String, _ text: String, _ buttons: [String]) -> Int? {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        buttons.forEach { a.addButton(withTitle: $0) }
        a.addButton(withTitle: t("Отмена", "Cancel")).keyEquivalent = "\u{1b}"
        NSApp.activate(ignoringOtherApps: true)
        let n = a.runModal().rawValue - NSApplication.ModalResponse.alertFirstButtonReturn.rawValue
        return n < buttons.count ? n : nil
    }

    func fail(_ text: String) {
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = "PacketPulse"
        a.informativeText = text
        NSApp.activate(ignoringOtherApps: true)
        a.runModal()
    }

    /// Выполнить скрипт из Resources в фоне.
    func run(_ script: String, _ args: [String], _ action: Action, then: ((Int32) -> Void)? = nil) {
        guard !state.busy, let path = Bundle.main.path(forResource: script, ofType: nil) else { return }
        state.busy = true
        redraw()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/bash")
        p.arguments = [path] + args
        // Чистое окружение: через BASH_ENV или PATH другая программа вставила бы
        // свои команды в скрипт, который просит пароль администратора.
        p.environment = [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": NSHomeDirectory(),
            "USER": NSUserName(),
            "LANG": "en_US.UTF-8",
            "PP_GUI": "1",
            "PP_PROMPT": t("PacketPulse управляет агентом, который работает с правами администратора.",
                           "PacketPulse controls the agent, which runs as administrator."),
        ]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        p.terminationHandler = { p in DispatchQueue.main.async { self.finished(p.terminationStatus, action, then) } }
        do { try p.run() } catch { finished(1, action, then) }
    }

    func finished(_ code: Int32, _ action: Action, _ then: ((Int32) -> Void)?) {
        state.busy = false
        refresh()
        if code != 21, let text = failureText(code, action, t) { fail(text) }
        then?(code)
    }

    /// Открыть Терминал с командой make: видно ход сборки, пароль спрашивает sudo.
    func terminal(_ target: String) {
        let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/PacketPulse", isDirectory: true)
        let file = dir.appendingPathComponent("menu.command")
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            try terminalScript(project: project, target: target).write(to: file, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
        } catch { return fail(error.localizedDescription) }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        p.arguments = ["-a", "Terminal", file.path]
        try? p.run()
    }

    /// launchd не запускает помощника Wi-Fi, а make agent запускал. Если его не собирали, open просто ничего не сделает.
    func startWiFiHelper() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        p.arguments = ["-g", project + "/bin/PacketPulseWiFi.app"]
        p.standardError = FileHandle.nullDevice
        try? p.run()
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = Menu()
app.delegate = delegate
app.run()
