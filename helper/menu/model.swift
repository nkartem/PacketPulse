// Что показывает меню в каждом состоянии. Здесь нет AppKit, поэтому эту часть
// проверяют тесты (make test-menu).

import Foundation

/// Как установлен автозапуск агента (scripts/agent-service.sh).
enum Install { case none, user, root }

enum Action: Equatable { case openPage, start, stop, restart, update, language, quit }

struct State: Equatable {
    var install = Install.none
    var agentUp = false
    var pageUp = false
    var busy = false // команда ещё выполняется
}

struct Item: Equatable {
    let title: String
    let action: Action? // nil — строка состояния
    let enabled: Bool
}

enum Lang: String { case ru, en }

/// Русский текст — основной, английский рядом: так перевод нельзя забыть.
struct Text {
    let lang: Lang
    func callAsFunction(_ ru: String, _ en: String) -> String { lang == .ru ? ru : en }
}

func defaultLang(_ preferred: [String]) -> Lang {
    (preferred.first ?? "").hasPrefix("ru") ? .ru : .en
}

/// Группы пунктов, между ними разделители.
func menuGroups(_ s: State, _ t: Text) -> [[Item]] {
    let agent: String
    if s.busy {
        agent = t("Агент: подождите…", "Agent: please wait…")
    } else if s.agentUp {
        agent = s.install == .none ? t("Агент работает (в окне Терминала)", "Agent is running (in a Terminal window)")
            : t("Агент работает", "Agent is running")
    } else {
        agent = t("Агент остановлен", "Agent is stopped")
    }
    let page = s.pageUp ? t("Страница работает", "Page is running") : t("Страница остановлена", "Page is stopped")
    func item(_ title: String, _ a: Action, _ on: Bool = true) -> Item { Item(title: title, action: a, enabled: on && !s.busy) }
    return [
        [Item(title: agent, action: nil, enabled: false), Item(title: page, action: nil, enabled: false)],
        [item(t("Открыть PacketPulse", "Open PacketPulse"), .openPage)],
        [
            item(s.install == .none ? t("Запустить агента…", "Start agent…") : t("Запустить агента", "Start agent"), .start, !s.agentUp),
            item(t("Остановить агента", "Stop agent"), .stop, s.agentUp),
            // Агента из окна Терминала перезапустить нельзя: он живёт в том окне.
            item(t("Перезапустить агента", "Restart agent"), .restart, s.agentUp && s.install != .none),
        ],
        [item(t("Обновить PacketPulse…", "Update PacketPulse…"), .update)],
        [Item(title: t("Switch to English", "Переключить на русский"), action: .language, enabled: true),
         Item(title: t("Закрыть значок (агент продолжит работу)", "Quit this icon (the agent keeps running)"), action: .quit, enabled: true)],
    ]
}

/// Понятный текст по коду выхода скрипта, nil — показывать нечего.
func failureText(_ code: Int32, _ a: Action, _ t: Text) -> String? {
    switch code {
    case 0, 11: return nil // получилось или пользователь сам отменил ввод пароля
    case 20: return t("Docker не запустился. Откройте Docker Desktop и попробуйте ещё раз.",
                      "Docker did not start. Open Docker Desktop and try again.")
    default:
        if a == .openPage {
            return t("Страница не запустилась. Проверьте контейнер packetpulse в Docker Desktop.",
                     "The page did not start. Check the packetpulse container in Docker Desktop.")
        }
        return t("Не получилось. Журнал агента: ~/Library/Logs/PacketPulse.log или /Library/Logs/PacketPulse.log.",
                 "That did not work. Agent log: ~/Library/Logs/PacketPulse.log or /Library/Logs/PacketPulse.log.")
    }
}

/// Путь в одинарных кавычках для shell.
func shellQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

/// Файл .command: Терминал выполняет в нём одну команду make.
func terminalScript(project: String, target: String) -> String {
    "#!/bin/zsh\ncd \(shellQuote(project)) && exec make \(target)\n"
}
