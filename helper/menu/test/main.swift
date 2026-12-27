// Тесты меню без XCTest: он есть только в полном Xcode. Запуск: make test-menu

import Foundation

var failed = 0
func check(_ ok: Bool, _ what: String, line: Int = #line) {
    if !ok { failed += 1; print("строка \(line): \(what)") }
}
let ru = Text(lang: .ru), en = Text(lang: .en)
func enabled(_ s: State) -> [Action] { menuGroups(s, ru).joined().filter(\.enabled).compactMap(\.action) }
func hasCyrillic(_ s: String) -> Bool { s.range(of: "\\p{Cyrillic}", options: .regularExpression) != nil }

let always: [Action] = [.language, .quit]
check(enabled(State()) == [.openPage, .start, .update] + always, "остановлен: можно запустить")
check(enabled(State(install: .root, agentUp: true)) == [.openPage, .stop, .restart, .update] + always, "работает: остановить и перезапустить")
check(enabled(State(install: .none, agentUp: true)) == [.openPage, .stop, .update] + always, "агента из Терминала не перезапустить")
check(enabled(State(install: .user, agentUp: true, busy: true)) == always, "пока идёт команда, вторую не начать")

for install in [Install.none, .user, .root] {
    for bits in 0..<8 {
        let s = State(install: install, agentUp: bits & 1 != 0, pageUp: bits & 2 != 0, busy: bits & 4 != 0)
        for i in menuGroups(s, en).joined() where i.action != .language { check(!hasCyrillic(i.title), "нет перевода: \(i.title)") }
        for i in menuGroups(s, ru).joined() where i.action != .language { check(hasCyrillic(i.title), "нет русского: \(i.title)") }
        check(menuGroups(s, en).map(\.count) == menuGroups(State(), ru).map(\.count), "число пунктов постоянно")
    }
}

check(failureText(0, .stop, en) == nil && failureText(11, .stop, en) == nil, "успех и отмена пароля без окна")
for code: Int32 in [1, 10, 20] {
    for a in [Action.start, .openPage] {
        check(failureText(code, a, ru) != nil, "ошибка \(code) показана")
        check(!hasCyrillic(failureText(code, a, en) ?? ""), "ошибка \(code) переведена")
    }
}
check(defaultLang(["ru-UA", "en-UA"]) == .ru && defaultLang(["en-US"]) == .en && defaultLang([]) == .en, "язык системы")
check(terminalScript(project: "/a b/it's $x", target: "update") == "#!/bin/zsh\ncd '/a b/it'\\''s $x' && exec make update\n", "кавычки в пути")

print(failed == 0 ? "меню: все тесты прошли" : "ошибок: \(failed)")
exit(failed == 0 ? 0 : 1)
