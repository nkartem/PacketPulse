// PacketPulse Wi-Fi: маленький помощник агента.
//
// Начиная с macOS 14.4 имена Wi-Fi-сетей (SSID) и адреса точек (BSSID)
// видны только программам, которым разрешена геолокация. Агент работает
// в терминале и такого разрешения получить не может, поэтому имена берёт
// этот помощник: он просит доступ к геолокации, сканирует эфир через
// CoreWLAN и пишет результат в
//   ~/Library/Application Support/PacketPulse/wifi.json
// Агент читает файл и подставляет имена. Местоположение не используется.
//
// Сканирует, только пока агент о нём просит (обновляет файл wifi-request),
// не чаще раза в 10 секунд.

import AppKit
import CoreLocation
import CoreWLAN

let dir = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/PacketPulse", isDirectory: true)
let outURL = dir.appendingPathComponent("wifi.json")
let reqURL = dir.appendingPathComponent("wifi-request")

func authName(_ s: CLAuthorizationStatus) -> String {
    switch s {
    case .authorizedAlways, .authorized: return "authorized"
    case .denied: return "denied"
    case .restricted: return "restricted"
    case .notDetermined: return "notDetermined"
    @unknown default: return "unknown"
    }
}

func bandName(_ c: CWChannel?) -> String {
    guard let c = c else { return "" }
    switch c.channelBand {
    case .band2GHz: return "2GHz"
    case .band5GHz: return "5GHz"
    case .band6GHz: return "6GHz"
    default: return ""
    }
}

func widthName(_ c: CWChannel?) -> String {
    guard let c = c else { return "" }
    switch c.channelWidth {
    case .width20MHz: return "20MHz"
    case .width40MHz: return "40MHz"
    case .width80MHz: return "80MHz"
    case .width160MHz: return "160MHz"
    default: return ""
    }
}

func security(_ n: CWNetwork) -> String {
    let list: [(CWSecurity, String)] = [
        (.wpa3Enterprise, "WPA3 Enterprise"), (.wpa3Personal, "WPA3 Personal"), (.wpa3Transition, "WPA2/WPA3 Personal"),
        (.wpa2Enterprise, "WPA2 Enterprise"), (.wpa2Personal, "WPA2 Personal"), (.wpaEnterprise, "WPA Enterprise"),
        (.wpaPersonal, "WPA Personal"), (.OWE, "OWE"), (.dynamicWEP, "WEP"), (.WEP, "WEP"), (.none, "Open"),
    ]
    for (s, name) in list where n.supportsSecurity(s) { return name }
    return ""
}

final class Helper: NSObject, CLLocationManagerDelegate {
    let lm = CLLocationManager()
    var lastScan = Date.distantPast
    var scanning = false

    func start() {
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        lm.delegate = self
        lm.requestWhenInUseAuthorization()
        lm.startUpdatingLocation() // на некоторых версиях macOS без этого окно разрешения не появляется
        Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in self.tick() }
        tick(force: true)
    }

    func locationManagerDidChangeAuthorization(_ m: CLLocationManager) {
        lm.stopUpdatingLocation()
        tick(force: true)
    }
    func locationManager(_ m: CLLocationManager, didUpdateLocations l: [CLLocation]) { lm.stopUpdatingLocation() }
    func locationManager(_ m: CLLocationManager, didFailWithError e: Error) {}

    func tick(force: Bool = false) {
        if scanning { return }
        let asked = (try? reqURL.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
        let wanted = force || Date().timeIntervalSince(asked) < 60
        if !wanted || Date().timeIntervalSince(lastScan) < 10 { return }
        scanning = true
        lastScan = Date()
        let auth = authName(lm.authorizationStatus)
        DispatchQueue.global().async {
            self.scan(auth: auth)
            DispatchQueue.main.async { self.scanning = false }
        }
    }

    func scan(auth: String) {
        var out: [String: Any] = ["updatedAt": ISO8601DateFormatter().string(from: Date()), "auth": auth, "pid": getpid()]
        if let ifc = CWWiFiClient.shared().interface() {
            out["interface"] = ifc.interfaceName ?? ""
            out["ssid"] = ifc.ssid() ?? ""
            out["bssid"] = ifc.bssid() ?? ""
            var nets: [[String: Any]] = []
            do {
                for n in try ifc.scanForNetworks(withSSID: nil) {
                    var net: [String: Any] = [
                        "ssid": n.ssid ?? "", "bssid": n.bssid ?? "",
                        "rssi": n.rssiValue, "noise": n.noiseMeasurement,
                        "channel": n.wlanChannel?.channelNumber ?? 0,
                        "band": bandName(n.wlanChannel), "width": widthName(n.wlanChannel),
                        "security": security(n),
                    ]
                    // Сведения о защите (WPS, 802.11w) нужны только для своей сети.
                    if let ie = n.informationElementData, let name = n.ssid, !name.isEmpty, name == ifc.ssid() {
                        net["ie"] = ie.base64EncodedString()
                    }
                    nets.append(net)
                }
            } catch {
                out["error"] = error.localizedDescription
            }
            out["networks"] = nets
        } else {
            out["error"] = "no Wi-Fi interface"
        }
        if let data = try? JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted, .sortedKeys]) {
            try? data.write(to: outURL, options: .atomic)
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let helper = Helper()
helper.start()
app.run()
