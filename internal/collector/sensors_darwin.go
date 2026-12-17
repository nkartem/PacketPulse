//go:build darwin

package collector

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
)

// Камера и микрофон через CoreMediaIO и CoreAudio. Функции подгружаются через
// purego, без cgo: это только чтение свойств, разрешение на доступ к камере и
// микрофону для этого не нужно. Значения констант из заголовков macOS SDK
// (CMIOHardwareObject.h, CMIOHardwareDevice.h, AudioHardware.h).

const sensorsSupported = true

// fourCC превращает 'gone' в число, как это делает компилятор C.
func fourCC(s string) uint32 {
	return uint32(s[0])<<24 | uint32(s[1])<<16 | uint32(s[2])<<8 | uint32(s[3])
}

var (
	selDevices       = fourCC("dev#") // kAudioHardwarePropertyDevices, kCMIOHardwarePropertyDevices
	selRunningSomew  = fourCC("gone") // ...DevicePropertyDeviceIsRunningSomewhere
	selName          = fourCC("lnam") // kAudioObjectPropertyName, kCMIOObjectPropertyName
	selStreams       = fourCC("stm#") // kAudioDevicePropertyStreams
	selProcessList   = fourCC("prs#") // kAudioHardwarePropertyProcessObjectList (macOS 14.2+)
	selProcPID       = fourCC("ppid") // kAudioProcessPropertyPID
	selProcBundle    = fourCC("pbid") // kAudioProcessPropertyBundleID
	selProcRunningIn = fourCC("piri") // kAudioProcessPropertyIsRunningInput
	scopeGlobal      = fourCC("glob")
	scopeInput       = fourCC("inpt")
)

const (
	systemObject         = 1          // kAudioObjectSystemObject, kCMIOObjectSystemObject
	cfStringEncodingUTF8 = 0x08000100 // kCFStringEncodingUTF8
)

// propAddr это AudioObjectPropertyAddress и CMIOObjectPropertyAddress: три UInt32.
type propAddr struct{ selector, scope, element uint32 }

var macAV struct {
	once sync.Once
	err  error

	audioSize func(obj uint32, addr *propAddr, qSize uint32, q unsafe.Pointer, size *uint32) int32
	audioData func(obj uint32, addr *propAddr, qSize uint32, q unsafe.Pointer, size *uint32, data unsafe.Pointer) int32
	cmioSize  func(obj uint32, addr *propAddr, qSize uint32, q unsafe.Pointer, size *uint32) int32
	cmioData  func(obj uint32, addr *propAddr, qSize uint32, q unsafe.Pointer, size uint32, used *uint32, data unsafe.Pointer) int32
	cfString  func(s uintptr, buf unsafe.Pointer, size int64, enc uint32) bool
	cfRelease func(s uintptr)
}

func loadMedia() error {
	macAV.once.Do(func() {
		open := func(path string) uintptr {
			if macAV.err != nil {
				return 0
			}
			h, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_GLOBAL)
			if err != nil {
				macAV.err = err
			}
			return h
		}
		ca := open("/System/Library/Frameworks/CoreAudio.framework/CoreAudio")
		cm := open("/System/Library/Frameworks/CoreMediaIO.framework/CoreMediaIO")
		cf := open("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
		if macAV.err != nil {
			return
		}
		purego.RegisterLibFunc(&macAV.audioSize, ca, "AudioObjectGetPropertyDataSize")
		purego.RegisterLibFunc(&macAV.audioData, ca, "AudioObjectGetPropertyData")
		purego.RegisterLibFunc(&macAV.cmioSize, cm, "CMIOObjectGetPropertyDataSize")
		purego.RegisterLibFunc(&macAV.cmioData, cm, "CMIOObjectGetPropertyData")
		purego.RegisterLibFunc(&macAV.cfString, cf, "CFStringGetCString")
		purego.RegisterLibFunc(&macAV.cfRelease, cf, "CFRelease")
	})
	return macAV.err
}

// ---------- CoreAudio ----------

func audioIDs(obj uint32, a propAddr) []uint32 {
	var size uint32
	if macAV.audioSize(obj, &a, 0, nil, &size) != 0 || size < 4 {
		return nil
	}
	ids := make([]uint32, size/4)
	if macAV.audioData(obj, &a, 0, nil, &size, unsafe.Pointer(&ids[0])) != 0 {
		return nil
	}
	return ids[:size/4]
}

func audioUint(obj uint32, sel uint32) (uint32, bool) {
	a := propAddr{sel, scopeGlobal, 0}
	var v uint32
	size := uint32(4)
	ok := macAV.audioData(obj, &a, 0, nil, &size, unsafe.Pointer(&v)) == 0
	return v, ok
}

func audioString(obj uint32, sel uint32) string {
	a := propAddr{sel, scopeGlobal, 0}
	var ref uintptr
	size := uint32(unsafe.Sizeof(ref))
	if macAV.audioData(obj, &a, 0, nil, &size, unsafe.Pointer(&ref)) != 0 || ref == 0 {
		return ""
	}
	return cfGo(ref)
}

// cfGo переводит CFStringRef в строку Go и освобождает его.
func cfGo(ref uintptr) string {
	defer macAV.cfRelease(ref)
	buf := make([]byte, 512)
	if !macAV.cfString(ref, unsafe.Pointer(&buf[0]), int64(len(buf)), cfStringEncodingUTF8) {
		return ""
	}
	if i := strings.IndexByte(string(buf), 0); i >= 0 {
		buf = buf[:i]
	}
	return string(buf)
}

// readMics: включённые устройства записи звука.
func readMics() (on bool, names []string) {
	for _, id := range audioIDs(systemObject, propAddr{selDevices, scopeGlobal, 0}) {
		// Только устройства со входом: у колонок тоже есть "running".
		if len(audioIDs(id, propAddr{selStreams, scopeInput, 0})) == 0 {
			continue
		}
		if v, ok := audioUint(id, selRunningSomew); ok && v != 0 {
			on = true
			if n := audioString(id, selName); n != "" {
				names = append(names, n)
			}
		}
	}
	return on, names
}

// readMicApps: процессы, которые сейчас пишут звук (macOS 14.2+).
func readMicApps(ctx context.Context) (apps []string, known bool) {
	procs := audioIDs(systemObject, propAddr{selProcessList, scopeGlobal, 0})
	if procs == nil {
		return nil, false
	}
	var paths map[int]string
	for _, p := range procs {
		if v, ok := audioUint(p, selProcRunningIn); !ok || v == 0 {
			continue
		}
		pid, _ := audioUint(p, selProcPID)
		bundle := audioString(p, selProcBundle)
		if paths == nil {
			paths = readProcessPaths(ctx)
		}
		apps = append(apps, micAppName(bundle, paths[int(pid)]))
	}
	return apps, true
}

// micAppName: имя приложения по пути, а если его нет, по bundle ID.
func micAppName(bundle, path string) string {
	if n := appName(path); n != "" {
		return n
	}
	if path != "" {
		return filepath.Base(path)
	}
	if n, ok := knownBundles[bundle]; ok {
		return n
	}
	if bundle != "" {
		return bundle
	}
	return "?"
}

var knownBundles = map[string]string{
	"us.zoom.xos": "zoom.us", "com.apple.FaceTime": "FaceTime", "com.microsoft.teams2": "Microsoft Teams",
	"com.microsoft.teams": "Microsoft Teams", "com.hnc.Discord": "Discord", "ru.keepcoder.Telegram": "Telegram",
	"com.tinyspeck.slackmacgap": "Slack", "com.google.Chrome": "Google Chrome", "com.apple.Safari": "Safari",
	"org.mozilla.firefox": "Firefox", "com.apple.QuickTimePlayerX": "QuickTime Player",
}

// ---------- CoreMediaIO ----------

func cmioIDs(obj uint32, a propAddr) []uint32 {
	var size, used uint32
	if macAV.cmioSize(obj, &a, 0, nil, &size) != 0 || size < 4 {
		return nil
	}
	ids := make([]uint32, size/4)
	if macAV.cmioData(obj, &a, 0, nil, size, &used, unsafe.Pointer(&ids[0])) != 0 {
		return nil
	}
	return ids[:used/4]
}

// readCameras: включённые камеры. Имени приложения CoreMediaIO не даёт.
func readCameras() (on bool, names []string) {
	for _, id := range cmioIDs(systemObject, propAddr{selDevices, scopeGlobal, 0}) {
		a := propAddr{selRunningSomew, scopeGlobal, 0}
		var v, used uint32
		if macAV.cmioData(id, &a, 0, nil, 4, &used, unsafe.Pointer(&v)) != 0 || v == 0 {
			continue
		}
		on = true
		var ref uintptr
		n := propAddr{selName, scopeGlobal, 0}
		if macAV.cmioData(id, &n, 0, nil, uint32(unsafe.Sizeof(ref)), &used, unsafe.Pointer(&ref)) == 0 && ref != 0 {
			if s := cfGo(ref); s != "" {
				names = append(names, s)
			}
		}
	}
	return on, names
}

func readSensors() sensorReading {
	if err := loadMedia(); err != nil {
		return sensorReading{Err: errors.New("не удалось загрузить CoreAudio/CoreMediaIO: " + err.Error())}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var r sensorReading
	r.CameraOn, r.CameraDevs = readCameras()
	r.MicOn, r.MicDevs = readMics()
	r.MicApps, r.MicAppsKnown = readMicApps(ctx)
	return r
}
