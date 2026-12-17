//go:build !darwin

package collector

// На Linux и Windows камера и микрофон пока не проверяются. Чтобы добавить ОС,
// достаточно вернуть sensorReading: на Linux это открытые /dev/video* и
// /proc/asound/*/pcm*c/sub*/status, на Windows раздел реестра
// CapabilityAccessManager\ConsentStore (webcam, microphone).
const sensorsSupported = false

func readSensors() sensorReading { return sensorReading{} }
