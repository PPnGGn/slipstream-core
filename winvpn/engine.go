package winvpn

import (
	slipcore "slipstream-core/core"
)

// CoreEngine is the real Engine: the core of this module, in this process.
type CoreEngine struct{}

func (CoreEngine) StartProxy(configJson, assetDir string) (string, error) {
	return slipcore.StartProxy(configJson, assetDir)
}

func (CoreEngine) Stop() error { return slipcore.Stop() }

func (CoreEngine) QueryTraffic() (int64, int64) { return slipcore.QueryTraffic() }

// MemoryBytes is what the Go runtime of the core holds from the system.
func (CoreEngine) MemoryBytes() int64 { return slipcore.ReadMemorySnapshot().RetainedBytes }

func (CoreEngine) MeasureDelay(configJson, assetDir, url string, timeoutMs int) (int64, error) {
	return slipcore.MeasureDelay(configJson, assetDir, url, timeoutMs)
}

func (CoreEngine) XrayVersion() string { return slipcore.XrayVersion() }

func (CoreEngine) BuildCommit() string { return slipcore.BuildCommit() }
