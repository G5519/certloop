package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReloadAdvancesModTimeOnlyAfterSuccessfulParse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeConfigAt(t, path, `
checkHour: 3
checkTZ: Asia/Shanghai
renewDays: 15
verifyWait: 30
port: 8080
deployType: k3s
cacheDir: /tmp/certd-config-test
domains:
  - domain: example.com
    secretName: example-tls
    secretNamespace: default
discovery:
  mode: manual
`, time.Now().Add(-3*time.Minute))

	loader, err := NewLoader(path)
	if err != nil {
		t.Fatalf("NewLoader() error = %v", err)
	}
	originalModTime := loader.modTime

	writeConfigAt(t, path, "checkHour: [", time.Now().Add(-2*time.Minute))
	changed, err := loader.HasChanged()
	if err != nil {
		t.Fatalf("HasChanged() before reload error = %v", err)
	}
	if !changed {
		t.Fatal("HasChanged() = false after config mtime advanced")
	}
	cfg, changed, err := loader.Reload()
	if err == nil {
		t.Fatal("Reload() error = nil, want parse error")
	}
	if changed {
		t.Fatal("Reload() changed = true after parse error")
	}
	if cfg == nil || cfg.CheckHour != 3 {
		t.Fatalf("Reload() cfg = %+v, want last valid config", cfg)
	}
	if !loader.modTime.Equal(originalModTime) {
		t.Fatalf("modTime advanced after parse failure: got %v want %v",
			loader.modTime, originalModTime)
	}

	writeConfigAt(t, path, `
checkHour: 5
checkTZ: Asia/Shanghai
renewDays: 15
verifyWait: 30
port: 8080
deployType: k3s
cacheDir: /tmp/certd-config-test
domains:
  - domain: example.com
    secretName: example-tls
    secretNamespace: default
discovery:
  mode: manual
`, time.Now().Add(-time.Minute))
	cfg, changed, err = loader.Reload()
	if err != nil {
		t.Fatalf("Reload() after valid update error = %v", err)
	}
	if !changed || cfg.CheckHour != 5 {
		t.Fatalf("Reload() changed=%v cfg=%+v, want updated checkHour 5", changed, cfg)
	}
	changed, err = loader.HasChanged()
	if err != nil {
		t.Fatalf("HasChanged() after successful reload error = %v", err)
	}
	if changed {
		t.Fatal("HasChanged() = true after successful reload")
	}
}

func writeConfigAt(t *testing.T, path, content string, modTime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.Chtimes(path, modTime, modTime); err != nil {
		t.Fatalf("set config mtime: %v", err)
	}
}
