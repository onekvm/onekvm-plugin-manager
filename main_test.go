package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDecodeManifest(t *testing.T) {
	data := []byte(fmt.Sprintf(`{
  "id":"smoke","version":"1.0.0","api_version":1,
  "architecture":%q,"entrypoint":"bin/smoke","permissions":[],
  "healthcheck":{"type":"exec","command":["bin/smoke","--health"],"timeout_seconds":5}
}`, runtimeArchitecture()))
	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if value.ID != "smoke" {
		t.Fatalf("unexpected manifest: %#v", value)
	}
	if _, err := decodeManifest(append(data, []byte(` {}`)...)); err == nil {
		t.Fatal("trailing JSON was accepted")
	}
}

func TestExtensionMemoryBudget(t *testing.T) {
	useTestManagerRoots(t)
	writeTestFile(t, machineProfile, `{"machine":"nanokvm","extension_memory_budget":"64M"}`)

	manifestWithBudget := func(id, budget string) []byte {
		var document map[string]any
		if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
			t.Fatal(err)
		}
		document["id"] = id
		document["memory_budget"] = budget
		data, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	vncData := manifestWithBudget("vnc", "48M")
	vnc, err := decodeManifest(vncData)
	if err != nil || vnc.MemoryBudget != "48M" {
		t.Fatalf("memory budget manifest = %#v, %v", vnc, err)
	}
	installTestExtension(t, "vnc", "1.0.0", vncData)
	if err := writeState("vnc", pluginState{Enabled: true, ActiveVersion: "1.0.0"}); err != nil {
		t.Fatal(err)
	}

	rtspData := manifestWithBudget("rtsp", "24M")
	rtsp, err := decodeManifest(rtspData)
	if err != nil {
		t.Fatal(err)
	}
	installTestExtension(t, "rtsp", "1.0.0", rtspData)
	status, err := currentMemoryBudgetStatus()
	if err != nil || status.TotalBytes != 64<<20 || status.UsedBytes != 48<<20 {
		t.Fatalf("memory budget status = %#v, %v", status, err)
	}
	if err := validateExtensionMemoryBudget("rtsp", rtsp); err == nil ||
		!strings.Contains(err.Error(), "required=25165824 available=16777216 used=50331648 total=67108864") {
		t.Fatalf("insufficient budget error = %v", err)
	}
	if err := writeState("rtsp", pluginState{Enabled: false, ActiveVersion: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	if err := newManager().enableUnlocked("rtsp"); err == nil {
		t.Fatal("extension was enabled despite insufficient memory budget")
	}
	rtspState, err := readState("rtsp")
	if err != nil || rtspState.Enabled {
		t.Fatalf("failed enable changed desired state: %#v, %v", rtspState, err)
	}

	if err := writeState("vnc", pluginState{Enabled: false, ActiveVersion: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	if err := validateExtensionMemoryBudget("rtsp", rtsp); err != nil {
		t.Fatalf("disabled extension was counted in used budget: %v", err)
	}
}

func TestExtensionMemoryBudgetDefaultsToHalfSystemMemory(t *testing.T) {
	useTestManagerRoots(t)
	meminfo := filepath.Join(t.TempDir(), "meminfo")
	writeTestFile(t, meminfo, "MemTotal:       262144 kB\n")
	oldProcMeminfo := procMeminfo
	procMeminfo = meminfo
	t.Cleanup(func() { procMeminfo = oldProcMeminfo })

	total, err := totalExtensionMemoryBudget()
	if err != nil || total != 128<<20 {
		t.Fatalf("fallback memory budget = %d, %v", total, err)
	}
}

func TestManifestRejectsInvalidMemoryBudget(t *testing.T) {
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	for _, budget := range []string{"0M", "32MB", "-1M", "32"} {
		document["memory_budget"] = budget
		data, _ := json.Marshal(document)
		if _, err := decodeManifest(data); err == nil {
			t.Fatalf("invalid memory budget %q was accepted", budget)
		}
	}
}

func TestRunCommandUsesPersistentOpkgTmp(t *testing.T) {
	useTestManagerRoots(t)
	command := filepath.Join(t.TempDir(), "opkg")
	arguments := filepath.Join(t.TempDir(), "arguments")
	writeTestFile(t, command, "#!/bin/sh\nprintf '%s\\n' \"$@\" >\"$ONEKVM_TEST_ARGUMENTS\"\n")
	if err := os.Chmod(command, 0o755); err != nil {
		t.Fatal(err)
	}
	oldCommand := opkgCommand
	opkgCommand = command
	t.Setenv("ONEKVM_TEST_ARGUMENTS", arguments)
	t.Cleanup(func() { opkgCommand = oldCommand })

	if err := runCommand(nil, nil, command, "install", "extension.ipk"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(arguments)
	if err != nil {
		t.Fatal(err)
	}
	want := "--tmp-dir\n" + opkgTmpRoot + "\ninstall\nextension.ipk\n"
	if string(data) != want {
		t.Fatalf("opkg arguments = %q, want %q", data, want)
	}
	info, err := os.Stat(opkgTmpRoot)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("opkg temporary directory = %#v, %v", info, err)
	}
}

func TestDecodeManifestV2(t *testing.T) {
	value, err := decodeManifest(validV2Manifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if value.Kind != "protocol" || value.Name != "VNC" || value.Description == "" ||
		value.Author != "OneKVM" || value.Homepage != "https://github.com/onekvm/onekvm-extension-vnc" || value.Icon == nil ||
		value.Icon.Name != "monitor" || len(value.Capabilities) != 2 ||
		value.Page == nil || value.Page.Entrypoint != "web/index.html" ||
		len(value.Services) != 1 || value.Services[0].ID != "server" {
		t.Fatalf("manifest = %+v", value)
	}

	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"unsupported manifest version", func(value map[string]any) { value["manifest_version"] = 2 }},
		{"invalid author", func(value map[string]any) { value["author"] = " OneKVM" }},
		{"unsafe homepage", func(value map[string]any) { value["homepage"] = "javascript:alert(1)" }},
		{"unknown capability", func(value map[string]any) { value["capabilities"] = []any{"video.raw"} }},
		{"direct device", func(value map[string]any) { value["permissions"] = []any{"network", "device-video"} }},
		{"missing required default", func(value map[string]any) {
			settings := value["settings_schema"].(map[string]any)
			settings["properties"].(map[string]any)["port"].(map[string]any)["default"] = nil
			delete(settings["properties"].(map[string]any)["port"].(map[string]any), "default")
		}},
		{"missing limits", func(value map[string]any) { value["resource_limits"] = map[string]any{} }},
		{"invalid secret", func(value map[string]any) { value["secret_fields"] = []any{"/port"} }},
		{"external page", func(value map[string]any) {
			value["page"] = map[string]any{"title": "VNC", "entrypoint": "https://example.test/vnc"}
		}},
		{"invalid variant", func(value map[string]any) { value["device_variants"] = []any{"PCIe"} }},
		{"duplicate variant", func(value map[string]any) { value["device_variants"] = []any{"pcie", "pcie"} }},
		{"duplicate compatible machine", func(value map[string]any) {
			item := map[string]any{"machine": "nanokvm", "variants": []any{"pcie"}}
			value["device_compatibility"] = []any{item, item}
		}},
		{"mixed device compatibility", func(value map[string]any) {
			value["device_variants"] = []any{"pcie"}
			value["device_compatibility"] = []any{map[string]any{"machine": "nanokvm"}}
		}},
		{"duplicate service", func(value map[string]any) {
			service := value["services"].([]any)[0]
			value["services"] = []any{service, service}
		}},
		{"service without default translation", func(value map[string]any) {
			value["services"].([]any)[0].(map[string]any)["i18n"] = map[string]any{"zh": map[string]any{"name": "服务", "description": "服务描述"}}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var candidate map[string]any
			data, _ := json.Marshal(document)
			_ = json.Unmarshal(data, &candidate)
			test.mutate(candidate)
			data, _ = json.Marshal(candidate)
			if _, err := decodeManifest(data); err == nil {
				t.Fatal("invalid v2 manifest was accepted")
			}
		})
	}
}

func TestDecodeDefaultEnabledManifest(t *testing.T) {
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	document["default_enabled"] = true
	data, _ := json.Marshal(document)
	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if !value.DefaultEnabled {
		t.Fatal("default_enabled was not decoded")
	}

	document["default_enabled"] = "true"
	data, _ = json.Marshal(document)
	if _, err := decodeManifest(data); err == nil {
		t.Fatal("non-boolean default_enabled was accepted")
	}
}

func TestDecodeManifestIndependentVideoSettings(t *testing.T) {
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	document["video"] = map[string]any{
		"settings": "all", "mode_select": []any{"h264", "h265"},
	}
	schema := document["settings_schema"].(map[string]any)
	schema["properties"].(map[string]any)["codec"] = map[string]any{
		"type": "string", "title": "Video mode", "default": "h264",
		"enum": []any{"h264", "h265"},
	}
	data, _ := json.Marshal(document)
	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if value.Video == nil || value.Video.Settings != "all" ||
		!slices.Equal(value.Video.ModeSelect, []string{"h264", "h265"}) {
		t.Fatalf("video settings = %+v", value.Video)
	}

	document["video"].(map[string]any)["mode_select"] = []any{"h265"}
	data, _ = json.Marshal(document)
	if _, err := decodeManifest(data); err == nil {
		t.Fatal("mismatched video mode selector was accepted")
	}
}

func TestDecodeExtensionRoutes(t *testing.T) {
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	document["routes"] = []any{map[string]any{
		"path": "mcp", "backend": "unix", "socket": "mcp.sock", "auth": "passthrough",
	}}
	data, _ := json.Marshal(document)
	value, err := decodeManifest(data)
	if err != nil || len(value.Routes) != 1 || value.Routes[0].Socket != "mcp.sock" {
		t.Fatalf("routes = %+v, %v", value.Routes, err)
	}
	document["routes"] = []any{map[string]any{
		"path": "", "backend": "unix", "socket": "mcp.sock", "auth": "passthrough",
	}}
	data, _ = json.Marshal(document)
	value, err = decodeManifest(data)
	if err != nil || len(value.Routes) != 1 || value.Routes[0].Path != "" {
		t.Fatalf("root route = %+v, %v", value.Routes, err)
	}
	document["routes"] = []any{map[string]any{
		"path": "", "backend": "file", "auth": "passthrough",
	}}
	data, _ = json.Marshal(document)
	value, err = decodeManifest(data)
	if err != nil || len(value.Routes) != 1 || value.Routes[0].Backend != "file" {
		t.Fatalf("file route = %+v, %v", value.Routes, err)
	}

	document["routes"] = []any{
		map[string]any{"path": "", "backend": "unix", "socket": "root.sock", "auth": "passthrough"},
		map[string]any{"path": "child", "backend": "unix", "socket": "child.sock", "auth": "passthrough"},
	}
	data, _ = json.Marshal(document)
	if _, err := decodeManifest(data); err == nil {
		t.Fatal("root route was allowed to overlap a child route")
	}

	invalid := []any{
		map[string]any{"path": "../mcp", "backend": "unix", "socket": "mcp.sock", "auth": "passthrough"},
		map[string]any{"path": "mcp", "backend": "unix", "socket": "../mcp.sock", "auth": "passthrough"},
		map[string]any{"path": "mcp", "backend": "http", "port": 80, "auth": "session"},
		map[string]any{"path": "mcp", "backend": "unix", "socket": "mcp.sock", "auth": "none"},
		map[string]any{"path": "mcp", "backend": "file", "socket": "mcp.sock", "auth": "passthrough"},
		map[string]any{"path": "mcp", "backend": "file", "port": 8080, "auth": "passthrough"},
	}
	for _, route := range invalid {
		document["routes"] = []any{route}
		data, _ = json.Marshal(document)
		if _, err := decodeManifest(data); err == nil {
			t.Fatalf("invalid route was accepted: %#v", route)
		}
	}
}

func TestDecodeLegacyV2ManifestWithoutDescription(t *testing.T) {
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	delete(document, "i18n")
	document["name"] = "Legacy extension"
	delete(document, "description")
	data, _ := json.Marshal(document)

	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if value.Description != "OneKVM extension" {
		t.Fatalf("description = %q", value.Description)
	}
}

func TestDeviceVariantRestriction(t *testing.T) {
	useTestManagerRoots(t)
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	document["device_variants"] = []any{"pcie", "desktop"}
	data, _ := json.Marshal(document)
	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, machineHardware, `{"variant":"pcie"}`)
	if err := validateDeviceVariant(value); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, machineHardware, `{"variant":"usb"}`)
	if err := validateDeviceVariant(value); err == nil {
		t.Fatal("unsupported device variant was accepted")
	}
	value.DeviceVariants = nil
	if err := validateDeviceVariant(value); err != nil {
		t.Fatalf("unrestricted extension rejected: %v", err)
	}
}

func TestDeviceCompatibilityRestriction(t *testing.T) {
	useTestManagerRoots(t)
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	document["device_compatibility"] = []any{map[string]any{
		"machine": "nanokvm", "variants": []any{"pcie", "cube"},
	}}
	data, _ := json.Marshal(document)
	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, machineProfile, `{"machine":"nanokvm"}`)
	writeTestFile(t, machineHardware, `{"variant":"pcie"}`)
	if err := validateDeviceVariant(value); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, machineHardware, `{"variant":"lite"}`)
	if err := validateDeviceVariant(value); err == nil {
		t.Fatal("unsupported compatible variant was accepted")
	}
	writeTestFile(t, machineProfile, `{"machine":"generic"}`)
	if err := validateDeviceVariant(value); err == nil {
		t.Fatal("unsupported compatible machine was accepted")
	}
}

func TestInitializeDefaultEnabledStates(t *testing.T) {
	newManifest := func(t *testing.T, defaultEnabled bool) []byte {
		t.Helper()
		var document map[string]any
		if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
			t.Fatal(err)
		}
		document["device_variants"] = []any{"pcie", "cube"}
		document["default_enabled"] = defaultEnabled
		data, _ := json.Marshal(document)
		return data
	}

	t.Run("supported preinstalled extension", func(t *testing.T) {
		useTestManagerRoots(t)
		installTestExtension(t, "vnc", "1.0.0", newManifest(t, true))
		writeTestFile(t, machineHardware, `{"variant":"pcie"}`)
		if err := initializeDefaultEnabledStates(); err != nil {
			t.Fatal(err)
		}
		state, err := readState("vnc")
		if err != nil {
			t.Fatal(err)
		}
		if !state.Enabled || state.ActiveVersion != "1.0.0" || state.Revision != 1 {
			t.Fatalf("initialized state = %#v", state)
		}

		state.Enabled = false
		state.Revision++
		if err := writeState("vnc", state); err != nil {
			t.Fatal(err)
		}
		if err := initializeDefaultEnabledStates(); err != nil {
			t.Fatal(err)
		}
		state, err = readState("vnc")
		if err != nil {
			t.Fatal(err)
		}
		if state.Enabled || state.Revision != 2 {
			t.Fatalf("existing user state was overwritten: %#v", state)
		}
	})

	t.Run("unsupported variant", func(t *testing.T) {
		useTestManagerRoots(t)
		installTestExtension(t, "vnc", "1.0.0", newManifest(t, true))
		writeTestFile(t, machineHardware, `{"variant":"lite"}`)
		if err := initializeDefaultEnabledStates(); err != nil {
			t.Fatal(err)
		}
		if exists, err := extensionStateExists("vnc"); err != nil || exists {
			t.Fatalf("unsupported extension state exists=%t err=%v", exists, err)
		}
	})

	t.Run("opt-in extension", func(t *testing.T) {
		useTestManagerRoots(t)
		installTestExtension(t, "vnc", "1.0.0", newManifest(t, false))
		writeTestFile(t, machineHardware, `{"variant":"pcie"}`)
		if err := initializeDefaultEnabledStates(); err != nil {
			t.Fatal(err)
		}
		if exists, err := extensionStateExists("vnc"); err != nil || exists {
			t.Fatalf("opt-in extension state exists=%t err=%v", exists, err)
		}
	})
}

func TestMachineScopedActivationConflict(t *testing.T) {
	useTestManagerRoots(t)
	if err := os.MkdirAll(pluginConfigRoot, 0700); err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	document["activation_conflicts"] = []any{map[string]any{
		"extension": "rtsp", "machines": []any{"nanokvm"},
	}}
	data, _ := json.Marshal(document)
	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(pluginConfigRoot, "rtsp.json"), `{"enabled":true}`)
	writeTestFile(t, machineProfile, `{"machine":"nanokvm","variant":"pcie"}`)
	if err := validateActivationConflicts("vnc", value); err == nil || !strings.Contains(err.Error(), "rtsp") {
		t.Fatalf("NanoKVM conflict was not detected: %v", err)
	}
	writeTestFile(t, machineProfile, `{"machine":"generic","variant":"desktop"}`)
	if err := validateActivationConflicts("vnc", value); err != nil {
		t.Fatalf("conflict leaked to another machine: %v", err)
	}

	for _, conflicts := range []any{
		[]any{map[string]any{"extension": "vnc", "machines": []any{"nanokvm"}}},
		[]any{map[string]any{"extension": "rtsp", "machines": []any{"NanoKVM"}}},
		[]any{
			map[string]any{"extension": "rtsp", "machines": []any{"nanokvm"}},
			map[string]any{"extension": "rtsp", "machines": []any{"generic"}},
		},
	} {
		document["activation_conflicts"] = conflicts
		data, _ := json.Marshal(document)
		if _, err := decodeManifest(data); err == nil {
			t.Fatalf("invalid activation conflicts accepted: %s", data)
		}
	}
}

func TestWatchReloadAndI2CPermissionValidation(t *testing.T) {
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	document["kind"] = "service"
	document["permissions"] = []any{"device-i2c"}
	document["capabilities"] = []any{}
	document["settings_reload"] = "watch"
	data, _ := json.Marshal(document)
	manifest, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.SettingsReload != "watch" || !containsString(manifest.Permissions, "device-i2c") {
		t.Fatalf("manifest = %+v", manifest)
	}

	document["settings_reload"] = "restart"
	data, _ = json.Marshal(document)
	if _, err := decodeManifest(data); err == nil {
		t.Fatal("unsupported settings_reload was accepted")
	}
}

func TestI2CSandboxUsesStableDeviceMajor(t *testing.T) {
	extension := installedExtension{
		Manifest: manifest{ID: "oled", Permissions: []string{"device-i2c"}},
		Root:     "/data/onekvm/apps/oled/1.0.0",
	}
	arguments := sandboxArguments(extension)
	for _, wanted := range []string{
		"--property=PrivateDevices=no",
		"--property=DevicePolicy=closed",
		"--property=DeviceAllow=char-i2c rw",
	} {
		if !containsString(arguments, wanted) {
			t.Fatalf("I2C sandbox arguments lack %q: %v", wanted, arguments)
		}
	}
}

func TestLayoutAndPageIconValidation(t *testing.T) {
	value, err := decodeManifest(validV2Manifest(t))
	if err != nil {
		t.Fatal(err)
	}
	valid := []byte(`{"version":1,"columns":2,"sections":[{"title":"Server","i18n":{"default":"Server","zh":"服务"},"columns":2,"settings":["service_enabled","port"]}]}`)
	if _, err := decodeLayout(valid, value.SettingsSchema); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{
		[]byte(`{"version":1,"columns":1,"sections":[{"title":"Server","columns":1,"settings":["port"]}]}`),
		[]byte(`{"version":1,"columns":3,"sections":[{"title":"Server","columns":1,"settings":["port"]}]}`),
		[]byte(`{"version":1,"columns":1,"sections":[{"title":"Server","columns":1,"settings":["missing"]}]}`),
		[]byte(`{"version":1,"columns":1,"sections":[{"title":"A","columns":1,"settings":["port"]},{"title":"B","columns":1,"settings":["port"]}]}`),
	} {
		if _, err := decodeLayout(invalid, value.SettingsSchema); err == nil {
			t.Fatalf("invalid layout was accepted: %s", invalid)
		}
	}

	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	document["page"] = map[string]any{
		"title": "VNC", "renderer": "layout", "entrypoint": "web/page.json",
		"icon": map[string]any{"source": "lucide", "name": "monitor"},
	}
	document["lifecycle"] = map[string]any{
		"enable":  []any{"bin/vnc", "--lifecycle", "enable"},
		"disable": []any{"bin/vnc", "--lifecycle", "disable"},
	}
	data, _ := json.Marshal(document)
	manifest, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Page == nil || manifest.Page.Renderer != "layout" || manifest.Page.Icon == nil ||
		manifest.Page.Icon.Name != "monitor" || len(manifest.Lifecycle.Disable) != 3 {
		t.Fatalf("manifest = %+v", manifest)
	}
	document["page"] = map[string]any{
		"title": "VNC", "renderer": "vue", "entrypoint": "web/page.js",
	}
	data, _ = json.Marshal(document)
	manifest, err = decodeManifest(data)
	if err != nil || manifest.Page == nil || manifest.Page.Renderer != "vue" {
		t.Fatalf("Vue page manifest = %+v, %v", manifest, err)
	}
	document["page"].(map[string]any)["entrypoint"] = "web/page.vue"
	data, _ = json.Marshal(document)
	if _, err := decodeManifest(data); err == nil {
		t.Fatal("Vue source page entrypoint was accepted")
	}
	document["page"] = map[string]any{
		"title": "VNC", "renderer": "layout", "entrypoint": "web/page.json",
		"icon": map[string]any{"source": "lucide", "name": "monitor"},
	}
	document["page"].(map[string]any)["icon"] = map[string]any{"source": "custom", "path": "../icon.svg"}
	data, _ = json.Marshal(document)
	if _, err := decodeManifest(data); err == nil {
		t.Fatal("escaping custom icon was accepted")
	}
}

func TestSettingsUpdateAndSecretRedaction(t *testing.T) {
	value, err := decodeManifest(validV2Manifest(t))
	if err != nil {
		t.Fatal(err)
	}
	extension := installedExtension{Manifest: value}
	settings, err := defaultSettings(value.SettingsSchema)
	if err != nil {
		t.Fatal(err)
	}
	settings, err = applySettingsUpdate(extension, settings, map[string]any{"port": float64(5901), "password": "secret"})
	if err != nil {
		t.Fatal(err)
	}
	redacted, configured := redactSettings(value, settings)
	if _, exposed := redacted["password"]; exposed || len(configured) != 1 || configured[0] != "/password" {
		t.Fatalf("redacted=%v configured=%v", redacted, configured)
	}
	if _, err := applySettingsUpdate(extension, settings, map[string]any{"port": float64(70000)}); err == nil {
		t.Fatal("out-of-range setting was accepted")
	}
}

func TestReadOnlySettingsOutput(t *testing.T) {
	useTestManagerRoots(t)
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	schema := document["settings_schema"].(map[string]any)
	properties := schema["properties"].(map[string]any)
	properties["runtime_id"] = map[string]any{
		"type": "string", "title": "Runtime ID", "default": "Starting", "readOnly": true,
	}
	data, _ := json.Marshal(document)
	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	extension := installedExtension{Manifest: value}
	settings, err := defaultSettings(value.SettingsSchema)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(appDataRoot, value.ID)
	if err := os.MkdirAll(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(directory, settingsOutputFile), `{"runtime_id":"1234567890"}`)
	if err := repairSettingsOutputPermissions(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(directory, settingsOutputFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("settings output mode = %o", info.Mode().Perm())
	}
	if err := mergeSettingsOutput(extension, settings); err != nil {
		t.Fatal(err)
	}
	if settings["runtime_id"] != "1234567890" {
		t.Fatalf("runtime output was not merged: %#v", settings)
	}

	writeTestFile(t, filepath.Join(directory, settingsOutputFile), `{"port":5901}`)
	if err := mergeSettingsOutput(extension, settings); err == nil {
		t.Fatal("writable setting was accepted as extension output")
	}
}

func TestUnreadableSettingsOutputKeepsDefaults(t *testing.T) {
	useTestManagerRoots(t)
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	schema := document["settings_schema"].(map[string]any)
	properties := schema["properties"].(map[string]any)
	properties["runtime_id"] = map[string]any{
		"type": "string", "title": "Runtime ID", "default": "Starting", "readOnly": true,
	}
	data, _ := json.Marshal(document)
	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(appDataRoot, value.ID)
	if err := os.MkdirAll(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(directory, settingsOutputFile), `{"runtime_id":"1234567890"}`)
	if err := os.Chmod(directory, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(directory, 0o750) })
	settings, err := defaultSettings(value.SettingsSchema)
	if err != nil {
		t.Fatal(err)
	}
	if err := mergeSettingsOutput(installedExtension{Manifest: value}, settings); err != nil {
		t.Fatal(err)
	}
	if settings["runtime_id"] != "Starting" {
		t.Fatalf("settings = %#v", settings)
	}
}

func TestLoadSettingsRefreshesReadOnlyManifestDefaults(t *testing.T) {
	useTestManagerRoots(t)
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	schema := document["settings_schema"].(map[string]any)
	properties := schema["properties"].(map[string]any)
	properties["endpoint"] = map[string]any{
		"type": "string", "title": "Endpoint", "default": "/plugins/mcp", "readOnly": true,
	}
	data, _ := json.Marshal(document)
	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeState(value.ID, pluginState{Settings: map[string]any{
		"endpoint": "/plugins/mcp/mcp",
		"port":     float64(5901),
	}}); err != nil {
		t.Fatal(err)
	}
	settings, err := loadSettings(installedExtension{Manifest: value})
	if err != nil {
		t.Fatal(err)
	}
	if settings["endpoint"] != "/plugins/mcp" || settings["port"] != float64(5901) {
		t.Fatalf("settings = %#v", settings)
	}
}

func TestExtensionSandboxUsesSharedOutputUmask(t *testing.T) {
	arguments := sandboxArguments(installedExtension{Manifest: manifest{ID: "vnc"}})
	if !containsString(arguments, "--property=UMask=0027") {
		t.Fatalf("sandbox arguments = %q", arguments)
	}
}

func TestNetworkAdminSandboxOnlyExposesTunAndRequiredCapabilities(t *testing.T) {
	arguments := sandboxArguments(installedExtension{Manifest: manifest{
		ID: "tailscale", Permissions: []string{"network", "network-admin"},
	}})
	for _, wanted := range []string{
		"--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
		"--property=PrivateDevices=no",
		"--property=DeviceAllow=/dev/net/tun rw",
		"--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW",
		"--property=AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW",
	} {
		if !containsString(arguments, wanted) {
			t.Fatalf("network-admin sandbox arguments lack %q: %v", wanted, arguments)
		}
	}
}

func TestLoadKernelModulesPreparesLateTunDevice(t *testing.T) {
	directory := t.TempDir()
	device := filepath.Join(directory, "tun")
	writeTestFile(t, device, "")
	if err := os.Chmod(device, 0o600); err != nil {
		t.Fatal(err)
	}
	command := filepath.Join(directory, "modprobe")
	if err := os.WriteFile(command, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldModprobe, oldTun := modprobeCommand, tunDevicePath
	modprobeCommand, tunDevicePath = command, device
	t.Cleanup(func() { modprobeCommand, tunDevicePath = oldModprobe, oldTun })

	value := manifest{
		KernelModules: []string{"tun"},
		Permissions:   []string{"network", "network-admin"},
	}
	if err := newManager().loadKernelModules(value); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(device)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o666 {
		t.Fatalf("TUN device mode = %04o, want 0666", info.Mode().Perm())
	}
}

func TestExtensionHostCanDiscoverHostDevices(t *testing.T) {
	unit, err := os.ReadFile("onekvm-extension-host.service")
	if err != nil {
		t.Fatal(err)
	}
	text := string(unit)
	for _, wanted := range []string{"PrivateDevices=no", "DevicePolicy=closed"} {
		if !strings.Contains(text, wanted) {
			t.Fatalf("extension host unit lacks %q", wanted)
		}
	}
	if strings.Contains(text, "PrivateDevices=yes") {
		t.Fatal("extension host hides the host device tree")
	}
	if !strings.Contains(text, "ExecStart=/usr/bin/onekvm-plugin-manager host") {
		t.Fatal("extension host does not keep the lifecycle dispatcher resident")
	}
	if strings.Contains(text, "ExecStart=/usr/bin/onekvm-extension-host\n") {
		t.Fatal("extension host still cold-starts a manager for every D-Bus call")
	}
}

func TestServiceProcessEnabled(t *testing.T) {
	if !serviceProcessEnabled(nil) {
		t.Fatal("extension without service_enabled was disabled")
	}
	if !serviceProcessEnabled(map[string]any{"service_enabled": true}) {
		t.Fatal("service_enabled=true was disabled")
	}
	if serviceProcessEnabled(map[string]any{"service_enabled": false}) {
		t.Fatal("service_enabled=false was started")
	}
}

func TestConditionalSettings(t *testing.T) {
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	schema := document["settings_schema"].(map[string]any)
	properties := schema["properties"].(map[string]any)
	properties["access_control_enabled"] = map[string]any{
		"type": "boolean", "title": "Require password", "i18n": map[string]any{"default": "Require password"}, "default": false,
	}
	password := properties["password"].(map[string]any)
	condition := map[string]any{"field": "access_control_enabled", "equals": true}
	password["enabled_when"] = condition
	password["required_when"] = condition
	schema["required"] = append(schema["required"].([]any), "access_control_enabled")
	data, _ := json.Marshal(document)
	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := defaultSettings(value.SettingsSchema)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSettings(value.SettingsSchema, settings); err != nil {
		t.Fatalf("disabled conditional setting rejected: %v", err)
	}
	settings["access_control_enabled"] = true
	if err := validateSettings(value.SettingsSchema, settings); err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("empty conditional setting accepted: %v", err)
	}
	settings["password"] = "secret"
	if err := validateSettings(value.SettingsSchema, settings); err != nil {
		t.Fatalf("configured conditional setting rejected: %v", err)
	}

	password["required_when"] = map[string]any{"field": "missing", "equals": true}
	data, _ = json.Marshal(document)
	if _, err := decodeManifest(data); err == nil {
		t.Fatal("condition referencing an unknown setting was accepted")
	}
}

func TestValidateExtensionPort(t *testing.T) {
	useTestManagerRoots(t)
	if err := os.MkdirAll(pluginConfigRoot, 0700); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	oldConfigPath, oldProcPaths := oneKVMConfigPath, procTCPPaths
	oneKVMConfigPath = filepath.Join(directory, "onekvm.json")
	procTCPPaths = []string{filepath.Join(directory, "tcp"), filepath.Join(directory, "tcp6")}
	t.Cleanup(func() {
		oneKVMConfigPath, procTCPPaths = oldConfigPath, oldProcPaths
	})
	writeTestFile(t, oneKVMConfigPath, `{"network":{"http_port":8080}}`)
	writeTestFile(t, procTCPPaths[0], "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A\n")
	writeTestFile(t, procTCPPaths[1], "  sl  local_address rem_address   st\n")
	writeTestFile(t, filepath.Join(pluginConfigRoot, "rtsp.json"), `{"settings":{"port":8554}}`)
	writeTestFile(t, filepath.Join(pluginConfigRoot, "vnc.json"), `{"settings":{"port":5900}}`)

	for _, test := range []struct {
		port int
		want string
	}{
		{port: 8080, want: "OneKVM Web service"},
		{port: 8554, want: "extension rtsp"},
		{port: 22, want: "TCP service"},
	} {
		err := validateExtensionPort("vnc", map[string]any{"port": float64(test.port)}, false)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("port %d: err=%v, want %q", test.port, err, test.want)
		}
	}
	if err := validateExtensionPort("vnc", map[string]any{"port": float64(5901)}, false); err != nil {
		t.Fatalf("available port rejected: %v", err)
	}
	if err := validateExtensionPort("vnc", map[string]any{"port": float64(22)}, true); err != nil {
		t.Fatalf("current listener was not exempted: %v", err)
	}
}

func TestCredentialAndSystemdArguments(t *testing.T) {
	value, err := decodeManifest(validV2Manifest(t))
	if err != nil {
		t.Fatal(err)
	}
	oldAuthRoot := extensionAuthRoot
	extensionAuthRoot = t.TempDir()
	t.Cleanup(func() { extensionAuthRoot = oldAuthRoot })
	credential, err := prepareCredential(value)
	if err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(credential)
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(token))) != 64 {
		t.Fatalf("credential length = %d", len(strings.TrimSpace(string(token))))
	}

	extension := installedExtension{Manifest: value, Root: "/data/onekvm/apps/vnc/1.0.0"}
	arguments := startArguments(extension, credential)
	for _, wanted := range []string{
		"--property=Restart=on-failure",
		"--property=RestartSec=1s",
		"--property=LoadCredential=onekvm-token:" + credential,
		"--property=MemoryMax=32M",
		"--property=CPUQuota=50%",
		"--property=PrivateDevices=yes",
	} {
		if !containsString(arguments, wanted) {
			t.Fatalf("systemd arguments lack %q: %v", wanted, arguments)
		}
	}
	for _, argument := range arguments {
		if strings.Contains(argument, "DeviceAllow=") {
			t.Fatalf("protocol extension received device access: %s", argument)
		}
	}
}

func TestCatalogAndConfigureV2Extension(t *testing.T) {
	useTestManagerRoots(t)
	installTestExtension(t, "vnc", "1.0.0", validV2Manifest(t))
	if err := writeState("vnc", pluginState{
		ActiveVersion: "1.0.0",
		Settings: map[string]any{
			"listen_address": "0.0.0.0", "port": float64(5900), "password": "secret", "fps": float64(60),
		},
	}); err != nil {
		t.Fatal(err)
	}

	output, err := os.CreateTemp(t.TempDir(), "catalog-")
	if err != nil {
		t.Fatal(err)
	}
	m := &manager{stdout: output, stderr: output}
	if err := m.catalog(); err != nil {
		t.Fatal(err)
	}
	catalogData, err := os.ReadFile(output.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, detailField := range [][]byte{
		[]byte(`"settings_schema"`), []byte(`"settings"`), []byte(`"page"`),
		[]byte(`"versions"`), []byte(`"capabilities"`), []byte(`"device_variants"`), []byte(`"activation_conflicts"`),
	} {
		if bytes.Contains(catalogData, detailField) {
			t.Fatalf("catalog unexpectedly contains detail field %s: %s", detailField, catalogData)
		}
	}
	if _, err := output.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var catalog []catalogSummary
	if err := json.NewDecoder(output).Decode(&catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog) != 1 || catalog[0].Name != "VNC" || catalog[0].Description == "" ||
		catalog[0].Icon == nil || catalog[0].Icon.Name != "monitor" || !catalog[0].HasPage || !catalog[0].HasSettings ||
		len(catalog[0].Services) != 1 || catalog[0].Services[0].ID != "server" || catalog[0].Services[0].Name != "VNC server" ||
		catalog[0].Services[0].Unit != "onekvm-extension-vnc.service" || catalog[0].Services[0].Enabled {
		t.Fatalf("catalog = %+v", catalog)
	}
	if err := m.serviceAction("vnc", "missing", "restart"); err == nil || !strings.Contains(err.Error(), "does not register service") {
		t.Fatalf("unregistered service action error = %v", err)
	}

	detailOutput, err := os.CreateTemp(t.TempDir(), "detail-")
	if err != nil {
		t.Fatal(err)
	}
	m.stdout = detailOutput
	if err := m.detail("vnc"); err != nil {
		t.Fatal(err)
	}
	if _, err := detailOutput.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var detail catalogEntry
	if err := json.NewDecoder(detailOutput).Decode(&detail); err != nil {
		t.Fatal(err)
	}
	if detail.Settings["password"] != nil || detail.Page == nil || detail.Page.Entrypoint != "web/index.html" ||
		len(detail.SecretsConfigured) != 1 || detail.SettingsSchema.Properties["port"].Type != "integer" ||
		len(detail.Services) != 1 || detail.Services[0].ID != "server" {
		t.Fatalf("detail = %+v", detail)
	}

	input, err := os.CreateTemp(t.TempDir(), "configure-")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := input.WriteString(`{"settings":{"port":5901}}`); err != nil {
		t.Fatal(err)
	}
	_, _ = input.Seek(0, 0)
	m.stdin = input
	if err := m.configure("vnc"); err != nil {
		t.Fatal(err)
	}
	state, err := readState("vnc")
	if err != nil {
		t.Fatal(err)
	}
	if state.Settings["port"] != float64(5901) || state.Settings["password"] != "secret" {
		t.Fatalf("configured settings = %v", state.Settings)
	}
}

func TestCatalogIncludesReadOnlySystemPlugin(t *testing.T) {
	useTestManagerRoots(t)
	if err := os.MkdirAll(systemPluginsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(systemPluginsRoot, "nanokvm-device", "0.1.0", "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(systemPluginsRoot, "nanokvm-device", "0.1.0", "web", "index.html"), "<!doctype html>")
	writeTestFile(t, filepath.Join(systemPluginsRoot, "nanokvm-device.json"), `{
  "id":"nanokvm-device",
  "name":"NanoKVM device backend",
  "description":"Video, HID, and GPIO ATX provider.",
  "i18n":{"default":{"name":"NanoKVM device backend","description":"Video, HID, and GPIO ATX provider."}},
  "kind":"device",
  "version":"0.1.0",
  "capabilities":["video","hid","atx"],
  "icon":{"source":"lucide","name":"microchip"},
  "page":{"title":"NanoKVM device","renderer":"html","entrypoint":"web/index.html"},
  "unit":"onekvm-device-nanokvm.service"
}`)

	output, err := os.CreateTemp(t.TempDir(), "catalog-")
	if err != nil {
		t.Fatal(err)
	}
	m := &manager{stdout: output, stderr: output}
	if err := m.catalog(); err != nil {
		t.Fatal(err)
	}
	if _, err := output.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var catalog []catalogSummary
	if err := json.NewDecoder(output).Decode(&catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog) != 1 || catalog[0].ID != "nanokvm-device" || !catalog[0].System ||
		!catalog[0].Installed || catalog[0].Kind != "device" || catalog[0].Icon == nil ||
		catalog[0].Icon.Name != "microchip" || !catalog[0].HasPage {
		t.Fatalf("system plugin catalog = %+v", catalog)
	}

	detailOutput, err := os.CreateTemp(t.TempDir(), "detail-")
	if err != nil {
		t.Fatal(err)
	}
	m.stdout = detailOutput
	if err := m.detail("nanokvm-device"); err != nil {
		t.Fatal(err)
	}
	if _, err := detailOutput.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var detail catalogEntry
	if err := json.NewDecoder(detailOutput).Decode(&detail); err != nil {
		t.Fatal(err)
	}
	if !detail.System || len(detail.Capabilities) != 3 || !containsString(detail.Capabilities, "video") ||
		!containsString(detail.Capabilities, "hid") || !containsString(detail.Capabilities, "atx") ||
		detail.Page == nil || detail.Page.Entrypoint != "web/index.html" || len(detail.Settings) != 0 {
		t.Fatalf("system plugin detail = %+v", detail)
	}
}

func TestGPIOATXSystemPluginRegistration(t *testing.T) {
	useTestManagerRoots(t)
	source := filepath.Join("..", "..", "..", "recipes-onekvm", "plugins", "gpio-atx-system-plugin.json")
	data, err := os.ReadFile(source)
	if os.IsNotExist(err) {
		t.Skip("layer source is not present in the isolated recipe test tree")
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(systemPluginsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(systemPluginsRoot, "gpio-atx.json"), string(data))
	pageSource := filepath.Join("..", "..", "..", "recipes-onekvm", "plugins", "gpio-atx-page.json")
	page, err := os.ReadFile(pageSource)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(systemPluginsRoot, "gpio-atx", "0.1.1", "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(systemPluginsRoot, "gpio-atx", "0.1.1", "web", "page.json"), string(page))
	plugins, err := loadSystemPlugins()
	if err != nil {
		t.Fatal(err)
	}
	registration, ok := plugins["gpio-atx"]
	if !ok || registration.DBus == nil || registration.Page == nil ||
		registration.Page.Renderer != "layout" || len(registration.SettingsSchema.Properties) < 20 {
		t.Fatalf("GPIO ATX registration = %+v", registration)
	}
	if summary := registration.summary(); !summary.HasPage || !summary.HasSettings {
		t.Fatalf("GPIO ATX summary = %+v", summary)
	}
	if registration.SettingsSchema.Properties["use_default"].I18n["default"] != "Use machine default" {
		t.Fatalf("system setting default translation was not normalized")
	}
}

func TestSystemPluginRejectsMissingPageAsset(t *testing.T) {
	useTestManagerRoots(t)
	if err := os.MkdirAll(systemPluginsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(systemPluginsRoot, "missing.json"), `{
  "id":"missing-page","name":"Missing page","kind":"device","version":"1.0.0",
  "unit":"missing-page.service",
  "page":{"title":"Missing page","renderer":"layout","entrypoint":"web/page.json"}
}`)
	if _, err := loadSystemPlugins(); err == nil || !strings.Contains(err.Error(), "asset root") {
		t.Fatalf("missing system page asset error = %v", err)
	}
}

func TestMigrateLegacyLayout(t *testing.T) {
	useTestManagerRoots(t)
	if err := os.MkdirAll(filepath.Join(legacyConfigRoot, "vnc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(legacyStateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(legacyConfigRoot, "vnc", "config.json"), `{"port":5900,"password":"secret"}`)
	writeTestFile(t, filepath.Join(legacyStateRoot, "vnc.json"), `{"enabled":true,"active_version":"1.0.0"}`)

	if err := migrateLegacyLayout(); err != nil {
		t.Fatal(err)
	}
	state, err := readState("vnc")
	if err != nil {
		t.Fatal(err)
	}
	if !state.Enabled || state.ActiveVersion != "1.0.0" || state.Settings["password"] != "secret" {
		t.Fatalf("migrated state = %#v", state)
	}
	if info, err := os.Stat(filepath.Join(pluginConfigRoot, "vnc.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("persistent config mode: info=%v err=%v", info, err)
	}
	if _, err := os.Stat(filepath.Join(legacyStateRoot, "vnc.json")); !os.IsNotExist(err) {
		t.Fatalf("legacy state was not removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(legacyConfigRoot, "vnc", "config.json")); !os.IsNotExist(err) {
		t.Fatalf("legacy settings were not removed: %v", err)
	}
	if err := migrateLegacyLayout(); err != nil {
		t.Fatal(err)
	}
}

func TestHostCommandSkipsManagerMigrationLock(t *testing.T) {
	oldLock := managerLock
	blockedParent := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blockedParent, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	managerLock = filepath.Join(blockedParent, "manager.lock")
	t.Cleanup(func() { managerLock = oldLock })

	err := runCLI([]string{"host", "unexpected"})
	if err == nil || err.Error() != "host takes no arguments" {
		t.Fatalf("host command touched manager migration lock: %v", err)
	}
}

func TestWriteRuntimeSettings(t *testing.T) {
	useTestManagerRoots(t)
	runtimeDirectory := filepath.Join(pluginRuntimeRoot, "vnc")
	if err := os.MkdirAll(runtimeDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	settings := map[string]any{"port": float64(5900), "password": "secret"}
	if err := writeRuntimeSettings("vnc", settings); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(pluginRuntimeRoot, "vnc", "config.json")
	firstInfo, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRuntimeSettings("vnc", settings); err != nil {
		t.Fatal(err)
	}
	secondInfo, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(firstInfo, secondInfo) {
		t.Fatal("unchanged runtime settings were rewritten")
	}
	var actual map[string]any
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &actual); err != nil {
		t.Fatal(err)
	}
	if actual["password"] != "secret" || actual["enabled"] != nil || actual["active_version"] != nil {
		t.Fatalf("runtime settings = %#v", actual)
	}
	info, err := os.Stat(pluginRuntimeRoot)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("runtime root mode = %o", info.Mode().Perm())
	}
	info, err = os.Stat(runtimeDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o750 {
		t.Fatalf("extension runtime directory mode = %o", info.Mode().Perm())
	}
	info, err = os.Stat(filepath.Join(appDataRoot, "vnc"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o750 {
		t.Fatalf("extension data directory mode = %o", info.Mode().Perm())
	}
}

func TestConfigureWatchSettingsDoesNotRestart(t *testing.T) {
	useTestManagerRoots(t)
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	document["kind"] = "service"
	document["permissions"] = []any{"device-i2c"}
	document["capabilities"] = []any{}
	document["settings_reload"] = "watch"
	manifestData, _ := json.Marshal(document)
	installTestExtension(t, "vnc", "1.0.0", manifestData)
	if err := writeState("vnc", pluginState{Enabled: true, ActiveVersion: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	runtimeDirectory := filepath.Join(pluginRuntimeRoot, "vnc")
	if err := os.MkdirAll(runtimeDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(runtimeDirectory, "process-marker")
	writeTestFile(t, marker, "same process\n")

	input, err := os.CreateTemp(t.TempDir(), "configure-watch-")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := input.WriteString(`{"settings":{"port":5901}}`); err != nil {
		t.Fatal(err)
	}
	_, _ = input.Seek(0, 0)
	m := &manager{stdin: input, stdout: os.Stdout, stderr: os.Stderr}
	if err := m.configure("vnc"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("watch reload restarted or cleared the runtime directory: %v", err)
	}
	var settings map[string]any
	data, err := os.ReadFile(filepath.Join(runtimeDirectory, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	if settings["port"] != float64(5901) {
		t.Fatalf("runtime settings = %#v", settings)
	}
}

func TestEnableFailurePreservesDesiredState(t *testing.T) {
	useTestManagerRoots(t)
	installTestExtension(t, "vnc", "1.0.0", validV2Manifest(t))
	if err := writeState("vnc", pluginState{ActiveVersion: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	m := &manager{stdout: os.Stdout, stderr: os.Stderr}
	if err := m.enable("vnc"); err == nil {
		t.Fatal("enable unexpectedly started the extension")
	}
	state, err := readState("vnc")
	if err != nil {
		t.Fatal(err)
	}
	if !state.Enabled {
		t.Fatal("failed start cleared the persistent enabled state")
	}
}

func TestCatalogIncludesSignedFeedExtensionAfterUninstall(t *testing.T) {
	useTestManagerRoots(t)
	manifestData := validV2Manifest(t)
	configureTestFeed(t, manifestData)

	output, err := os.CreateTemp(t.TempDir(), "catalog-")
	if err != nil {
		t.Fatal(err)
	}
	m := &manager{stdout: output, stderr: output}
	if err := m.catalog(); err != nil {
		t.Fatal(err)
	}
	if _, err := output.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var catalog []catalogSummary
	if err := json.NewDecoder(output).Decode(&catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog) != 1 || catalog[0].ID != "vnc" || catalog[0].Installed ||
		catalog[0].Name != "VNC" || !catalog[0].HasSettings || !catalog[0].HasPage {
		t.Fatalf("feed catalog = %+v", catalog)
	}
}

func TestFeedManifestMustMatchPackageIdentity(t *testing.T) {
	value, err := decodeManifest(validV2Manifest(t))
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(validV2Manifest(t))
	fields := map[string]string{
		"Package": "onekvm-extension-rtsp", "Version": value.Version,
		"Architecture": value.Architecture, "X-OneKVM-Extension-Version": value.Version,
		"X-OneKVM-Extension-Manifest": encoded,
	}
	if _, err := manifestFromPackageFields(fields); err == nil {
		t.Fatal("package/manifest identity mismatch was accepted")
	}
}

func TestInspectDataRejectsEscapingPayload(t *testing.T) {
	manifestJSON := fmt.Sprintf(`{"id":"smoke","version":"1.0.0","api_version":1,"architecture":%q,"entrypoint":"bin/smoke","permissions":[],"healthcheck":{"type":"exec","command":["bin/smoke"],"timeout_seconds":5}}`, runtimeArchitecture())
	valid := makeTarGzip(t, []tarFixture{
		{name: "./data/onekvm/apps/smoke/1.0.0/manifest.json", body: manifestJSON, mode: 0644},
		{name: "./data/onekvm/apps/smoke/1.0.0/bin/smoke", body: "#!/bin/sh\n", mode: 0755},
	})
	if _, err := inspectData(valid, "smoke"); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
	escaping := makeTarGzip(t, []tarFixture{
		{name: "./data/onekvm/apps/smoke/1.0.0/manifest.json", body: manifestJSON, mode: 0644},
		{name: "./data/onekvm/apps/smoke/1.0.0/bin/smoke", body: "#!/bin/sh\n", mode: 0755},
		{name: "./usr/bin/escape", body: "bad", mode: 0755},
	})
	if _, err := inspectData(escaping, "smoke"); err == nil {
		t.Fatal("escaping payload was accepted")
	}
}

func TestInspectIPKIncludesCustomPreviewIcon(t *testing.T) {
	architecture := runtimeArchitecture()
	manifestJSON := fmt.Sprintf(`{"id":"smoke","version":"1.0.0","api_version":1,"architecture":%q,"kind":"protocol","entrypoint":"bin/smoke","permissions":[],"icon":{"source":"custom","path":"web/icon.svg"},"healthcheck":{"type":"exec","command":["bin/smoke"],"timeout_seconds":5}}`, architecture)
	icon := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><path d="M0 0h8v8H0z"/></svg>`
	data := makeTarGzip(t, []tarFixture{
		{name: "./data/onekvm/apps/smoke/1.0.0/manifest.json", body: manifestJSON, mode: 0644},
		{name: "./data/onekvm/apps/smoke/1.0.0/bin/smoke", body: "#!/bin/sh\n", mode: 0755},
		{name: "./data/onekvm/apps/smoke/1.0.0/web/icon.svg", body: icon, mode: 0644},
	})
	packageData := makeTestIPK(t, "onekvm-extension-smoke", "1.0.0", architecture, "", data)
	filename := filepath.Join(t.TempDir(), "smoke.ipk")
	if err := os.WriteFile(filename, packageData, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := inspectIPK(filename, "onekvm-extension-smoke", map[string]bool{architecture: true})
	if err != nil {
		t.Fatal(err)
	}
	want := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(icon))
	if info.PreviewIconDataURL != want {
		t.Fatalf("preview icon = %q, want %q", info.PreviewIconDataURL, want)
	}
}

func TestValidateLocalUploadPathRestrictsStagingDirectory(t *testing.T) {
	oldRoot := extensionUploadRoot
	extensionUploadRoot = t.TempDir()
	t.Cleanup(func() { extensionUploadRoot = oldRoot })

	valid := filepath.Join(extensionUploadRoot, "0123456789abcdef0123456789abcdef.upload")
	if err := os.WriteFile(valid, []byte("ipk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateLocalUploadPath(valid); err != nil {
		t.Fatalf("valid staged path rejected: %v", err)
	}
	outside := filepath.Join(t.TempDir(), filepath.Base(valid))
	if err := os.WriteFile(outside, []byte("ipk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateLocalUploadPath(outside); err == nil {
		t.Fatal("staged path outside the upload directory was accepted")
	}
	symlink := filepath.Join(extensionUploadRoot, "fedcba9876543210fedcba9876543210.upload")
	if err := os.Symlink(valid, symlink); err != nil {
		t.Fatal(err)
	}
	if err := validateLocalUploadPath(symlink); err == nil {
		t.Fatal("staged symlink was accepted")
	}
}

func TestExtensionDependenciesAllowOnlyPlatformPackages(t *testing.T) {
	for _, value := range []string{
		"",
		"onekvm-plugin-manager",
		"onekvm-core, onekvm-plugin-manager",
		"onekvm-core (>= 0.1.0-r1), onekvm-plugin-manager",
		"libcrypto3 (>= 3.5.6), libjson-c5, libstdc++6, libsystemd0, musl",
	} {
		if err := validateExtensionDependencies(value); err != nil {
			t.Fatalf("platform dependencies %q rejected: %v", value, err)
		}
	}

	for _, value := range []string{
		"libprivate",
		"onekvm-core | libprivate",
		"onekvm-core (>= 1.0) | libprivate",
		"onekvm-core (>= 1.0), onekvm-core",
		"onekvm-core (any 1.0)",
		"onekvm-core (>= ../bad)",
		"onekvm-core,",
		"onekvm-core, onekvm-core",
	} {
		if err := validateExtensionDependencies(value); err == nil {
			t.Fatalf("unsupported dependencies %q accepted", value)
		}
	}
}

func TestExtensionDependenciesAcceptBundledPrivatePackages(t *testing.T) {
	dependencies, err := parsePackageDependencies("onekvm-extension-vnc-runtime (= 1.0.0), libgcc1")
	if err != nil {
		t.Fatal(err)
	}
	if err := validatePackageDependencies(dependencies, map[string]bool{"onekvm-extension-vnc-runtime": true}); err != nil {
		t.Fatal(err)
	}
	if err := validatePackageDependencies(dependencies, nil); err == nil {
		t.Fatal("private dependency was accepted outside an IPKS bundle")
	}
}

func TestDecodeIPKSManifest(t *testing.T) {
	valid := []byte(`{"format":"onekvm-ipks","version":1,"root":"onekvm-extension-vnc","packages":[{"file":"onekvm-extension-vnc_1.1.0.ipk","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]}`)
	value, err := decodeIPKSManifest(valid)
	if err != nil {
		t.Fatal(err)
	}
	if value.Root != "onekvm-extension-vnc" || len(value.Packages) != 1 {
		t.Fatalf("manifest = %+v", value)
	}
	for _, invalid := range [][]byte{
		[]byte(`{"format":"onekvm-ipks","version":2,"root":"onekvm-extension-vnc","packages":[{}]}`),
		[]byte(`{"format":"onekvm-ipks","version":1,"root":"vnc","packages":[{}]}`),
		[]byte(`{"format":"onekvm-ipks","version":1,"root":"onekvm-extension-vnc","packages":[],"extra":true}`),
	} {
		if _, err := decodeIPKSManifest(invalid); err == nil {
			t.Fatalf("invalid IPKS manifest accepted: %s", invalid)
		}
	}
}

func TestBundledDependencyPayloadStaysInsideExtension(t *testing.T) {
	root := "data/onekvm/apps/vnc/1.0.0"
	valid := makeTarGzip(t, []tarFixture{
		{name: "./data/onekvm/apps/vnc/1.0.0/lib/libvnc.so", body: "library", mode: 0644},
	})
	if err := inspectDependencyData(valid, root); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{
		makeTarGzip(t, []tarFixture{{name: "./usr/lib/libvnc.so", body: "escape", mode: 0644}}),
		makeTarGzip(t, []tarFixture{{name: "./data/onekvm/apps/vnc/1.0.0/manifest.json", body: "{}", mode: 0644}}),
	} {
		if err := inspectDependencyData(invalid, root); err == nil {
			t.Fatal("unsafe bundled dependency payload was accepted")
		}
	}
}

func TestBundledKernelDependenciesAreStrictlyScoped(t *testing.T) {
	release := "5.10.4-onekvm-test"
	module := makeTarGzip(t, []tarFixture{
		{name: "./usr/lib/modules/" + release + "/kernel/drivers/net/tun.ko", body: "module", mode: 0644},
		{name: "./etc/modules-load.d/onekvm-tun.conf", body: "tun\n", mode: 0644},
	})
	if actual, err := inspectKernelDependencyData("onekvm-kernel-module-tun", module); err != nil || actual != release {
		t.Fatalf("valid kernel module package rejected: release=%q err=%v", actual, err)
	}
	metadata := makeTarGzip(t, []tarFixture{
		{name: "./usr/lib/modules/" + release + "/modules.dep", body: "", mode: 0644},
		{name: "./usr/lib/modules/" + release + "/onekvm-build-id", body: "test\n", mode: 0644},
	})
	if actual, err := inspectKernelDependencyData(kernelModulesBasePackage, metadata); err != nil || actual != release {
		t.Fatalf("valid kernel metadata package rejected: release=%q err=%v", actual, err)
	}

	invalid := []struct {
		name string
		data []byte
	}{
		{name: "system escape", data: makeTarGzip(t, []tarFixture{
			{name: "./usr/bin/modprobe", body: "escape", mode: 0755},
		})},
		{name: "mismatched load entry", data: makeTarGzip(t, []tarFixture{
			{name: "./usr/lib/modules/" + release + "/kernel/drivers/net/tun.ko", body: "module", mode: 0644},
			{name: "./etc/modules-load.d/onekvm-tun.conf", body: "wireguard\n", mode: 0644},
		})},
	}
	for _, fixture := range invalid {
		if _, err := inspectKernelDependencyData("onekvm-kernel-module-tun", fixture.data); err == nil {
			t.Fatalf("unsafe kernel dependency %s was accepted", fixture.name)
		}
	}
}

func TestManifestKernelModules(t *testing.T) {
	valid := strings.Replace(string(validV2Manifest(t)), `"kind":"protocol"`, `"kind":"service"`, 1)
	valid = strings.Replace(valid, `"permissions"`, `"kernel_modules":["tun"],"permissions"`, 1)
	value, err := decodeManifest([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if len(value.KernelModules) != 1 || value.KernelModules[0] != "tun" {
		t.Fatalf("kernel_modules = %#v", value.KernelModules)
	}
	for _, modules := range []string{`["../tun"]`, `["tun","tun"]`} {
		invalid := strings.Replace(valid, `["tun"]`, modules, 1)
		if _, err := decodeManifest([]byte(invalid)); err == nil {
			t.Fatalf("invalid kernel_modules %s accepted", modules)
		}
	}
}

func TestInspectIPKSWithPrivateDependency(t *testing.T) {
	architecture := runtimeArchitecture()
	manifestJSON := fmt.Sprintf(`{"id":"smoke","version":"1.0.0","api_version":1,"architecture":%q,"entrypoint":"bin/smoke","permissions":[],"healthcheck":{"type":"exec","command":["bin/smoke"],"timeout_seconds":5}}`, architecture)
	rootData := makeTarGzip(t, []tarFixture{
		{name: "./data/onekvm/apps/smoke/1.0.0/manifest.json", body: manifestJSON, mode: 0644},
		{name: "./data/onekvm/apps/smoke/1.0.0/bin/smoke", body: "#!/bin/sh\n", mode: 0755},
	})
	dependencyData := makeTarGzip(t, []tarFixture{
		{name: "./data/onekvm/apps/smoke/1.0.0/lib/runtime.so", body: "runtime", mode: 0644},
	})
	rootIPK := makeTestIPK(t, "onekvm-extension-smoke", "1.0.0", architecture,
		"onekvm-extension-smoke-runtime (= 1.0.0), onekvm-core", rootData)
	dependencyIPK := makeTestIPK(t, "onekvm-extension-smoke-runtime", "1.0.0", architecture, "", dependencyData)
	rootFilename := "onekvm-extension-smoke_1.0.0.ipk"
	dependencyFilename := "onekvm-extension-smoke-runtime_1.0.0.ipk"
	rootHash := sha256.Sum256(rootIPK)
	dependencyHash := sha256.Sum256(dependencyIPK)
	bundleJSON := fmt.Sprintf(`{"format":"onekvm-ipks","version":1,"root":"onekvm-extension-smoke","packages":[{"file":%q,"sha256":"%x"},{"file":%q,"sha256":"%x"}]}`,
		rootFilename, rootHash, dependencyFilename, dependencyHash)
	bundle := makeTarGzip(t, []tarFixture{
		{name: "bundle.json", body: bundleJSON, mode: 0644},
		{name: "packages/" + rootFilename, body: string(rootIPK), mode: 0644},
		{name: "packages/" + dependencyFilename, body: string(dependencyIPK), mode: 0644},
	})
	bundlePath := filepath.Join(t.TempDir(), "smoke.ipks")
	if err := os.WriteFile(bundlePath, bundle, 0600); err != nil {
		t.Fatal(err)
	}

	value, err := inspectIPKS(bundlePath, t.TempDir(), map[string]bool{architecture: true})
	if err != nil {
		t.Fatal(err)
	}
	if value.Root.Name != "onekvm-extension-smoke" || len(value.Paths) != 2 ||
		filepath.Base(value.Paths[0]) != dependencyFilename || filepath.Base(value.Paths[1]) != rootFilename {
		t.Fatalf("unexpected inspected bundle: root=%q paths=%v", value.Root.Name, value.Paths)
	}
}

func TestLocalPackageContentsListsBundledDependenciesAndInstalledVersions(t *testing.T) {
	useTestManagerRoots(t)
	command := filepath.Join(t.TempDir(), "opkg")
	writeTestFile(t, command, `#!/bin/sh
name=
for argument in "$@"; do name="$argument"; done
if [ "$name" = "onekvm-extension-smoke-runtime" ]; then
	printf '%s\n' \
		'Package: onekvm-extension-smoke-runtime' \
		'Version: 0.9.0' \
		'Architecture: test' \
		'Status: install ok installed'
fi
`)
	if err := os.Chmod(command, 0o755); err != nil {
		t.Fatal(err)
	}
	oldCommand := opkgCommand
	opkgCommand = command
	t.Cleanup(func() { opkgCommand = oldCommand })

	root := packageInfo{Name: "onekvm-extension-smoke", Version: "1.0.0", Architecture: "test"}
	contents := localPackageContents(inspectedLocalUpload{
		info: root,
		packages: map[string]packageInfo{
			root.Name:                        root,
			"onekvm-extension-smoke-runtime": {Name: "onekvm-extension-smoke-runtime", Version: "1.0.0", Architecture: "test"},
		},
	})
	if len(contents) != 2 || !contents[0].Root || contents[0].Name != root.Name || contents[0].Installed ||
		contents[1].Name != "onekvm-extension-smoke-runtime" || !contents[1].Installed || contents[1].InstalledVersion != "0.9.0" {
		t.Fatalf("package contents = %#v", contents)
	}
}

func TestValidateFeeds(t *testing.T) {
	directory := t.TempDir()
	trusted := filepath.Join(directory, "trusted")
	feeds := filepath.Join(directory, "feeds")
	writeTestFile(t, trusted, "https://updates.example.test/onekvm/\n")
	writeTestFile(t, feeds, "src/gz onekvm-metadata https://updates.example.test/onekvm/all\nsrc/gz extensions https://updates.example.test/onekvm/x86-64-v3\n")
	policy, err := loadFeedPolicy(feeds, trusted)
	if err != nil {
		t.Fatal(err)
	}
	if policy.metadataList != "onekvm-metadata" {
		t.Fatalf("unexpected metadata list: %q", policy.metadataList)
	}
	writeTestFile(t, feeds, "src/gz extensions https://updates.example.test/evil\n")
	if _, err := loadFeedPolicy(feeds, trusted); err == nil {
		t.Fatal("feed outside trusted path was accepted")
	}
	writeTestFile(t, feeds, "src/gz extensions https://updates.example.test/onekvm/../evil\n")
	if _, err := loadFeedPolicy(feeds, trusted); err == nil {
		t.Fatal("traversing feed URL was accepted")
	}
	writeTestFile(t, feeds, "option check_signature 0\n")
	if _, err := loadFeedPolicy(feeds, trusted); err == nil {
		t.Fatal("opkg option injection was accepted")
	}
}

func TestInstallRejectsLocalIPK(t *testing.T) {
	if err := runCLI([]string{"install", "/tmp/extension.ipk"}); err == nil {
		t.Fatal("local IPK path was accepted")
	}
}

func TestValidateFeedFreshness(t *testing.T) {
	directory := t.TempDir()
	config := filepath.Join(directory, "feeds.conf")
	lists := filepath.Join(directory, "lists")
	if err := os.Mkdir(lists, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, config, "src/gz onekvm-metadata https://updates.example.test/all\n")
	metadata := "Package: onekvm-feed-metadata\nVersion: 1.0\nArchitecture: all\nX-OneKVM-Feed-Valid-Until: 2026-08-01T00:00:00Z\n"
	writeTestFile(t, filepath.Join(lists, "onekvm-metadata"), metadata)
	now := time.Date(2026, 7, 28, 0, 0, 0, 0, time.UTC)
	if err := validateFeedFreshness("onekvm-metadata", lists, now); err != nil {
		t.Fatal(err)
	}
	if err := validateFeedFreshness("onekvm-metadata", lists, now.Add(7*24*time.Hour)); err == nil {
		t.Fatal("expired feed metadata was accepted")
	}
	writeTestFile(t, config, "src/gz packages https://updates.example.test/all\n")
	trusted := filepath.Join(directory, "trusted")
	writeTestFile(t, trusted, "https://updates.example.test/\n")
	if _, err := loadFeedPolicy(config, trusted); err == nil {
		t.Fatal("feed without signed metadata source was accepted")
	}
}

type tarFixture struct {
	name string
	body string
	mode int64
}

func makeTarGzip(t *testing.T, fixtures []tarFixture) []byte {
	t.Helper()
	var output bytes.Buffer
	gzipWriter := gzip.NewWriter(&output)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, fixture := range fixtures {
		header := &tar.Header{Name: fixture.name, Mode: fixture.mode, Size: int64(len(fixture.body)), Typeflag: tar.TypeReg}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write([]byte(fixture.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func makeTestIPK(t *testing.T, name, version, architecture, dependencies string, data []byte) []byte {
	t.Helper()
	control := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\n", name, version, architecture)
	if dependencies != "" {
		control += "Depends: " + dependencies + "\n"
	}
	controlArchive := makeTarGzip(t, []tarFixture{{name: "./control", body: control, mode: 0644}})
	members := []struct {
		name string
		data []byte
	}{
		{name: "debian-binary", data: []byte("2.0\n")},
		{name: "control.tar.gz", data: controlArchive},
		{name: "data.tar.gz", data: data},
	}
	var output bytes.Buffer
	output.WriteString("!<arch>\n")
	for _, member := range members {
		fmt.Fprintf(&output, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", member.name+"/", 0, 0, 0, 0644, len(member.data))
		output.Write(member.data)
		if len(member.data)%2 != 0 {
			output.WriteByte('\n')
		}
	}
	return output.Bytes()
}

func writeTestFile(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func validV2Manifest(t *testing.T) []byte {
	t.Helper()
	return []byte(fmt.Sprintf(`{
  "id":"vnc","i18n":{"default":{"name":"VNC","description":"Remote framebuffer access for OneKVM."}},
  "icon":{"source":"lucide","name":"monitor"},
  "version":"1.0.0","api_version":2,
  "architecture":%q,"kind":"protocol","entrypoint":"bin/vnc",
  "author":"OneKVM","homepage":"https://github.com/onekvm/onekvm-extension-vnc",
  "permissions":["network"],"capabilities":["video.mjpeg","hid"],
  "services":[{"id":"server","i18n":{"default":{"name":"VNC server","description":"Remote framebuffer service."}}}],
  "page":{"title":"VNC console","entrypoint":"web/index.html"},
  "settings_schema":{"type":"object","additionalProperties":false,
    "required":["service_enabled","listen_address","port","password","fps"],"properties":{
      "service_enabled":{"type":"boolean","title":"VNC server","i18n":{"default":"VNC server","zh":"VNC 服务"},"default":true},
      "listen_address":{"type":"string","title":"Listen address","i18n":{"default":"Listen address","zh":"监听地址"},"format":"address","default":"0.0.0.0","maxLength":64},
      "port":{"type":"integer","title":"Port","i18n":{"default":"Port","zh":"端口"},"default":5900,"minimum":1,"maximum":65535},
      "password":{"type":"string","title":"Password","i18n":{"default":"Password","zh":"密码"},"format":"password","default":"","maxLength":8},
      "fps":{"type":"integer","title":"Frame rate","i18n":{"default":"Frame rate","zh":"帧率"},"default":60,"minimum":1,"maximum":60}
    }},
  "secret_fields":["/password"],
  "resource_limits":{"memory_max":"32M","cpu_quota":"50%%","tasks_max":32,"limit_nofile":128},
  "healthcheck":{"type":"exec","command":["bin/vnc","--health"],"timeout_seconds":5}
}`, runtimeArchitecture()))
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func useTestManagerRoots(t *testing.T) {
	t.Helper()
	root := t.TempDir()
	oldApps, oldData := appsRoot, appDataRoot
	oldConfig, oldRuntime := pluginConfigRoot, pluginRuntimeRoot
	oldLegacyConfig, oldLegacyState := legacyConfigRoot, legacyStateRoot
	oldFeedConfig, oldTrustedFeeds, oldListsRoot, oldCacheRoot, oldTmpRoot := feedConfig, trustedFeeds, opkgListsRoot, opkgCacheRoot, opkgTmpRoot
	oldMachineProfile, oldMachineHardware, oldSystemPluginsRoot := machineProfile, machineHardware, systemPluginsRoot
	oldLock, oldSystemctl, oldSystemdRun, oldRuntimeIDs := managerLock, systemctlCommand, systemdRunCommand, runtimeIDs
	oldTransientUnits, oldRuntimeUnits := systemdTransientUnitRoot, systemdRuntimeUnitRoot
	appsRoot = filepath.Join(root, "apps")
	appDataRoot = filepath.Join(root, "app-data")
	pluginConfigRoot = filepath.Join(root, "etc", "extensions")
	pluginRuntimeRoot = filepath.Join(root, "run", "extensions")
	legacyConfigRoot = filepath.Join(root, "var", "extensions", "config")
	legacyStateRoot = filepath.Join(root, "var", "extensions", "state")
	feedConfig = filepath.Join(root, "feeds.conf")
	trustedFeeds = filepath.Join(root, "trusted-feeds")
	opkgListsRoot = filepath.Join(root, "lists")
	opkgCacheRoot = filepath.Join(root, "cache")
	opkgTmpRoot = filepath.Join(root, "tmp")
	machineProfile = filepath.Join(root, "machine.json")
	machineHardware = filepath.Join(root, "hardware.json")
	systemPluginsRoot = filepath.Join(root, "system-plugins")
	managerLock = filepath.Join(root, "run", "manager.lock")
	systemctlCommand = "/bin/false"
	systemdRunCommand = "/bin/false"
	systemdTransientUnitRoot = filepath.Join(root, "run", "systemd", "transient")
	systemdRuntimeUnitRoot = filepath.Join(root, "run", "systemd", "system")
	runtimeIDs = func(string) (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	t.Cleanup(func() {
		appsRoot, appDataRoot = oldApps, oldData
		pluginConfigRoot, pluginRuntimeRoot = oldConfig, oldRuntime
		legacyConfigRoot, legacyStateRoot = oldLegacyConfig, oldLegacyState
		feedConfig, trustedFeeds, opkgListsRoot, opkgCacheRoot, opkgTmpRoot = oldFeedConfig, oldTrustedFeeds, oldListsRoot, oldCacheRoot, oldTmpRoot
		machineProfile = oldMachineProfile
		machineHardware = oldMachineHardware
		systemPluginsRoot = oldSystemPluginsRoot
		managerLock, systemctlCommand, systemdRunCommand, runtimeIDs = oldLock, oldSystemctl, oldSystemdRun, oldRuntimeIDs
		systemdTransientUnitRoot, systemdRuntimeUnitRoot = oldTransientUnits, oldRuntimeUnits
	})
}

func configureTestFeed(t *testing.T, manifestData []byte) {
	t.Helper()
	if err := os.MkdirAll(opkgListsRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, trustedFeeds, "https://updates.example.test/onekvm/\n")
	writeTestFile(t, feedConfig, "src/gz onekvm-metadata https://updates.example.test/onekvm/all\nsrc/gz extensions https://updates.example.test/onekvm/test\n")
	writeTestFile(t, filepath.Join(opkgListsRoot, "onekvm-metadata"), "Package: onekvm-feed-metadata\nVersion: 1.0\nArchitecture: all\nX-OneKVM-Feed-Valid-Until: 2038-01-01T00:00:00Z\n")
	value, err := decodeManifest(manifestData)
	if err != nil {
		t.Fatal(err)
	}
	metadata := base64.StdEncoding.EncodeToString(manifestData)
	packages := fmt.Sprintf("Package: onekvm-extension-%s\nVersion: %s-r0\nArchitecture: tuned-%s\nX-OneKVM-Extension-Version: %s\nX-OneKVM-Extension-Manifest: %s\n",
		value.ID, value.Version, value.Architecture, value.Version, metadata)
	writeTestFile(t, filepath.Join(opkgListsRoot, "extensions"), packages)
}

func installTestExtension(t *testing.T, id, version string, manifestData []byte) {
	t.Helper()
	root := filepath.Join(appsRoot, id, version)
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "manifest.json"), manifestData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "vnc"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	value, err := decodeManifest(manifestData)
	if err != nil {
		t.Fatal(err)
	}
	if value.Page != nil {
		name := filepath.Join(root, filepath.FromSlash(value.Page.Entrypoint))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("<!doctype html><title>VNC</title>"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
