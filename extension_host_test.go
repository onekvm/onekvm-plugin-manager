package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestControllerManifestContract(t *testing.T) {
	var document map[string]any
	if err := json.Unmarshal(validV2Manifest(t), &document); err != nil {
		t.Fatal(err)
	}
	document["kind"] = "service"
	document["capabilities"] = []any{}
	document["controller"] = map[string]any{
		"runtime": "executable", "entrypoint": "bin/vnc",
		"arguments": []any{"--controller"}, "timeout_seconds": float64(10),
	}
	document["methods"] = map[string]any{"off": map[string]any{"available_when_disabled": true}}
	data, _ := json.Marshal(document)
	value, err := decodeManifest(data)
	if err != nil {
		t.Fatal(err)
	}
	if value.Controller == nil || value.Controller.Runtime != "executable" || !value.Methods["off"].AvailableWhenDisabled {
		t.Fatalf("controller manifest = %#v", value)
	}

	document["lifecycle"] = map[string]any{"disable": []any{"bin/vnc", "--off"}}
	data, _ = json.Marshal(document)
	if _, err := decodeManifest(data); err == nil {
		t.Fatal("controller and legacy lifecycle hooks were accepted together")
	}
}

func TestPluginHelperUnitName(t *testing.T) {
	if got, want := extensionHelperUnit("nanokvm-oled"), "onekvm-extension-nanokvm-oled-helper.service"; got != want {
		t.Fatalf("helper unit = %q, want %q", got, want)
	}
}

func TestPluginHelperDelegatesOnlyItsOwnCgroup(t *testing.T) {
	arguments := extensionHelperSandboxArguments(installedExtension{Manifest: manifest{ID: "nanokvm-oled"}})
	if !slices.Contains(arguments, "--property=Delegate=yes") {
		t.Fatalf("helper sandbox does not delegate its cgroup: %v", arguments)
	}
	if !slices.Contains(arguments, "--property=ProtectControlGroups=no") ||
		slices.Contains(arguments, "--property=ProtectControlGroups=yes") {
		t.Fatalf("helper sandbox keeps delegated cgroup read-only: %v", arguments)
	}
}

func TestSteadyStateMissingHelperSkipsSystemdCommands(t *testing.T) {
	useTestManagerRoots(t)
	if err := stopExtensionHelper("nanokvm-oled"); err != nil {
		t.Fatalf("missing helper required systemctl: %v", err)
	}
	if err := stopLegacyExtensionUnit("nanokvm-oled"); err != nil {
		t.Fatalf("missing legacy unit required systemctl: %v", err)
	}
	if err := stopLegacyControllerUnits("nanokvm-oled"); err != nil {
		t.Fatalf("missing legacy controller units required systemctl: %v", err)
	}
}

func TestControllerPlanSchema(t *testing.T) {
	var plan controllerPlan
	data := []byte(`{"actions":[{"type":"ensure","name":"display","command":["bin/oled"],"restart":"on-failure"}],"response":{"ok":true}}`)
	if err := json.Unmarshal(data, &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.Actions) != 1 || plan.Actions[0].Type != "ensure" || !strings.Contains(string(plan.Response), `"ok":true`) {
		t.Fatalf("plan = %#v", plan)
	}
}

func TestApplyConfigRejectsInvalidSettingsPayloadBeforeMutation(t *testing.T) {
	object := &extensionHostObject{host: &extensionHost{}}
	if dbusErr := object.ApplyConfig("nanokvm-oled", 1, "not-json", nil); dbusErr == nil {
		t.Fatal("invalid settings payload was accepted")
	}
}
