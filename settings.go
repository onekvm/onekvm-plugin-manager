package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

const settingsOutputFile = "settings-output.json"

func defaultSettings(schema settingsSchema) (map[string]any, error) {
	settings := make(map[string]any)
	for name, property := range schema.Properties {
		if len(property.Default) == 0 {
			continue
		}
		var value any
		if err := json.Unmarshal(property.Default, &value); err != nil {
			return nil, err
		}
		settings[name] = value
	}
	return settings, nil
}

func loadSettings(extension installedExtension) (map[string]any, error) {
	state, err := readState(extension.Manifest.ID)
	if err != nil {
		return nil, err
	}
	return settingsForState(extension, state)
}

// settingsForState avoids reading and decoding the persistent extension state
// a second time in the lifecycle host.  The host already loaded that exact
// state to validate the revision and enabled flag for the current dispatch.
func settingsForState(extension installedExtension, state pluginState) (map[string]any, error) {
	settings, err := defaultSettings(extension.Manifest.SettingsSchema)
	if err != nil {
		return nil, err
	}
	for key, value := range state.Settings {
		if property, ok := extension.Manifest.SettingsSchema.Properties[key]; ok && property.ReadOnly {
			continue
		}
		settings[key] = value
	}
	if err := validateSettings(extension.Manifest.SettingsSchema, settings); err != nil {
		return nil, err
	}
	return settings, nil
}

// mergeSettingsOutput overlays values produced by an extension onto read-only
// schema properties. Extensions cannot use this channel to alter configurable
// settings; the output is only exposed by detail/list APIs for UI rendering.
func mergeSettingsOutput(extension installedExtension, settings map[string]any) error {
	path := filepath.Join(appDataRoot, extension.Manifest.ID, settingsOutputFile)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	// Runtime output is advisory metadata for read-only UI fields.  A legacy
	// extension may have made its data directory private before the host had a
	// chance to repair ownership and modes.  Do not make the whole plugin detail
	// endpoint unavailable in that transient state; retain the schema defaults
	// until the next successful lifecycle reconciliation repairs the output.
	if os.IsPermission(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read extension settings output: %w", err)
	}
	if len(data) > 64<<10 {
		return fmt.Errorf("extension settings output exceeds 64 KiB")
	}
	var output map[string]any
	if err := json.Unmarshal(data, &output); err != nil {
		return fmt.Errorf("decode extension settings output: %w", err)
	}
	for name, value := range output {
		property, ok := extension.Manifest.SettingsSchema.Properties[name]
		if !ok {
			return fmt.Errorf("extension settings output contains unknown setting %q", name)
		}
		if !property.ReadOnly {
			return fmt.Errorf("extension settings output contains writable setting %q", name)
		}
		if err := validateSettingValue(name, property, value); err != nil {
			return fmt.Errorf("extension settings output %s: %w", name, err)
		}
		settings[name] = value
	}
	if err := validateSettings(extension.Manifest.SettingsSchema, settings); err != nil {
		return fmt.Errorf("validate extension settings output: %w", err)
	}
	return nil
}

func repairSettingsOutputPermissions() error {
	entries, err := os.ReadDir(appDataRoot)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !idPattern.MatchString(entry.Name()) {
			continue
		}
		if err := repairSettingsOutputPermission(entry.Name()); err != nil {
			return err
		}
	}
	return nil
}

func repairSettingsOutputPermission(id string) error {
	path := filepath.Join(appDataRoot, id, settingsOutputFile)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("extension settings output for %s is not a regular file", id)
	}
	_, gid, err := runtimeIDs("onekvm-extension")
	if err != nil {
		return err
	}
	if err := os.Chown(path, -1, gid); err != nil {
		return fmt.Errorf("set extension settings output group for %s: %w", id, err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		return fmt.Errorf("set extension settings output mode for %s: %w", id, err)
	}
	return nil
}

func validateSettings(schema settingsSchema, settings map[string]any) error {
	for name := range settings {
		if _, ok := schema.Properties[name]; !ok {
			return fmt.Errorf("unknown setting %q", name)
		}
	}
	for _, name := range schema.Required {
		if _, ok := settings[name]; !ok {
			return fmt.Errorf("required setting %q is missing", name)
		}
	}
	for name, value := range settings {
		if err := validateSettingValue(name, schema.Properties[name], value); err != nil {
			return fmt.Errorf("setting %s: %w", name, err)
		}
	}
	for name, property := range schema.Properties {
		if !settingConditionMatches(property.RequiredWhen, settings) {
			continue
		}
		value, present := settings[name]
		if !present || value == "" {
			return fmt.Errorf("setting %s is required by %s", name, property.RequiredWhen.Field)
		}
	}
	return nil
}

func settingConditionMatches(condition *settingCondition, settings map[string]any) bool {
	if condition == nil {
		return false
	}
	actual, present := settings[condition.Field]
	if !present {
		return false
	}
	var expected any
	if json.Unmarshal(condition.Equals, &expected) != nil {
		return false
	}
	return reflect.DeepEqual(actual, expected)
}

func validateSettingValue(_ string, property settingProperty, value any) error {
	switch property.Type {
	case "string":
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("must be a string")
		}
		if property.MaxLength != nil && len(text) > *property.MaxLength {
			return fmt.Errorf("exceeds maxLength %d", *property.MaxLength)
		}
	case "integer", "number":
		number, ok := value.(float64)
		if !ok || math.IsNaN(number) || math.IsInf(number, 0) {
			return fmt.Errorf("must be a number")
		}
		if property.Type == "integer" && math.Trunc(number) != number {
			return fmt.Errorf("must be an integer")
		}
		if property.Minimum != nil && number < *property.Minimum {
			return fmt.Errorf("must be at least %v", *property.Minimum)
		}
		if property.Maximum != nil && number > *property.Maximum {
			return fmt.Errorf("must be at most %v", *property.Maximum)
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("must be a boolean")
		}
	default:
		return fmt.Errorf("has unsupported type %q", property.Type)
	}
	if len(property.Enum) != 0 {
		for _, encoded := range property.Enum {
			var candidate any
			if json.Unmarshal(encoded, &candidate) == nil && reflect.DeepEqual(value, candidate) {
				return nil
			}
		}
		return fmt.Errorf("must be one of the declared enum values")
	}
	return nil
}

func applySettingsUpdate(extension installedExtension, current, update map[string]any) (map[string]any, error) {
	result := make(map[string]any, len(current)+len(update))
	for key, value := range current {
		result[key] = value
	}
	for key, value := range update {
		property, ok := extension.Manifest.SettingsSchema.Properties[key]
		if !ok {
			return nil, fmt.Errorf("unknown setting %q", key)
		}
		if property.ReadOnly {
			return nil, fmt.Errorf("setting %q is read-only", key)
		}
		result[key] = value
	}
	if err := validateSettings(extension.Manifest.SettingsSchema, result); err != nil {
		return nil, err
	}
	return result, nil
}

func writeRuntimeSettings(id string, settings map[string]any) error {
	if err := prepareRuntimeDirs(id); err != nil {
		return err
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	directory := filepath.Join(pluginRuntimeRoot, id)
	destination := filepath.Join(directory, "config.json")
	// Public methods commonly run many times without changing configuration.
	// Avoid an atomic rewrite plus fsync/chown/rename on every invocation when
	// the runtime copy already contains the same deterministic JSON document.
	if current, readErr := os.ReadFile(destination); readErr == nil && bytes.Equal(current, data) {
		return nil
	} else if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	temporary, err := os.CreateTemp(directory, ".config-")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(0600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	uid, gid, err := runtimeIDs("onekvm-extension")
	if err != nil {
		return err
	}
	if err := os.Chown(name, uid, gid); err != nil {
		return err
	}
	return os.Rename(name, destination)
}

func redactSettings(value manifest, settings map[string]any) (map[string]any, []string) {
	result := make(map[string]any, len(settings))
	for key, setting := range settings {
		result[key] = setting
	}
	var configured []string
	for _, pointer := range value.SecretFields {
		name := strings.TrimPrefix(pointer, "/")
		if secret, ok := result[name].(string); ok && secret != "" {
			configured = append(configured, pointer)
		}
		delete(result, name)
	}
	sort.Strings(configured)
	return result, configured
}
