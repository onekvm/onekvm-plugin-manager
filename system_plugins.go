package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// systemPluginRegistration describes a platform-owned plugin. Unlike an
// extension, it is installed by the immutable system image and cannot be
// enabled, disabled, or removed through the extension lifecycle manager.
type systemPluginRegistration struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Description    string            `json:"description,omitempty"`
	I18n           manifestI18n      `json:"i18n,omitempty"`
	Kind           string            `json:"kind"`
	Version        string            `json:"version"`
	Capabilities   []string          `json:"capabilities,omitempty"`
	Icon           *pageIcon         `json:"icon,omitempty"`
	Page           *extensionPage    `json:"page,omitempty"`
	Unit           string            `json:"unit"`
	SettingsSchema settingsSchema    `json:"settings_schema,omitempty"`
	DBus           *systemPluginDBus `json:"dbus,omitempty"`
}

type systemPluginDBus struct {
	BusName        string `json:"bus_name"`
	ObjectPath     string `json:"object_path"`
	Interface      string `json:"interface"`
	GetSettings    string `json:"get_settings"`
	UpdateSettings string `json:"update_settings"`
}

var systemPluginUnitPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,126}\.service$`)

func loadSystemPlugins() (map[string]systemPluginRegistration, error) {
	entries, err := os.ReadDir(systemPluginsRoot)
	if os.IsNotExist(err) {
		return map[string]systemPluginRegistration{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read system plugin registrations: %w", err)
	}
	result := make(map[string]systemPluginRegistration)
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(systemPluginsRoot, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read system plugin registration %s: %w", entry.Name(), err)
		}
		var registration systemPluginRegistration
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&registration); err != nil {
			return nil, fmt.Errorf("decode system plugin registration %s: %w", entry.Name(), err)
		}
		if registration.SettingsSchema.Type == "" {
			registration.SettingsSchema = settingsSchema{Type: "object", Properties: map[string]settingProperty{}}
		}
		if registration.Page != nil && registration.Page.Renderer == "" {
			registration.Page.Renderer = "html"
		}
		for name, property := range registration.SettingsSchema.Properties {
			if len(property.I18n) != 0 {
				if _, ok := property.I18n["default"]; !ok {
					property.I18n["default"] = property.Title
					registration.SettingsSchema.Properties[name] = property
				}
			}
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			return nil, fmt.Errorf("system plugin registration %s contains trailing JSON", entry.Name())
		}
		if err := validateSystemPlugin(registration); err != nil {
			return nil, fmt.Errorf("validate system plugin registration %s: %w", entry.Name(), err)
		}
		if err := validateSystemPluginAssets(registration); err != nil {
			return nil, fmt.Errorf("validate system plugin registration %s assets: %w", entry.Name(), err)
		}
		if _, duplicate := result[registration.ID]; duplicate {
			return nil, fmt.Errorf("duplicate system plugin id %q", registration.ID)
		}
		result[registration.ID] = registration
	}
	return result, nil
}

func validateSystemPlugin(value systemPluginRegistration) error {
	if !idPattern.MatchString(value.ID) {
		return fmt.Errorf("invalid id %q", value.ID)
	}
	if !versionPattern.MatchString(value.Version) {
		return fmt.Errorf("invalid version %q", value.Version)
	}
	if strings.TrimSpace(value.Name) == "" || strings.TrimSpace(value.Kind) == "" {
		return fmt.Errorf("name and kind are required")
	}
	if !systemPluginUnitPattern.MatchString(value.Unit) {
		return fmt.Errorf("invalid service unit %q", value.Unit)
	}
	if value.Icon != nil && (value.Icon.Source != "lucide" || !lucideIconPattern.MatchString(value.Icon.Name)) {
		return fmt.Errorf("system plugins require a valid Lucide icon")
	}
	if err := validateExtensionPage(value.Page); err != nil {
		return err
	}
	if translation, ok := value.I18n["default"]; ok && strings.TrimSpace(translation.Name) == "" {
		return fmt.Errorf("default translation name is empty")
	}
	if err := validateSettingsSchema(value.SettingsSchema, nil); err != nil {
		return err
	}
	if value.DBus != nil {
		endpoint := value.DBus
		if strings.TrimSpace(endpoint.BusName) == "" || !dbus.ObjectPath(endpoint.ObjectPath).IsValid() ||
			strings.TrimSpace(endpoint.Interface) == "" || strings.TrimSpace(endpoint.GetSettings) == "" ||
			strings.TrimSpace(endpoint.UpdateSettings) == "" {
			return fmt.Errorf("system plugin D-Bus settings endpoint is incomplete")
		}
		if len(value.SettingsSchema.Properties) == 0 {
			return fmt.Errorf("system plugin D-Bus settings require a settings schema")
		}
	}
	return nil
}

func validateSystemPluginAssets(value systemPluginRegistration) error {
	if value.Page == nil {
		return nil
	}
	root := filepath.Join(systemPluginsRoot, value.ID, value.Version)
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("system plugin asset root: %w", err)
	}
	validateFile := func(relative string) (string, error) {
		name := filepath.Join(root, filepath.FromSlash(relative))
		resolved, err := filepath.EvalSymlinks(name)
		if err != nil || !withinRoot(resolvedRoot, resolved) {
			return "", fmt.Errorf("system plugin asset %s is missing or escapes its root", relative)
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() {
			return "", fmt.Errorf("system plugin asset %s is not a regular file", relative)
		}
		return resolved, nil
	}
	pagePath, err := validateFile(value.Page.Entrypoint)
	if err != nil {
		return err
	}
	if value.Page.Renderer == "layout" {
		data, err := os.ReadFile(pagePath)
		if err != nil {
			return err
		}
		if _, err := decodeLayout(data, value.SettingsSchema); err != nil {
			return fmt.Errorf("system plugin layout page: %w", err)
		}
	}
	if value.Page.Icon != nil && value.Page.Icon.Source == "custom" {
		if _, err := validateFile(value.Page.Icon.Path); err != nil {
			return err
		}
	}
	return nil
}

func systemPluginSummaries(values map[string]systemPluginRegistration) []catalogSummary {
	result := make([]catalogSummary, 0, len(values))
	for _, value := range values {
		result = append(result, value.summary())
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

func (p systemPluginRegistration) summary() catalogSummary {
	running := exec.Command(systemctlCommand, "is-active", "--quiet", p.Unit).Run() == nil
	enabled := exec.Command(systemctlCommand, "is-enabled", "--quiet", p.Unit).Run() == nil
	services := []catalogService{{
		ID: "main", Name: p.Name, Description: p.Description, I18n: p.I18n,
		Unit: p.Unit, Running: running, Enabled: enabled,
	}}
	icon := p.Icon
	if icon == nil && p.Page != nil {
		icon = p.Page.Icon
	}
	return catalogSummary{
		ID: p.ID, Name: p.Name, Description: p.Description, I18n: p.I18n,
		Kind: p.Kind, Version: p.Version, Installed: true, Enabled: enabled,
		Running: running, System: true, Icon: icon,
		HasPage: p.Page != nil, HasSettings: len(p.SettingsSchema.Properties) > 0,
		Services: services,
	}
}

func (p systemPluginRegistration) entry() (catalogEntry, error) {
	summary := p.summary()
	settings, err := p.settings()
	if err != nil {
		return catalogEntry{}, err
	}
	return catalogEntry{
		ID: p.ID, Name: p.Name, Description: p.Description, I18n: p.I18n,
		Kind: p.Kind, Version: p.Version, Versions: []string{p.Version},
		Installed: true, Enabled: summary.Enabled, Running: summary.Running, System: true,
		Capabilities: p.Capabilities, Icon: p.Icon, Page: p.Page,
		SettingsSchema: p.SettingsSchema,
		Settings:       settings,
		Services:       summary.Services,
	}, nil
}

func (p systemPluginRegistration) settings() (map[string]any, error) {
	if p.DBus == nil {
		return map[string]any{}, nil
	}
	payload, err := p.callSettingsMethod(p.DBus.GetSettings, "")
	if err != nil {
		return nil, err
	}
	var settings map[string]any
	if err := json.Unmarshal([]byte(payload), &settings); err != nil {
		return nil, fmt.Errorf("decode system plugin %s settings: %w", p.ID, err)
	}
	if err := validateSettings(p.SettingsSchema, settings); err != nil {
		return nil, fmt.Errorf("validate system plugin %s settings: %w", p.ID, err)
	}
	return settings, nil
}

func (p systemPluginRegistration) updateSettings(update map[string]any) error {
	if p.DBus == nil {
		return fmt.Errorf("system plugin %s has no editable settings", p.ID)
	}
	settings, err := p.settings()
	if err != nil {
		return err
	}
	for name, value := range update {
		settings[name] = value
	}
	if err := validateSettings(p.SettingsSchema, settings); err != nil {
		return err
	}
	payload, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	_, err = p.callSettingsMethod(p.DBus.UpdateSettings, string(payload))
	return err
}

func (p systemPluginRegistration) callSettingsMethod(method, payload string) (string, error) {
	bus, err := dbus.SystemBus()
	if err != nil {
		return "", fmt.Errorf("connect system bus for plugin %s: %w", p.ID, err)
	}
	endpoint := p.DBus
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	object := bus.Object(endpoint.BusName, dbus.ObjectPath(endpoint.ObjectPath))
	var call *dbus.Call
	if payload == "" {
		call = object.CallWithContext(ctx, endpoint.Interface+"."+method, 0)
	} else {
		call = object.CallWithContext(ctx, endpoint.Interface+"."+method, 0, payload)
	}
	if call.Err != nil {
		return "", fmt.Errorf("call system plugin %s %s: %w", p.ID, method, call.Err)
	}
	if payload != "" {
		return "", nil
	}
	var result string
	if err := call.Store(&result); err != nil {
		return "", fmt.Errorf("read system plugin %s %s response: %w", p.ID, method, err)
	}
	return result, nil
}
