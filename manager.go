package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	appsRoot            = "/data/onekvm/apps"
	appDataRoot         = "/data/onekvm/app-data"
	pluginConfigRoot    = "/etc/onekvm/extensions"
	pluginRuntimeRoot   = "/run/onekvm/extensions"
	legacyConfigRoot    = "/var/lib/onekvm/extensions/config"
	legacyStateRoot     = "/var/lib/onekvm/extensions/state"
	feedConfig          = "/etc/opkg/onekvm-feed.conf"
	trustedFeeds        = "/usr/share/onekvm/trusted-feed-prefixes"
	opkgListsRoot       = "/data/pkg-state/opkg/lists"
	opkgCacheRoot       = "/data/pkg-state/opkg/cache"
	opkgTmpRoot         = "/data/pkg-state/opkg/tmp"
	extensionUploadRoot = "/var/tmp/onekvm/extension-uploads"
	managerLock         = "/run/onekvm/plugin-manager.lock"
	machineProfile      = "/usr/share/onekvm/machine.json"
	machineHardware     = "/run/onekvm/hardware.json"
	systemPluginsRoot   = "/usr/share/onekvm/system-plugins"
	opkgCommand         = "/usr/bin/opkg"
	depmodCommand       = "/usr/sbin/depmod"
	modprobeCommand     = "/usr/sbin/modprobe"
	tunDevicePath       = "/dev/net/tun"
	systemctlCommand    = "/bin/systemctl"
	systemdRunCommand   = "/bin/systemd-run"
	runtimeIDs          = lookupRuntimeIDs
)

var packagePattern = regexp.MustCompile(`^onekvm-extension-[a-z0-9][a-z0-9-]{1,62}$`)
var stagedUploadPattern = regexp.MustCompile(`^[0-9a-f]{32}\.upload$`)

const maxLocalIPKSize = 32 << 20

type manager struct {
	stdin  *os.File
	stdout *os.File
	stderr *os.File
}

type pluginState struct {
	Enabled       bool           `json:"enabled"`
	ActiveVersion string         `json:"active_version,omitempty"`
	Revision      uint64         `json:"revision,omitempty"`
	Settings      map[string]any `json:"settings,omitempty"`
}

func newManager() *manager {
	return &manager{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr}
}

type catalogEntry struct {
	ID                  string               `json:"id"`
	Name                string               `json:"name"`
	Description         string               `json:"description,omitempty"`
	I18n                manifestI18n         `json:"i18n,omitempty"`
	Kind                string               `json:"kind"`
	Author              string               `json:"author,omitempty"`
	Homepage            string               `json:"homepage,omitempty"`
	Version             string               `json:"version,omitempty"`
	Versions            []string             `json:"versions,omitempty"`
	Installed           bool                 `json:"installed"`
	Enabled             bool                 `json:"enabled"`
	Running             bool                 `json:"running"`
	System              bool                 `json:"system,omitempty"`
	Error               string               `json:"error,omitempty"`
	Capabilities        []string             `json:"capabilities,omitempty"`
	Video               *manifestVideo       `json:"video,omitempty"`
	DeviceVariants      []string             `json:"device_variants,omitempty"`
	ActivationConflicts []activationConflict `json:"activation_conflicts,omitempty"`
	Services            []catalogService     `json:"services,omitempty"`
	Icon                *pageIcon            `json:"icon,omitempty"`
	Page                *extensionPage       `json:"page,omitempty"`
	Routes              []extensionRoute     `json:"routes,omitempty"`
	SettingsSchema      settingsSchema       `json:"settings_schema"`
	Settings            map[string]any       `json:"settings"`
	SecretsConfigured   []string             `json:"secrets_configured,omitempty"`
	MemoryBudgetBytes   uint64               `json:"memory_budget_bytes,omitempty"`
	MemoryBudgetUsed    uint64               `json:"memory_budget_used_bytes,omitempty"`
	MemoryBudgetTotal   uint64               `json:"memory_budget_total_bytes,omitempty"`
}

type catalogSummary struct {
	ID                string           `json:"id"`
	Name              string           `json:"name"`
	Description       string           `json:"description,omitempty"`
	I18n              manifestI18n     `json:"i18n,omitempty"`
	Kind              string           `json:"kind"`
	Author            string           `json:"author,omitempty"`
	Homepage          string           `json:"homepage,omitempty"`
	Version           string           `json:"version,omitempty"`
	Installed         bool             `json:"installed"`
	Enabled           bool             `json:"enabled"`
	Running           bool             `json:"running"`
	System            bool             `json:"system,omitempty"`
	Error             string           `json:"error,omitempty"`
	Icon              *pageIcon        `json:"icon,omitempty"`
	HasPage           bool             `json:"has_page,omitempty"`
	HasSettings       bool             `json:"has_settings,omitempty"`
	Services          []catalogService `json:"services,omitempty"`
	MemoryBudgetBytes uint64           `json:"memory_budget_bytes,omitempty"`
	MemoryBudgetUsed  uint64           `json:"memory_budget_used_bytes,omitempty"`
	MemoryBudgetTotal uint64           `json:"memory_budget_total_bytes,omitempty"`
}

type localPackagePreview struct {
	catalogSummary
	PackageName        string                `json:"package_name"`
	Architecture       string                `json:"architecture"`
	Bundle             bool                  `json:"bundle"`
	Packages           []localPackageContent `json:"packages,omitempty"`
	PreviewIconDataURL string                `json:"preview_icon_data_url,omitempty"`
}

// localPackageContent describes every IPK carried by an uploaded IPKS. The
// root marker distinguishes the plugin package from its private dependency
// packages, while InstalledVersion reports the state before installation.
type localPackageContent struct {
	Name             string `json:"name"`
	Version          string `json:"version"`
	Architecture     string `json:"architecture"`
	Root             bool   `json:"root,omitempty"`
	Installed        bool   `json:"installed"`
	InstalledVersion string `json:"installed_version,omitempty"`
}

type catalogService struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description,omitempty"`
	I18n        manifestI18n `json:"i18n,omitempty"`
	Unit        string       `json:"unit"`
	Running     bool         `json:"running"`
	Enabled     bool         `json:"enabled"`
}

func (m *manager) catalog() error {
	available := availableExtensions()
	systemPlugins, err := loadSystemPlugins()
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(appsRoot)
	if os.IsNotExist(err) {
		result := catalogEntriesFromAvailable(available)
		result = append(result, systemPluginSummaries(systemPlugins)...)
		sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
		if err := applyCatalogMemoryBudget(result); err != nil {
			return err
		}
		return json.NewEncoder(m.stdout).Encode(result)
	}
	if err != nil {
		return err
	}
	result := make([]catalogSummary, 0, len(entries)+len(available))
	installed := make(map[string]bool)
	for _, entry := range entries {
		id := entry.Name()
		if !entry.IsDir() || !idPattern.MatchString(id) {
			continue
		}
		versions, versionsErr := installedVersions(id)
		state, stateErr := readState(id)
		item := catalogSummary{ID: id, Installed: len(versions) != 0}
		if versionsErr != nil {
			item.Error = versionsErr.Error()
			result = append(result, item)
			continue
		}
		if len(versions) == 0 {
			continue
		}
		installed[id] = true
		if stateErr != nil {
			item.Error = stateErr.Error()
			result = append(result, item)
			continue
		}
		extension, loadErr := loadInstalled(id, state.ActiveVersion)
		if loadErr != nil {
			item.Error = loadErr.Error()
			result = append(result, item)
			continue
		}
		item = catalogSummaryFromManifest(extension.Manifest, true)
		item.Enabled = state.Enabled
		item.Running = extensionRunning(id, extension.Manifest.Controller != nil)
		item.Services = catalogServices(extension.Manifest, id, true, state.Enabled)
		result = append(result, item)
	}
	for id, extension := range available {
		if installed[id] {
			continue
		}
		result = append(result, catalogSummaryFromManifest(extension, false))
	}
	result = append(result, systemPluginSummaries(systemPlugins)...)
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	if err := applyCatalogMemoryBudget(result); err != nil {
		return err
	}
	return json.NewEncoder(m.stdout).Encode(result)
}

func applyCatalogMemoryBudget(result []catalogSummary) error {
	status, err := currentMemoryBudgetStatus()
	if err != nil {
		return err
	}
	for index := range result {
		result[index].MemoryBudgetUsed = status.UsedBytes
		result[index].MemoryBudgetTotal = status.TotalBytes
	}
	return nil
}

func catalogEntriesFromAvailable(available map[string]manifest) []catalogSummary {
	result := make([]catalogSummary, 0, len(available))
	for _, extension := range available {
		result = append(result, catalogSummaryFromManifest(extension, false))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

func catalogSummaryFromManifest(extension manifest, installed bool) catalogSummary {
	icon := extension.Icon
	if icon == nil && extension.Page != nil {
		icon = extension.Page.Icon
	}
	budget, _ := parseMemorySize(extension.MemoryBudget)
	return catalogSummary{
		ID: extension.ID, Name: extension.Name, Description: extension.Description, I18n: extension.I18n, Kind: extension.Kind,
		Author: extension.Author, Homepage: extension.Homepage,
		Version: extension.Version, Installed: installed, Icon: icon,
		HasPage: extension.Page != nil, HasSettings: len(extension.SettingsSchema.Properties) > 0,
		Services:          catalogServices(extension, extension.ID, installed, false),
		MemoryBudgetBytes: budget,
	}
}

func (m *manager) detail(id string) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("invalid extension id %q", id)
	}
	systemPlugins, err := loadSystemPlugins()
	if err != nil {
		return err
	}
	if systemPlugin, ok := systemPlugins[id]; ok {
		entry, err := systemPlugin.entry()
		if err != nil {
			return err
		}
		return json.NewEncoder(m.stdout).Encode(entry)
	}
	versions, err := installedVersions(id)
	if err != nil {
		return err
	}
	if len(versions) == 0 {
		extension, ok := availableExtensions()[id]
		if !ok {
			return fmt.Errorf("extension %q not found", id)
		}
		return json.NewEncoder(m.stdout).Encode(catalogEntryFromManifest(extension, false))
	}
	state, err := readState(id)
	if err != nil {
		return err
	}
	installed, err := loadInstalled(id, state.ActiveVersion)
	if err != nil {
		return err
	}
	settings, err := loadSettings(installed)
	if err != nil {
		return err
	}
	if err := mergeSettingsOutput(installed, settings); err != nil {
		return err
	}
	item := catalogEntryFromManifest(installed.Manifest, true)
	item.Versions = versions
	item.Enabled = state.Enabled
	item.Running = extensionRunning(id, installed.Manifest.Controller != nil)
	item.Services = catalogServices(installed.Manifest, id, true, state.Enabled)
	item.Settings, item.SecretsConfigured = redactSettings(installed.Manifest, settings)
	return json.NewEncoder(m.stdout).Encode(item)
}

func catalogEntryFromManifest(extension manifest, installed bool) catalogEntry {
	budget, _ := parseMemorySize(extension.MemoryBudget)
	status, _ := currentMemoryBudgetStatus()
	return catalogEntry{
		ID: extension.ID, Name: extension.Name, Description: extension.Description, I18n: extension.I18n, Kind: extension.Kind,
		Author: extension.Author, Homepage: extension.Homepage,
		Version: extension.Version, Versions: []string{extension.Version}, Installed: installed,
		Capabilities: extension.Capabilities, Video: extension.Video, DeviceVariants: extension.DeviceVariants,
		ActivationConflicts: extension.ActivationConflicts,
		Services:            catalogServices(extension, extension.ID, installed, false),
		Icon:                extension.Icon, Page: extension.Page, Routes: extension.Routes, SettingsSchema: extension.SettingsSchema,
		Settings: map[string]any{}, MemoryBudgetBytes: budget,
		MemoryBudgetUsed: status.UsedBytes, MemoryBudgetTotal: status.TotalBytes,
	}
}

func catalogServices(extension manifest, id string, installed, enabled bool) []catalogService {
	result := make([]catalogService, 0, len(extension.Services))
	runningInstances := map[string]bool{}
	if installed && extension.Controller != nil {
		for _, name := range extensionHelperInstances(id) {
			runningInstances[name] = true
		}
	}
	for _, service := range extension.Services {
		translation := service.I18n["default"]
		unit := unitName(id)
		if extension.Controller != nil {
			unit = extensionHelperUnit(id)
		}
		running := false
		if installed {
			if extension.Controller != nil {
				running = runningInstances[service.ID]
			} else {
				running = exec.Command(systemctlCommand, "is-active", "--quiet", unit).Run() == nil
			}
		}
		result = append(result, catalogService{
			ID: service.ID, Name: translation.Name, Description: translation.Description,
			I18n: service.I18n, Unit: unit, Running: running, Enabled: enabled,
		})
	}
	return result
}

// availableExtensions reads only package lists selected by the trusted feed
// policy. The detached opkg signatures and metadata expiry therefore cover the
// embedded manifest before it is exposed to the API.
func availableExtensions() map[string]manifest {
	policy, err := loadFeedPolicy(feedConfig, trustedFeeds)
	if err != nil {
		return map[string]manifest{}
	}
	if validateFeedFreshness(policy.metadataList, opkgListsRoot, time.Now()) != nil {
		err = withLock(func() error {
			if validateFeedFreshness(policy.metadataList, opkgListsRoot, time.Now()) == nil {
				return nil
			}
			command, commandErr := newOpkgCommand("update")
			if commandErr != nil {
				return commandErr
			}
			if err := command.Run(); err != nil {
				return err
			}
			return validateFeedFreshness(policy.metadataList, opkgListsRoot, time.Now())
		})
		if err != nil {
			return map[string]manifest{}
		}
	}
	result := make(map[string]manifest)
	for _, list := range policy.packageLists {
		data, err := os.ReadFile(filepath.Join(opkgListsRoot, list))
		if err != nil {
			continue
		}
		for _, paragraph := range bytes.Split(data, []byte("\n\n")) {
			fields, err := parseControl(paragraph)
			if err != nil || !packagePattern.MatchString(fields["Package"]) {
				continue
			}
			extension, err := manifestFromPackageFields(fields)
			if err != nil {
				continue
			}
			current, exists := result[extension.ID]
			if !exists || extension.Version > current.Version {
				result[extension.ID] = extension
			}
		}
	}
	return result
}

func manifestFromPackageFields(fields map[string]string) (manifest, error) {
	encoded := fields["X-OneKVM-Extension-Manifest"]
	if encoded == "" {
		return manifest{}, fmt.Errorf("extension package metadata has no manifest")
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(data) > 64*1024 {
		return manifest{}, fmt.Errorf("invalid extension manifest metadata")
	}
	extension, err := decodeManifest(data)
	if err != nil {
		return manifest{}, err
	}
	packageName := "onekvm-extension-" + extension.ID
	if fields["Package"] != packageName || fields["X-OneKVM-Extension-Version"] != extension.Version {
		return manifest{}, fmt.Errorf("extension manifest metadata does not match package identity")
	}
	return extension, nil
}

func (m *manager) configure(id string) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("invalid extension id %q", id)
	}
	var request struct {
		Enabled  *bool          `json:"enabled"`
		Settings map[string]any `json:"settings"`
	}
	decoder := json.NewDecoder(io.LimitReader(m.stdin, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return fmt.Errorf("decode extension configuration: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("extension configuration contains trailing JSON")
	}
	systemPlugins, err := loadSystemPlugins()
	if err != nil {
		return err
	}
	if systemPlugin, ok := systemPlugins[id]; ok {
		if request.Enabled != nil {
			return fmt.Errorf("system plugin %s cannot be enabled or disabled", id)
		}
		if request.Settings == nil {
			return nil
		}
		return systemPlugin.updateSettings(request.Settings)
	}
	return withLock(func() error {
		state, err := readState(id)
		if err != nil {
			return err
		}
		extension, err := loadInstalled(id, state.ActiveVersion)
		if err != nil {
			return err
		}
		stateInitialized := state.ActiveVersion == ""
		if stateInitialized {
			state.ActiveVersion = extension.Manifest.Version
			state.Revision++
		}
		settings, err := loadSettings(extension)
		if err != nil {
			return err
		}
		changedKeys := []string{}
		if request.Settings != nil {
			previous := settings
			settings, err = applySettingsUpdate(extension, settings, request.Settings)
			if err != nil {
				return err
			}
			for key := range request.Settings {
				if !reflect.DeepEqual(previous[key], settings[key]) {
					changedKeys = append(changedKeys, key)
				}
			}
			sort.Strings(changedKeys)
			checkPort := containsChangedKey(changedKeys, "port") ||
				containsChangedKey(changedKeys, "listen_address") ||
				(containsChangedKey(changedKeys, "service_enabled") && serviceProcessEnabled(settings))
			if checkPort {
				allowCurrentListener := !containsChangedKey(changedKeys, "port") && state.Enabled &&
					serviceProcessEnabled(previous) && extensionRunning(id, extension.Manifest.Controller != nil)
				if err := validateExtensionPort(id, settings, allowCurrentListener); err != nil {
					return err
				}
			}
			state.Settings = settings
		}
		enabledChanged := request.Enabled != nil && *request.Enabled != state.Enabled
		if enabledChanged && *request.Enabled {
			if err := validateActivationConflicts(id, extension.Manifest); err != nil {
				return err
			}
			if err := validateExtensionMemoryBudget(id, extension.Manifest); err != nil {
				return err
			}
		}
		if enabledChanged && *request.Enabled && serviceProcessEnabled(settings) {
			if err := validateExtensionPort(id, settings, false); err != nil {
				return err
			}
		}
		if !stateInitialized && !enabledChanged && len(changedKeys) == 0 {
			return nil
		}
		if extension.Manifest.Controller != nil {
			if request.Enabled != nil {
				state.Enabled = *request.Enabled
			}
			if enabledChanged || len(changedKeys) != 0 {
				state.Revision++
			}
			if err := writeState(id, state); err != nil {
				return err
			}
			if len(changedKeys) != 0 {
				if err := notifyApplyConfig(id, state.Revision, settings, changedKeys); err != nil {
					return err
				}
			}
			if enabledChanged {
				if state.Enabled {
					return notifyEnable(id, state.Revision)
				}
				return notifyDisable(id, state.Revision)
			}
			return nil
		}
		if err := writeState(id, state); err != nil {
			return err
		}
		if request.Enabled != nil && *request.Enabled != state.Enabled {
			if *request.Enabled {
				return m.enableUnlocked(id)
			}
			return m.disableUnlocked(id)
		}
		if len(changedKeys) != 0 && state.Enabled {
			if extension.Manifest.SettingsReload == "watch" {
				return writeRuntimeSettings(id, settings)
			}
			if err := m.stopUnlocked(id); err != nil {
				return err
			}
			return m.startUnlocked(id)
		}
		return nil
	})
}

func (m *manager) list() error {
	entries, err := os.ReadDir(appsRoot)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(m.stdout, "ID\tACTIVE\tENABLED\tVERSIONS")
	for _, entry := range entries {
		if !entry.IsDir() || !idPattern.MatchString(entry.Name()) {
			continue
		}
		versions, err := installedVersions(entry.Name())
		if err != nil {
			return err
		}
		state, err := readState(entry.Name())
		if err != nil {
			return err
		}
		fmt.Fprintf(m.stdout, "%s\t%s\t%t\t%s\n", entry.Name(), state.ActiveVersion, state.Enabled, strings.Join(versions, ","))
	}
	return nil
}

func (m *manager) status(id string) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("invalid extension id %q", id)
	}
	state, err := readState(id)
	if err != nil {
		return err
	}
	controller := false
	if state.ActiveVersion != "" {
		if extension, loadErr := loadInstalled(id, state.ActiveVersion); loadErr == nil {
			controller = extension.Manifest.Controller != nil
		}
	}
	active := extensionRunning(id, controller)
	result := struct {
		ID            string `json:"id"`
		ActiveVersion string `json:"active_version,omitempty"`
		Enabled       bool   `json:"enabled"`
		Running       bool   `json:"running"`
	}{id, state.ActiveVersion, state.Enabled, active}
	return json.NewEncoder(m.stdout).Encode(result)
}

func (m *manager) validate(id, version string) error {
	extension, err := loadInstalled(id, version)
	if err != nil {
		return err
	}
	fmt.Fprintf(m.stdout, "%s %s valid\n", extension.Manifest.ID, extension.Manifest.Version)
	return nil
}

func (m *manager) activate(id, version string) error {
	return withLock(func() error {
		extension, err := loadInstalled(id, version)
		if err != nil {
			return err
		}
		state, err := readState(id)
		if err != nil {
			return err
		}
		changed := state.ActiveVersion != extension.Manifest.Version
		if changed {
			_ = m.stopUnlocked(id)
		}
		state.ActiveVersion = extension.Manifest.Version
		if changed {
			state.Revision++
		}
		if err := writeState(id, state); err != nil {
			return err
		}
		if changed && state.Enabled {
			return m.startUnlocked(id)
		}
		return nil
	})
}

func (m *manager) enable(id string) error {
	return withLock(func() error { return m.enableUnlocked(id) })
}

func (m *manager) enableUnlocked(id string) error {
	state, err := readState(id)
	if err != nil {
		return err
	}
	if state.ActiveVersion == "" {
		extension, err := loadInstalled(id, "")
		if err != nil {
			return err
		}
		state.ActiveVersion = extension.Manifest.Version
	}
	extension, err := loadInstalled(id, state.ActiveVersion)
	if err != nil {
		return err
	}
	if err := validateActivationConflicts(id, extension.Manifest); err != nil {
		return err
	}
	wasEnabled := state.Enabled
	if !wasEnabled {
		if err := validateExtensionMemoryBudget(id, extension.Manifest); err != nil {
			return err
		}
	}
	if err := m.loadKernelModules(extension.Manifest); err != nil {
		return err
	}
	state.Enabled = true
	if !wasEnabled {
		state.Revision++
	}
	if err := writeState(id, state); err != nil {
		return err
	}
	if extension.Manifest.Controller != nil {
		if wasEnabled {
			return notifyReconcile(id, state.Revision)
		}
		return notifyEnable(id, state.Revision)
	}
	if err := m.startUnlocked(id); err != nil {
		return err
	}
	if wasEnabled {
		return nil
	}
	return m.runLifecycleHook(extension, "enable", extension.Manifest.Lifecycle.Enable)
}

func (m *manager) disable(id string) error {
	return withLock(func() error { return m.disableUnlocked(id) })
}

func (m *manager) disableUnlocked(id string) error {
	state, err := readState(id)
	if err != nil {
		return err
	}
	if !state.Enabled {
		return m.stopUnlocked(id)
	}
	extension, err := loadInstalled(id, state.ActiveVersion)
	if err != nil {
		return err
	}
	if extension.Manifest.Controller != nil {
		state.Enabled = false
		state.Revision++
		if err := writeState(id, state); err != nil {
			return err
		}
		return notifyDisable(id, state.Revision)
	}
	if err := prepareRuntimeDirs(id); err != nil {
		return err
	}
	settings, err := loadSettings(extension)
	if err != nil {
		return err
	}
	if err := writeRuntimeSettings(id, settings); err != nil {
		return err
	}
	if err := m.runLifecycleHook(extension, "disable", extension.Manifest.Lifecycle.Disable); err != nil {
		return err
	}
	if err := m.stopUnlocked(id); err != nil {
		return err
	}
	state.Enabled = false
	return writeState(id, state)
}

func (m *manager) start(id string) error {
	return withLock(func() error { return m.startUnlocked(id) })
}

func (m *manager) startUnlocked(id string) error {
	state, err := readState(id)
	if err != nil {
		return err
	}
	if state.ActiveVersion == "" {
		return fmt.Errorf("extension %s has no active version", id)
	}
	extension, err := loadInstalled(id, state.ActiveVersion)
	if err != nil {
		return err
	}
	if err := validateDeviceVariant(extension.Manifest); err != nil {
		return err
	}
	if err := validateActivationConflicts(id, extension.Manifest); err != nil {
		return err
	}
	if err := m.loadKernelModules(extension.Manifest); err != nil {
		return err
	}
	if extension.Manifest.Controller != nil {
		return notifyReconcile(id, state.Revision)
	}
	if exec.Command(systemctlCommand, "is-active", "--quiet", unitName(id)).Run() == nil {
		return nil
	}
	if err := prepareRuntimeDirs(id); err != nil {
		return err
	}
	settings, err := loadSettings(extension)
	if err != nil {
		return err
	}
	if serviceProcessEnabled(settings) {
		if err := validateExtensionPort(id, settings, false); err != nil {
			return err
		}
	}
	if err := writeRuntimeSettings(id, settings); err != nil {
		return err
	}
	if err := m.runHealthcheck(extension); err != nil {
		_ = os.RemoveAll(filepath.Join(pluginRuntimeRoot, id))
		return err
	}
	if !serviceProcessEnabled(settings) {
		// An enabled extension may intentionally keep its long-running service
		// disabled while still using an enable lifecycle hook (RustDesk does
		// this to create its persistent identity).  The hook is invoked by
		// enableUnlocked immediately after startUnlocked returns, and its
		// systemd sandbox binds the runtime sockets directory.  Keep the
		// prepared runtime tree until the extension is disabled; removing it
		// here makes systemd-run fail with 226/NAMESPACE before the hook starts.
		return nil
	}
	credentialPath, err := prepareCredential(extension.Manifest)
	if err != nil {
		return err
	}
	arguments := startArguments(extension, credentialPath)
	if err := runCommand(m.stdout, m.stderr, systemdRunCommand, arguments...); err != nil {
		removeCredential(id)
		_ = os.RemoveAll(filepath.Join(pluginRuntimeRoot, id))
		return err
	}
	time.Sleep(200 * time.Millisecond)
	if err := exec.Command(systemctlCommand, "is-active", "--quiet", unitName(id)).Run(); err != nil {
		removeCredential(id)
		_ = os.RemoveAll(filepath.Join(pluginRuntimeRoot, id))
		return fmt.Errorf("extension %s exited during startup", id)
	}
	return nil
}

// loadKernelModules asks the host kernel to load declarative extension
// requirements before the controller or service starts. Package scripts stay
// forbidden: the privileged manager invokes only a fixed modprobe binary with
// names already validated by the manifest parser. A declared requirement is
// strict: starting a service without its network device would otherwise leave
// the extension in an expensive restart loop while reporting it as enabled.
// modprobe already succeeds when a module is built into the running kernel.
func (m *manager) loadKernelModules(value manifest) error {
	for _, module := range value.KernelModules {
		command := exec.Command(modprobeCommand, module)
		command.Stdout = m.stdout
		command.Stderr = m.stderr
		if err := command.Run(); err != nil {
			return fmt.Errorf("load kernel module %s: %w", module, err)
		}
	}
	if manifestHasPermission(value, "network-admin") {
		// NanoKVM stops udev after cold-plug processing to save memory.  TUN is
		// normally loaded later by an extension, so the standard udev rule
		// which changes /dev/net/tun from devtmpfs' 0600 to 0666 never runs.
		// Match Linux's default TUN device policy before the unprivileged
		// extension service is started; the service still needs CAP_NET_ADMIN
		// and an explicit systemd DeviceAllow entry to create an interface.
		if err := os.Chmod(tunDevicePath, 0o666); err != nil {
			return fmt.Errorf("prepare TUN device: %w", err)
		}
	}
	return nil
}

func manifestHasPermission(value manifest, wanted string) bool {
	for _, permission := range value.Permissions {
		if permission == wanted {
			return true
		}
	}
	return false
}

func serviceProcessEnabled(settings map[string]any) bool {
	enabled, configured := settings["service_enabled"]
	if !configured {
		return true
	}
	value, valid := enabled.(bool)
	return !valid || value
}

func (m *manager) runHealthcheck(extension installedExtension) error {
	id := extension.Manifest.ID
	healthUnit := "onekvm-extension-" + id + "-health-" + strconv.Itoa(os.Getpid()) + ".service"
	arguments := []string{
		"--quiet", "--wait", "--pipe", "--collect",
		"--unit=" + healthUnit, "--slice=" + extensionsSliceName,
		"--property=BindsTo=onekvm.service", "--property=After=onekvm.service",
	}
	arguments = append(arguments, sandboxArguments(extension)...)
	arguments = append(arguments,
		"--working-directory="+extension.Root,
		"--setenv=ONEKVM_EXTENSION_DATA="+filepath.Join(appDataRoot, id),
		"--setenv=ONEKVM_EXTENSION_CONFIG="+filepath.Join(pluginRuntimeRoot, id),
		"--setenv=ONEKVM_EXTENSION_SOCKET="+filepath.Join(pluginRuntimeRoot, id, "sockets"),
		"--")
	command := append([]string(nil), extension.Manifest.Healthcheck.Command...)
	command[0] = filepath.Join(extension.Root, filepath.FromSlash(command[0]))
	arguments = append(arguments, command...)
	timer := time.AfterFunc(time.Duration(extension.Manifest.Healthcheck.TimeoutSeconds)*time.Second, func() {
		_ = exec.Command(systemctlCommand, "kill", healthUnit).Run()
	})
	defer timer.Stop()
	if err := runCommand(m.stdout, m.stderr, systemdRunCommand, arguments...); err != nil {
		return fmt.Errorf("extension healthcheck failed: %w", err)
	}
	return nil
}

func (m *manager) runLifecycleHook(extension installedExtension, action string, command []string) error {
	if len(command) == 0 {
		return nil
	}
	id := extension.Manifest.ID
	hookUnit := "onekvm-extension-" + id + "-" + action + "-" + strconv.Itoa(os.Getpid()) + ".service"
	arguments := []string{
		"--quiet", "--wait", "--pipe", "--collect", "--unit=" + hookUnit, "--slice=" + extensionsSliceName,
		"--property=RuntimeMaxSec=30s",
		"--property=BindsTo=onekvm.service", "--property=After=onekvm.service",
	}
	arguments = append(arguments, sandboxArguments(extension)...)
	arguments = append(arguments,
		"--working-directory="+extension.Root,
		"--setenv=ONEKVM_EXTENSION_ID="+id,
		"--setenv=ONEKVM_EXTENSION_DATA="+filepath.Join(appDataRoot, id),
		"--setenv=ONEKVM_EXTENSION_CONFIG="+filepath.Join(pluginRuntimeRoot, id),
		"--setenv=ONEKVM_EXTENSION_SOCKET="+filepath.Join(pluginRuntimeRoot, id, "sockets"),
		"--setenv=ONEKVM_EXTENSION_LIFECYCLE="+action,
		"--")
	hook := append([]string(nil), command...)
	hook[0] = filepath.Join(extension.Root, filepath.FromSlash(hook[0]))
	arguments = append(arguments, hook...)
	if err := runCommand(m.stdout, m.stderr, systemdRunCommand, arguments...); err != nil {
		return fmt.Errorf("extension %s hook failed: %w", action, err)
	}
	return nil
}

func (m *manager) stop(id string) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("invalid extension id %q", id)
	}
	return withLock(func() error { return m.stopUnlocked(id) })
}

func (m *manager) stopUnlocked(id string) error {
	state, stateErr := readState(id)
	if stateErr == nil && state.ActiveVersion != "" {
		if extension, loadErr := loadInstalled(id, state.ActiveVersion); loadErr == nil && extension.Manifest.Controller != nil {
			return notifyDisable(id, state.Revision)
		}
	}
	defer removeCredential(id)
	defer os.RemoveAll(filepath.Join(pluginRuntimeRoot, id))
	if exec.Command(systemctlCommand, "is-active", "--quiet", unitName(id)).Run() != nil {
		_ = exec.Command(systemctlCommand, "reset-failed", unitName(id)).Run()
		return nil
	}
	command := exec.Command(systemctlCommand, "stop", unitName(id))
	command.Stdout, command.Stderr = m.stdout, m.stderr
	err := command.Run()
	if err != nil && !unitMissing(err) {
		return err
	}
	_ = exec.Command(systemctlCommand, "reset-failed", unitName(id)).Run()
	return nil
}

func (m *manager) restart(id string) error {
	return withLock(func() error {
		state, err := readState(id)
		if err != nil {
			return err
		}
		if state.ActiveVersion != "" {
			extension, loadErr := loadInstalled(id, state.ActiveVersion)
			if loadErr == nil && extension.Manifest.Controller != nil {
				if err := notifyDisable(id, state.Revision); err != nil {
					return err
				}
				return notifyReconcile(id, state.Revision)
			}
		}
		if err := m.stopUnlocked(id); err != nil {
			return err
		}
		return m.startUnlocked(id)
	})
}

func (m *manager) serviceAction(id, serviceID, action string) error {
	if !idPattern.MatchString(id) || !methodNamePattern.MatchString(serviceID) {
		return fmt.Errorf("invalid extension service %q/%q", id, serviceID)
	}
	if action != "start" && action != "stop" && action != "restart" && action != "enable" && action != "disable" {
		return fmt.Errorf("unsupported service action %q", action)
	}
	controller := false
	enabled := false
	unit := unitName(id)
	err := withLock(func() error {
		state, err := readState(id)
		if err != nil {
			return err
		}
		if state.ActiveVersion == "" {
			return fmt.Errorf("extension %s is not active", id)
		}
		extension, err := loadInstalled(id, state.ActiveVersion)
		if err != nil {
			return err
		}
		registered := false
		for _, service := range extension.Manifest.Services {
			if service.ID == serviceID {
				registered = true
				break
			}
		}
		if !registered {
			return fmt.Errorf("extension %s does not register service %s", id, serviceID)
		}
		enabled = state.Enabled
		controller = extension.Manifest.Controller != nil
		return nil
	})
	if err != nil {
		return err
	}
	switch action {
	case "enable":
		return m.enable(id)
	case "disable":
		return m.disable(id)
	case "start":
		if !enabled {
			return m.enable(id)
		}
		return m.start(id)
	case "stop":
		if !controller {
			return m.stop(id)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return callExtensionHelper(ctx, id, "Remove", serviceID).Err
	case "restart":
		if !enabled {
			return fmt.Errorf("extension %s is disabled", id)
		}
		if !controller {
			return m.restart(id)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return callExtensionHelper(ctx, id, "Restart", serviceID).Err
	}
	command := exec.Command(systemctlCommand, action, unit)
	command.Stdout, command.Stderr = m.stdout, m.stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s extension service %s/%s: %w", action, id, serviceID, err)
	}
	return nil
}

func (m *manager) install(packageName string) error {
	if !packagePattern.MatchString(packageName) {
		return fmt.Errorf("install accepts only an onekvm-extension-* package name, not a path or URL")
	}
	return withLock(func() error {
		if err := m.refreshUnlocked(); err != nil {
			return err
		}
		directory, err := os.MkdirTemp(opkgCacheRoot, "extension-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(directory)
		command, err := newOpkgCommand("download", packageName)
		if err != nil {
			return err
		}
		command.Dir, command.Stdout, command.Stderr = directory, m.stdout, m.stderr
		if err := command.Run(); err != nil {
			return fmt.Errorf("download extension: %w", err)
		}
		matches, err := filepath.Glob(filepath.Join(directory, "*.ipk"))
		if err != nil || len(matches) != 1 {
			return fmt.Errorf("opkg downloaded %d IPK files", len(matches))
		}
		return m.installPathUnlocked(matches[0], packageName)
	})
}

func (m *manager) refresh() error {
	return withLock(m.refreshUnlocked)
}

func (m *manager) refreshUnlocked() error {
	policy, err := loadFeedPolicy(feedConfig, trustedFeeds)
	if err != nil {
		return err
	}
	if err := runCommand(m.stdout, m.stderr, opkgCommand, "update"); err != nil {
		return fmt.Errorf("signed feed update failed: %w", err)
	}
	if err := validateFeedFreshness(policy.metadataList, opkgListsRoot, time.Now()); err != nil {
		return fmt.Errorf("reject package feed: %w", err)
	}
	return nil
}

func (m *manager) installLocal() error {
	if err := os.MkdirAll(opkgCacheRoot, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(opkgCacheRoot, "local-extension-*.upload")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	written, copyErr := io.CopyN(file, m.stdin, maxLocalIPKSize+1)
	closeErr := file.Close()
	if copyErr != nil && copyErr != io.EOF {
		return fmt.Errorf("read local extension package: %w", copyErr)
	}
	if closeErr != nil {
		return closeErr
	}
	if written == 0 {
		return fmt.Errorf("local extension package is empty")
	}
	if written > maxLocalIPKSize {
		return fmt.Errorf("local extension package or bundle exceeds 32 MiB")
	}
	return withLock(func() error { return m.installUploadUnlocked(name) })
}

func validateLocalUploadPath(filename string) error {
	clean := filepath.Clean(filename)
	root := filepath.Clean(extensionUploadRoot)
	if filepath.Dir(clean) != root || !stagedUploadPattern.MatchString(filepath.Base(clean)) {
		return fmt.Errorf("local extension path is outside the upload staging directory")
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("read staged extension package: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("staged extension package is not a regular file")
	}
	if info.Size() == 0 {
		return fmt.Errorf("local extension package is empty")
	}
	if info.Size() > maxLocalIPKSize {
		return fmt.Errorf("local extension package or bundle exceeds 32 MiB")
	}
	return nil
}

func (m *manager) inspectLocalPath(filename string) error {
	if err := validateLocalUploadPath(filename); err != nil {
		return err
	}
	value, err := inspectLocalUpload(filename)
	if err != nil {
		return fmt.Errorf("reject extension package: %w", err)
	}
	defer value.cleanup()
	if err := validateDeviceVariant(value.info.Manifest); err != nil {
		return err
	}
	installed := false
	if versions, versionsErr := installedVersions(value.info.Manifest.ID); versionsErr == nil {
		installed = len(versions) > 0
	}
	preview := localPackagePreview{
		catalogSummary: catalogSummaryFromManifest(value.info.Manifest, installed),
		PackageName:    value.info.Name, Architecture: value.info.Architecture, Bundle: value.bundle,
		Packages:           localPackageContents(value),
		PreviewIconDataURL: value.info.PreviewIconDataURL,
	}
	return json.NewEncoder(m.stdout).Encode(preview)
}

func (m *manager) installLocalPath(filename string) error {
	if err := validateLocalUploadPath(filename); err != nil {
		return err
	}
	return withLock(func() error { return m.installUploadUnlocked(filename) })
}

type inspectedLocalUpload struct {
	info     packageInfo
	paths    []string
	bundle   bool
	packages map[string]packageInfo
	cleanup  func()
}

func localPackageContents(value inspectedLocalUpload) []localPackageContent {
	names := make([]string, 0, len(value.packages))
	for name := range value.packages {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		iRoot, jRoot := names[i] == value.info.Name, names[j] == value.info.Name
		if iRoot != jRoot {
			return iRoot
		}
		return names[i] < names[j]
	})
	result := make([]localPackageContent, 0, len(names))
	for _, name := range names {
		info := value.packages[name]
		installedVersion, installed := packageInstalledVersion(name)
		result = append(result, localPackageContent{
			Name: name, Version: info.Version, Architecture: info.Architecture,
			Root: name == value.info.Name, Installed: installed, InstalledVersion: installedVersion,
		})
	}
	return result
}

func inspectLocalUpload(filename string) (inspectedLocalUpload, error) {
	bundle, err := isIPKS(filename)
	if err != nil {
		return inspectedLocalUpload{}, fmt.Errorf("inspect local extension upload: %w", err)
	}
	architectures, err := opkgArchitectures()
	if err != nil {
		return inspectedLocalUpload{}, err
	}
	if !bundle {
		info, err := inspectIPK(filename, "", architectures)
		return inspectedLocalUpload{
			info: info, paths: []string{filename}, packages: map[string]packageInfo{info.Name: info}, cleanup: func() {},
		}, err
	}
	directory, err := os.MkdirTemp(opkgCacheRoot, "local-ipks-")
	if err != nil {
		return inspectedLocalUpload{}, err
	}
	cleanup := func() { _ = os.RemoveAll(directory) }
	value, err := inspectIPKS(filename, directory, architectures)
	if err != nil {
		cleanup()
		return inspectedLocalUpload{}, fmt.Errorf("reject extension bundle: %w", err)
	}
	if err := validateBundledVersions(value); err != nil {
		cleanup()
		return inspectedLocalUpload{}, fmt.Errorf("reject extension bundle: %w", err)
	}
	packages := make(map[string]packageInfo, len(value.Packages))
	for name, item := range value.Packages {
		packages[name] = item.Info
	}
	packages[value.Root.Name] = value.Root
	return inspectedLocalUpload{info: value.Root, paths: value.Paths, bundle: true, packages: packages, cleanup: cleanup}, nil
}

func (m *manager) installUploadUnlocked(filename string) error {
	value, err := inspectLocalUpload(filename)
	if err != nil {
		return err
	}
	defer value.cleanup()
	return m.installValidatedUnlocked(value.info, value.paths)
}

func (m *manager) installPathUnlocked(filename, expectedPackage string) error {
	architectures, err := opkgArchitectures()
	if err != nil {
		return err
	}
	info, err := inspectIPK(filename, expectedPackage, architectures)
	if err != nil {
		return fmt.Errorf("reject extension package: %w", err)
	}
	return m.installValidatedUnlocked(info, []string{filename})
}

func (m *manager) installValidatedUnlocked(info packageInfo, filenames []string) error {
	if err := validateDeviceVariant(info.Manifest); err != nil {
		return err
	}
	stateExists, err := extensionStateExists(info.Manifest.ID)
	if err != nil {
		return err
	}
	state, err := readState(info.Manifest.ID)
	if err != nil {
		return err
	}
	if !stateExists && info.Manifest.DefaultEnabled {
		if err := validateExtensionMemoryBudget(info.Manifest.ID, info.Manifest); err != nil {
			return err
		}
	}
	wasRunning := exec.Command(systemctlCommand, "is-active", "--quiet", unitName(info.Manifest.ID)).Run() == nil
	if wasRunning {
		if err := m.stopUnlocked(info.Manifest.ID); err != nil {
			return fmt.Errorf("stop extension before upgrade: %w", err)
		}
	}
	arguments := []string{"install"}
	if len(filenames) > 1 {
		// A self-contained bundle may intentionally share an ABI-specific
		// kernel package with another extension. opkg otherwise rejects an
		// explicitly supplied IPK when that exact version is already present.
		arguments = append(arguments, "--force-reinstall")
	}
	arguments = append(arguments, filenames...)
	if err := runCommand(m.stdout, m.stderr, opkgCommand, arguments...); err != nil {
		if wasRunning {
			_ = m.startUnlocked(info.Manifest.ID)
		}
		return err
	}
	if _, err := loadInstalled(info.Manifest.ID, info.Manifest.Version); err != nil {
		_ = runCommand(m.stdout, m.stderr, opkgCommand, "remove", info.Name)
		return fmt.Errorf("installed extension failed validation: %w", err)
	}
	if len(info.Manifest.KernelModules) != 0 {
		if err := runCommand(m.stdout, m.stderr, depmodCommand, "-a"); err != nil {
			return fmt.Errorf("rebuild kernel module metadata: %w", err)
		}
	}
	if state.ActiveVersion != info.Manifest.Version {
		state.ActiveVersion = info.Manifest.Version
		state.Revision++
	}
	if !stateExists && info.Manifest.DefaultEnabled {
		state.Enabled = true
	}
	if err := writeState(info.Manifest.ID, state); err != nil {
		return err
	}
	if state.Enabled {
		return m.startUnlocked(info.Manifest.ID)
	}
	return nil
}

func validateBundledVersions(bundle inspectedIPKS) error {
	for _, value := range bundle.Packages {
		for _, dependency := range value.Info.Dependencies {
			candidate, ok := bundle.Packages[dependency.Name]
			if !ok || dependency.Compare == "" {
				continue
			}
			command, err := newOpkgCommand("compare-versions", candidate.Info.Version, dependency.Compare, dependency.Version)
			if err != nil {
				return err
			}
			if err := command.Run(); err != nil {
				return fmt.Errorf("package %s requires %s (%s %s), bundle contains %s",
					value.Info.Name, dependency.Name, dependency.Compare, dependency.Version, candidate.Info.Version)
			}
		}
	}
	return nil
}

func validateDeviceVariant(value manifest) error {
	if len(value.DeviceCompatibility) > 0 {
		machine, err := currentMachine()
		if err != nil {
			return err
		}
		for _, compatibility := range value.DeviceCompatibility {
			if compatibility.Machine != machine {
				continue
			}
			if len(compatibility.Variants) == 0 {
				return nil
			}
			return validateCurrentDeviceVariant(value.ID, compatibility.Variants)
		}
		return fmt.Errorf("extension %s does not support machine %s", value.ID, machine)
	}
	if len(value.DeviceVariants) == 0 {
		return nil
	}
	return validateCurrentDeviceVariant(value.ID, value.DeviceVariants)
}

func validateCurrentDeviceVariant(extensionID string, variants []string) error {
	data, err := os.ReadFile(machineHardware)
	if err != nil {
		return fmt.Errorf("read device variant: %w", err)
	}
	var profile struct {
		Variant string `json:"variant"`
	}
	if err := json.Unmarshal(data, &profile); err != nil || !deviceVariantPattern.MatchString(profile.Variant) {
		return fmt.Errorf("device variant is unavailable")
	}
	for _, variant := range variants {
		if variant == profile.Variant {
			return nil
		}
	}
	return fmt.Errorf("extension %s does not support device variant %s", extensionID, profile.Variant)
}

func startArguments(extension installedExtension, credentialPath string) []string {
	id := extension.Manifest.ID
	arguments := []string{
		"--quiet", "--collect", "--unit=" + unitName(id), "--slice=" + extensionsSliceName,
		"--property=Restart=on-failure", "--property=RestartSec=1s",
		"--property=BindsTo=onekvm.service", "--property=After=onekvm.service",
	}
	arguments = append(arguments, sandboxArguments(extension)...)
	return append(arguments,
		"--property=LoadCredential=onekvm-token:"+credentialPath,
		"--working-directory="+extension.Root,
		"--setenv=ONEKVM_EXTENSION_ID="+id,
		"--setenv=ONEKVM_EXTENSION_DATA="+filepath.Join(appDataRoot, id),
		"--setenv=ONEKVM_EXTENSION_CONFIG="+filepath.Join(pluginRuntimeRoot, id),
		"--setenv=ONEKVM_EXTENSION_SOCKET="+filepath.Join(pluginRuntimeRoot, id, "sockets"),
		"--", filepath.Join(extension.Root, filepath.FromSlash(extension.Manifest.Entrypoint)))
}

func (m *manager) remove(packageName string) error {
	if !packagePattern.MatchString(packageName) {
		return fmt.Errorf("remove accepts only an onekvm-extension-* package name")
	}
	id := strings.TrimPrefix(packageName, "onekvm-extension-")
	return withLock(func() error {
		state, err := readState(id)
		if err != nil {
			return err
		}
		if state.Enabled {
			if err := m.disableUnlocked(id); err != nil {
				return fmt.Errorf("disable extension before removal: %w", err)
			}
		} else if err := m.stopUnlocked(id); err != nil {
			return err
		}
		if err := runCommand(m.stdout, m.stderr, opkgCommand, "remove", packageName); err != nil {
			return err
		}
		state, err = readState(id)
		if err != nil {
			return err
		}
		state.Enabled = false
		state.ActiveVersion = ""
		state.Revision++
		return writeState(id, state)
	})
}

func (m *manager) purge(id string) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("invalid extension id %q", id)
	}
	return withLock(func() error {
		state, err := readState(id)
		if err != nil {
			return err
		}
		if state.Enabled {
			if err := m.disableUnlocked(id); err != nil {
				return fmt.Errorf("disable extension before purge: %w", err)
			}
		} else if err := m.stopUnlocked(id); err != nil {
			return err
		}
		packageName := "onekvm-extension-" + id
		if packageInstalled(packageName) {
			if err := runCommand(m.stdout, m.stderr, opkgCommand, "remove", packageName); err != nil {
				return err
			}
		}
		for _, name := range []string{filepath.Join(appsRoot, id), filepath.Join(appDataRoot, id), filepath.Join(pluginRuntimeRoot, id)} {
			if err := os.RemoveAll(name); err != nil {
				return err
			}
		}
		if err := os.Remove(filepath.Join(pluginConfigRoot, id+".json")); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	})
}

func (m *manager) restore() error {
	if err := withLock(initializeDefaultEnabledStates); err != nil {
		return fmt.Errorf("initialize default-enabled extensions: %w", err)
	}
	entries, err := os.ReadDir(pluginConfigRoot)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var failures []string
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !idPattern.MatchString(id) {
			continue
		}
		state, err := readState(id)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		if state.Enabled {
			versions, versionsErr := installedVersions(id)
			if versionsErr != nil {
				failures = append(failures, versionsErr.Error())
				continue
			}
			if len(versions) == 0 {
				continue
			}
			if state.ActiveVersion == "" {
				state.ActiveVersion = versions[len(versions)-1]
				if err := writeState(id, state); err != nil {
					failures = append(failures, err.Error())
					continue
				}
			}
			if err := m.start(id); err != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", id, err))
			}
		}
	}
	if len(failures) != 0 {
		return fmt.Errorf("restore failures: %s", strings.Join(failures, "; "))
	}
	return nil
}

func sandboxArguments(extension installedExtension) []string {
	id := extension.Manifest.ID
	arguments := []string{
		"--property=Type=exec", "--property=User=onekvm-extension", "--property=Group=onekvm-extension",
		"--property=NoNewPrivileges=yes",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes",
		"--property=ProtectKernelTunables=yes", "--property=ProtectKernelModules=yes",
		"--property=ProtectKernelLogs=yes", "--property=ProtectControlGroups=yes",
		"--property=ProtectClock=yes", "--property=ProtectHostname=yes",
		"--property=RestrictSUIDSGID=yes", "--property=LockPersonality=yes",
		"--property=RestrictRealtime=yes", "--property=SystemCallArchitectures=native",
		"--property=UMask=0027", "--property=ReadOnlyPaths=" + extension.Root,
		"--property=ReadOnlyPaths=" + appDataRoot + " " + pluginRuntimeRoot,
		"--property=ReadWritePaths=" + filepath.Join(appDataRoot, id),
		"--property=ReadWritePaths=" + filepath.Join(pluginRuntimeRoot, id, "sockets"),
	}
	permissions := make(map[string]bool)
	for _, permission := range extension.Manifest.Permissions {
		permissions[permission] = true
	}
	if permissions["network"] {
		families := "AF_UNIX AF_INET AF_INET6"
		if permissions["network-admin"] {
			families += " AF_NETLINK"
		}
		arguments = append(arguments, "--property=RestrictAddressFamilies="+families)
	} else {
		arguments = append(arguments, "--property=PrivateNetwork=yes", "--property=RestrictAddressFamilies=AF_UNIX")
	}
	devicePatterns := map[string][]string{
		"device-video": {"/dev/video*"}, "device-hid": {"/dev/hidg*"},
		"device-i2c": {"/dev/i2c-*"}, "gpio": {"/dev/gpiochip*"},
		"network-admin": {"/dev/net/tun"},
	}
	var devices []string
	for permission, patterns := range devicePatterns {
		if !permissions[permission] {
			continue
		}
		if permission == "device-i2c" {
			devices = append(devices, "char-i2c")
			continue
		}
		for _, pattern := range patterns {
			matches, _ := filepath.Glob(pattern)
			devices = append(devices, matches...)
		}
	}
	if len(devices) == 0 {
		arguments = append(arguments, "--property=PrivateDevices=yes")
	} else {
		sort.Strings(devices)
		arguments = append(arguments, "--property=PrivateDevices=no", "--property=DevicePolicy=closed")
		for _, device := range devices {
			arguments = append(arguments, "--property=DeviceAllow="+device+" rw")
		}
	}
	if permissions["network-admin"] {
		arguments = append(arguments,
			"--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW",
			"--property=AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW")
	}
	limits := extension.Manifest.ResourceLimits
	if limits.MemoryMax != "" {
		arguments = append(arguments, "--property=MemoryMax="+limits.MemoryMax)
	}
	if limits.CPUQuota != "" {
		arguments = append(arguments, "--property=CPUQuota="+limits.CPUQuota)
	}
	if limits.TasksMax > 0 {
		arguments = append(arguments, "--property=TasksMax="+strconv.Itoa(limits.TasksMax))
	}
	if limits.LimitNOFILE > 0 {
		arguments = append(arguments, "--property=LimitNOFILE="+strconv.Itoa(limits.LimitNOFILE))
	}
	return arguments
}

type configuredURL struct {
	name string
	url  *url.URL
}

type feedPolicy struct {
	metadataList string
	packageLists []string
}

func loadFeedPolicy(configName, trustedName string) (feedPolicy, error) {
	prefixes, err := readConfiguredURLs(trustedName, false)
	if err != nil {
		return feedPolicy{}, fmt.Errorf("read trusted feed prefixes: %w", err)
	}
	if len(prefixes) == 0 {
		return feedPolicy{}, fmt.Errorf("no trusted feed prefixes are configured")
	}
	feeds, err := readConfiguredURLs(configName, true)
	if err != nil {
		return feedPolicy{}, err
	}
	if len(feeds) == 0 {
		return feedPolicy{}, fmt.Errorf("no package feed is configured")
	}
	policy := feedPolicy{}
	for _, feed := range feeds {
		trusted := false
		for _, prefix := range prefixes {
			if sameURLPrefix(prefix.url, feed.url) {
				trusted = true
				break
			}
		}
		if !trusted {
			return feedPolicy{}, fmt.Errorf("feed URL %s is not trusted", feed.url.String())
		}
		if feed.name == "onekvm-metadata" {
			if policy.metadataList != "" {
				return feedPolicy{}, fmt.Errorf("multiple onekvm-metadata feeds are configured")
			}
			policy.metadataList = feed.name
		} else {
			policy.packageLists = append(policy.packageLists, feed.name)
		}
	}
	if policy.metadataList == "" {
		return feedPolicy{}, fmt.Errorf("signed onekvm-metadata feed is required")
	}
	return policy, nil
}

func readConfiguredURLs(filename string, feedSyntax bool) ([]configuredURL, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var values []configuredURL
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		value := line
		name := ""
		if feedSyntax {
			fields := strings.Fields(line)
			if len(fields) != 3 || (fields[0] != "src" && fields[0] != "src/gz") {
				return nil, fmt.Errorf("feed configuration contains a forbidden line: %q", line)
			}
			name = fields[1]
			value = fields[2]
		}
		parsed, err := url.Parse(value)
		if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return nil, fmt.Errorf("invalid feed URL %q", value)
		}
		values = append(values, configuredURL{name: name, url: parsed})
	}
	return values, scanner.Err()
}

func sameURLPrefix(prefix, feed *url.URL) bool {
	if !strings.EqualFold(prefix.Scheme, feed.Scheme) || !strings.EqualFold(prefix.Host, feed.Host) {
		return false
	}
	prefixPath := strings.TrimSuffix(path.Clean("/"+strings.TrimPrefix(prefix.Path, "/")), "/")
	feedPath := path.Clean("/" + strings.TrimPrefix(feed.Path, "/"))
	return prefixPath == "" || feedPath == prefixPath || strings.HasPrefix(feedPath, prefixPath+"/")
}

func validateFeedFreshness(metadataList, listsRoot string, now time.Time) error {
	data, err := os.ReadFile(filepath.Join(listsRoot, metadataList))
	if err != nil {
		return fmt.Errorf("read signed feed metadata: %w", err)
	}
	for _, paragraph := range bytes.Split(data, []byte("\n\n")) {
		if len(bytes.TrimSpace(paragraph)) == 0 {
			continue
		}
		fields, err := parseControl(paragraph)
		if err != nil || fields["Package"] != "onekvm-feed-metadata" {
			continue
		}
		value := fields["X-OneKVM-Feed-Valid-Until"]
		validUntil, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return fmt.Errorf("invalid feed expiration %q", value)
		}
		if !now.Before(validUntil) {
			return fmt.Errorf("feed expired at %s", validUntil.Format(time.RFC3339))
		}
		return nil
	}
	return fmt.Errorf("signed feed metadata package is missing")
}

func opkgArchitectures() (map[string]bool, error) {
	command, err := newOpkgCommand("print-architecture")
	if err != nil {
		return nil, err
	}
	output, err := command.Output()
	if err != nil {
		return nil, err
	}
	result := make(map[string]bool)
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "arch" {
			result[fields[1]] = true
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("opkg returned no accepted architectures")
	}
	return result, nil
}

func readState(id string) (pluginState, error) {
	if !idPattern.MatchString(id) {
		return pluginState{}, fmt.Errorf("invalid extension id %q", id)
	}
	data, err := os.ReadFile(filepath.Join(pluginConfigRoot, id+".json"))
	if os.IsNotExist(err) {
		return pluginState{}, nil
	}
	if err != nil {
		return pluginState{}, err
	}
	var state pluginState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return state, fmt.Errorf("invalid state for %s: %w", id, err)
	}
	if state.ActiveVersion != "" && !versionPattern.MatchString(state.ActiveVersion) {
		return state, fmt.Errorf("invalid active version in state for %s", id)
	}
	return state, nil
}

func extensionStateExists(id string) (bool, error) {
	if !idPattern.MatchString(id) {
		return false, fmt.Errorf("invalid extension id %q", id)
	}
	_, err := os.Stat(filepath.Join(pluginConfigRoot, id+".json"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// initializeDefaultEnabledStates covers extensions preinstalled in an image.
// Package-manager installation handles the same policy transactionally, but
// image construction places payloads directly under appsRoot and creates no
// persistent state. An existing state file always wins, including an explicit
// user choice to leave an extension disabled.
func initializeDefaultEnabledStates() error {
	entries, err := os.ReadDir(appsRoot)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		id := entry.Name()
		if !entry.IsDir() || !idPattern.MatchString(id) {
			continue
		}
		exists, err := extensionStateExists(id)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		extension, err := loadInstalled(id, "")
		if err != nil {
			// A damaged, manually copied, or partially removed opt-in
			// extension must not block initialization of unrelated defaults.
			// Its validation error remains visible through the catalog.
			continue
		}
		if !extension.Manifest.DefaultEnabled {
			continue
		}
		// A default must never bypass the same hardware restriction enforced
		// for an explicit install or start. Unsupported variants (NanoKVM
		// Lite, for example) remain installed but disabled and process-free.
		if err := validateDeviceVariant(extension.Manifest); err != nil {
			continue
		}
		if err := validateExtensionMemoryBudget(id, extension.Manifest); err != nil {
			continue
		}
		state := pluginState{
			Enabled:       true,
			ActiveVersion: extension.Manifest.Version,
			Revision:      1,
		}
		if err := writeState(id, state); err != nil {
			return err
		}
	}
	return nil
}

func migrateLegacyLayout() error {
	ids := make(map[string]bool)
	if entries, err := os.ReadDir(legacyStateRoot); err == nil {
		for _, entry := range entries {
			id := strings.TrimSuffix(entry.Name(), ".json")
			if !entry.IsDir() && filepath.Ext(entry.Name()) == ".json" && idPattern.MatchString(id) {
				ids[id] = true
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if entries, err := os.ReadDir(legacyConfigRoot); err == nil {
		for _, entry := range entries {
			if entry.IsDir() && idPattern.MatchString(entry.Name()) {
				ids[entry.Name()] = true
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	for _, id := range ordered {
		destination := filepath.Join(pluginConfigRoot, id+".json")
		if _, err := os.Stat(destination); err == nil {
			if _, err := readState(id); err != nil {
				return err
			}
			if err := removeLegacyConfig(id); err != nil {
				return err
			}
			continue
		} else if !os.IsNotExist(err) {
			return err
		}

		state, err := readLegacyState(id)
		if err != nil {
			return err
		}
		settings, err := readLegacySettings(id)
		if err != nil {
			return err
		}
		state.Settings = settings
		if err := writeState(id, state); err != nil {
			return err
		}
		if _, err := readState(id); err != nil {
			return err
		}
		if err := removeLegacyConfig(id); err != nil {
			return err
		}
	}
	return nil
}

func readLegacyState(id string) (pluginState, error) {
	data, err := os.ReadFile(filepath.Join(legacyStateRoot, id+".json"))
	if os.IsNotExist(err) {
		return pluginState{}, nil
	}
	if err != nil {
		return pluginState{}, err
	}
	var state pluginState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return pluginState{}, fmt.Errorf("invalid legacy state for %s: %w", id, err)
	}
	return state, nil
}

func readLegacySettings(id string) (map[string]any, error) {
	data, err := os.ReadFile(filepath.Join(legacyConfigRoot, id, "config.json"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var settings map[string]any
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, fmt.Errorf("invalid legacy settings for %s: %w", id, err)
	}
	return settings, nil
}

func removeLegacyConfig(id string) error {
	for _, name := range []string{
		filepath.Join(legacyStateRoot, id+".json"),
		filepath.Join(legacyConfigRoot, id, "config.json"),
	} {
		if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Remove(filepath.Join(legacyConfigRoot, id)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func writeState(id string, state pluginState) error {
	directory := pluginConfigRoot
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".state-")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(0600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(append(data, '\n')); err != nil {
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
	return os.Rename(name, filepath.Join(directory, id+".json"))
}

func prepareRuntimeDirs(id string) error {
	uid, gid, err := runtimeIDs("onekvm-extension")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(pluginRuntimeRoot, 0755); err != nil {
		return err
	}
	if err := os.Chmod(pluginRuntimeRoot, 0755); err != nil {
		return err
	}
	directories := []struct {
		path string
		uid  int
	}{
		{path: filepath.Join(appDataRoot, id), uid: uid},
		// The manager writes config.json before handing it to the extension.
		// Keep the runtime directory manager-owned so a root process with
		// CAP_DAC_OVERRIDE removed can still perform the atomic replacement.
		{path: filepath.Join(pluginRuntimeRoot, id), uid: os.Geteuid()},
		// Route backends bind Unix sockets here. Keeping this separate from the
		// manager-owned directory preserves atomic config replacement while
		// allowing the unprivileged extension process to create its endpoint.
		{path: filepath.Join(pluginRuntimeRoot, id, "sockets"), uid: uid},
	}
	for _, directory := range directories {
		if err := os.MkdirAll(directory.path, 0750); err != nil {
			return err
		}
		// MkdirAll is affected by the caller's umask and does not repair an
		// existing directory. Set the mode before transferring ownership: the
		// manager intentionally lacks CAP_FOWNER in the OneKVM service sandbox.
		info, err := os.Stat(directory.path)
		if err != nil {
			return err
		}
		if info.Mode().Perm() != 0750 {
			if err := os.Chmod(directory.path, 0750); err != nil {
				return err
			}
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("stat %s: ownership is unavailable", directory.path)
		}
		if int(stat.Uid) != directory.uid || int(stat.Gid) != gid {
			if err := os.Chown(directory.path, directory.uid, gid); err != nil {
				return err
			}
		}
	}
	return nil
}

func lookupRuntimeIDs(name string) (int, int, error) {
	file, err := os.Open("/etc/passwd")
	if err != nil {
		return 0, 0, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) < 4 || fields[0] != name {
			continue
		}
		uid, uidErr := strconv.Atoi(fields[2])
		gid, gidErr := strconv.Atoi(fields[3])
		if uidErr != nil || gidErr != nil {
			return 0, 0, fmt.Errorf("invalid runtime account %s", name)
		}
		return uid, gid, nil
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, err
	}
	return 0, 0, fmt.Errorf("runtime account %s does not exist", name)
}

func withLock(fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(managerLock), 0755); err != nil {
		return err
	}
	file, err := os.OpenFile(managerLock, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	return fn()
}

func runCommand(stdout, stderr *os.File, name string, arguments ...string) error {
	var command *exec.Cmd
	if name == opkgCommand {
		var err error
		command, err = newOpkgCommand(arguments...)
		if err != nil {
			return err
		}
	} else {
		command = exec.Command(name, arguments...)
	}
	command.Stdout, command.Stderr = stdout, stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(name), err)
	}
	return nil
}

func newOpkgCommand(arguments ...string) (*exec.Cmd, error) {
	if err := os.MkdirAll(opkgTmpRoot, 0o700); err != nil {
		return nil, fmt.Errorf("prepare opkg temporary directory: %w", err)
	}
	arguments = append([]string{"--tmp-dir", opkgTmpRoot}, arguments...)
	return exec.Command(opkgCommand, arguments...), nil
}

func packageInstalled(name string) bool {
	_, installed := packageInstalledVersion(name)
	return installed
}

func packageInstalledVersion(name string) (string, bool) {
	command, err := newOpkgCommand("status", name)
	if err != nil {
		return "", false
	}
	output, err := command.Output()
	if err != nil {
		return "", false
	}
	fields, err := parseControl(output)
	if err != nil || !strings.HasSuffix(fields["Status"], " installed") {
		return "", false
	}
	return fields["Version"], true
}

func unitName(id string) string {
	return "onekvm-extension-" + id + ".service"
}

func extensionRunning(id string, controller bool) bool {
	if !controller {
		return exec.Command(systemctlCommand, "is-active", "--quiet", unitName(id)).Run() == nil
	}
	return len(extensionHelperInstances(id)) != 0
}

func unitMissing(err error) bool {
	var exitError *exec.ExitError
	return errors.As(err, &exitError) && exitError.ExitCode() == 5
}
