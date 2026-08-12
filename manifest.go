package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
)

var (
	idPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$`)
)

type manifest struct {
	ManifestVersion     int                   `json:"manifest_version,omitempty"`
	ID                  string                `json:"id"`
	Name                string                `json:"name,omitempty"`
	Description         string                `json:"description,omitempty"`
	I18n                manifestI18n          `json:"i18n,omitempty"`
	Version             string                `json:"version"`
	APIVersion          int                   `json:"api_version"`
	Architecture        string                `json:"architecture"`
	Kind                string                `json:"kind,omitempty"`
	Author              string                `json:"author,omitempty"`
	Homepage            string                `json:"homepage,omitempty"`
	Entrypoint          string                `json:"entrypoint"`
	KernelModules       []string              `json:"kernel_modules,omitempty"`
	Permissions         []string              `json:"permissions"`
	Capabilities        []string              `json:"capabilities,omitempty"`
	Video               *manifestVideo        `json:"video,omitempty"`
	DeviceVariants      []string              `json:"device_variants,omitempty"`
	DeviceCompatibility []deviceCompatibility `json:"device_compatibility,omitempty"`
	DefaultEnabled      bool                  `json:"default_enabled,omitempty"`
	MemoryBudget        string                `json:"memory_budget,omitempty"`
	ActivationConflicts []activationConflict  `json:"activation_conflicts,omitempty"`
	Services            []manifestService     `json:"services,omitempty"`
	Icon                *pageIcon             `json:"icon,omitempty"`
	Page                *extensionPage        `json:"page,omitempty"`
	Routes              []extensionRoute      `json:"routes,omitempty"`
	Lifecycle           lifecycleHooks        `json:"lifecycle,omitempty"`
	Controller          *controllerSpec       `json:"controller,omitempty"`
	Methods             map[string]methodSpec `json:"methods,omitempty"`
	SettingsReload      string                `json:"settings_reload,omitempty"`
	SettingsSchema      settingsSchema        `json:"settings_schema,omitempty"`
	SecretFields        []string              `json:"secret_fields,omitempty"`
	ResourceLimits      resourceLimits        `json:"resource_limits,omitempty"`
	Healthcheck         healthcheck           `json:"healthcheck"`
}

// manifestVideo asks the host to render and persist a standard, independent
// encoder configuration for this extension. Settings="all" currently exposes
// all encoder controls; ModeSelect constrains the codec selector.
type manifestVideo struct {
	Settings   string   `json:"settings"`
	ModeSelect []string `json:"mode_select"`
}

type deviceCompatibility struct {
	Machine  string   `json:"machine"`
	Variants []string `json:"variants,omitempty"`
}

type manifestTranslation struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type manifestI18n map[string]manifestTranslation

type extensionPage struct {
	Title      string    `json:"title"`
	Renderer   string    `json:"renderer,omitempty"`
	Entrypoint string    `json:"entrypoint"`
	Icon       *pageIcon `json:"icon,omitempty"`
}

type pageIcon struct {
	Source string `json:"source"`
	Name   string `json:"name,omitempty"`
	Path   string `json:"path,omitempty"`
}

// extensionRoute exposes one extension-owned endpoint through the OneKVM web
// server. Paths are always placed below a per-extension namespace; an
// extension can never shadow a core API or another extension. Unix sockets are
// resolved below the manager-created runtime sockets directory, HTTP backends
// are restricted to a loopback port, and file backends expose only the
// extension version's web/ directory.
type extensionRoute struct {
	Path    string `json:"path"`
	Backend string `json:"backend"`
	Socket  string `json:"socket,omitempty"`
	Port    int    `json:"port,omitempty"`
	Auth    string `json:"auth"`
}

type lifecycleHooks struct {
	Enable  []string `json:"enable,omitempty"`
	Disable []string `json:"disable,omitempty"`
}

type activationConflict struct {
	Extension string   `json:"extension"`
	Machines  []string `json:"machines,omitempty"`
}

// manifestService registers a long-running process with OneKVM's service
// catalog. Legacy extensions map every declared service to their main unit;
// controller extensions map the service ID to their named instance unit.
type manifestService struct {
	ID   string       `json:"id"`
	I18n manifestI18n `json:"i18n"`
}

// controllerSpec describes a short-lived, language-independent extension
// controller. The executable receives one JSON lifecycle event on stdin and
// returns a declarative action plan on stdout; it never supervises processes
// or talks to systemd directly.
type controllerSpec struct {
	Runtime        string   `json:"runtime"`
	Entrypoint     string   `json:"entrypoint"`
	Arguments      []string `json:"arguments,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

type methodSpec struct {
	AvailableWhenDisabled bool `json:"available_when_disabled,omitempty"`
}

type settingsSchema struct {
	Type                 string                     `json:"type"`
	AdditionalProperties bool                       `json:"additionalProperties"`
	Required             []string                   `json:"required,omitempty"`
	Properties           map[string]settingProperty `json:"properties"`
}

type settingProperty struct {
	Type         string            `json:"type"`
	Title        string            `json:"title"`
	I18n         localizedText     `json:"i18n,omitempty"`
	Format       string            `json:"format,omitempty"`
	Default      json.RawMessage   `json:"default,omitempty"`
	Enum         []json.RawMessage `json:"enum,omitempty"`
	Minimum      *float64          `json:"minimum,omitempty"`
	Maximum      *float64          `json:"maximum,omitempty"`
	MaxLength    *int              `json:"maxLength,omitempty"`
	ReadOnly     bool              `json:"readOnly,omitempty"`
	EnabledWhen  *settingCondition `json:"enabled_when,omitempty"`
	RequiredWhen *settingCondition `json:"required_when,omitempty"`
}

type settingCondition struct {
	Field  string          `json:"field"`
	Equals json.RawMessage `json:"equals"`
}

type localizedText map[string]string

type resourceLimits struct {
	MemoryMax   string `json:"memory_max,omitempty"`
	CPUQuota    string `json:"cpu_quota,omitempty"`
	TasksMax    int    `json:"tasks_max,omitempty"`
	LimitNOFILE int    `json:"limit_nofile,omitempty"`
}

type healthcheck struct {
	Type           string   `json:"type"`
	Command        []string `json:"command"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

func decodeManifest(data []byte) (manifest, error) {
	var value manifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, fmt.Errorf("decode manifest: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return value, fmt.Errorf("manifest contains trailing JSON values")
	}
	if value.Page != nil && value.Page.Renderer == "" {
		value.Page.Renderer = "html"
	}
	if value.APIVersion == 2 {
		if len(value.I18n) == 0 && value.Name != "" {
			description := value.Description
			if strings.TrimSpace(description) == "" {
				description = "OneKVM extension"
			}
			value.I18n = manifestI18n{"default": {Name: value.Name, Description: description}}
		}
		if fallback, ok := value.I18n["default"]; ok {
			value.Name, value.Description = fallback.Name, fallback.Description
		}
	}
	if err := validateManifest(value); err != nil {
		return value, err
	}
	if value.APIVersion == 1 {
		value.Name = value.ID
		value.Description = "OneKVM extension"
		value.Kind = "service"
		value.SettingsSchema = settingsSchema{Type: "object", Properties: map[string]settingProperty{}}
	}
	return value, nil
}

func validateManifest(value manifest) error {
	if value.ManifestVersion < 0 || value.ManifestVersion > 1 {
		return fmt.Errorf("unsupported manifest version %d", value.ManifestVersion)
	}
	if !idPattern.MatchString(value.ID) {
		return fmt.Errorf("invalid extension id %q", value.ID)
	}
	if !versionPattern.MatchString(value.Version) {
		return fmt.Errorf("invalid extension version %q", value.Version)
	}
	if value.APIVersion != 1 && value.APIVersion != 2 {
		return fmt.Errorf("unsupported plugin API version %d", value.APIVersion)
	}
	if value.Author != "" && (strings.TrimSpace(value.Author) != value.Author || len(value.Author) > 120) {
		return fmt.Errorf("invalid author %q", value.Author)
	}
	if value.Homepage != "" {
		parsed, err := url.ParseRequestURI(value.Homepage)
		if err != nil || parsed.Host == "" || parsed.User != nil ||
			(parsed.Scheme != "http" && parsed.Scheme != "https") {
			return fmt.Errorf("invalid homepage %q", value.Homepage)
		}
	}
	if value.MemoryBudget != "" {
		if _, err := parseMemorySize(value.MemoryBudget); err != nil {
			return fmt.Errorf("invalid memory_budget %q", value.MemoryBudget)
		}
	}
	architecture := runtimeArchitecture()
	if value.Architecture != architecture {
		return fmt.Errorf("manifest architecture %q does not match %q", value.Architecture, architecture)
	}
	if !safeRelativePath(value.Entrypoint) {
		return fmt.Errorf("unsafe entrypoint %q", value.Entrypoint)
	}
	if value.APIVersion == 2 {
		if err := validateManifestV2(value); err != nil {
			return err
		}
	}
	if value.Video != nil {
		if value.Video.Settings != "all" {
			return fmt.Errorf("video.settings must be all")
		}
		if len(value.Video.ModeSelect) == 0 {
			return fmt.Errorf("video.mode_select must contain at least one codec")
		}
		seen := map[string]bool{}
		for _, codec := range value.Video.ModeSelect {
			if codec != "h264" && codec != "h265" && codec != "mjpeg" {
				return fmt.Errorf("video.mode_select contains unsupported codec %q", codec)
			}
			if seen[codec] {
				return fmt.Errorf("video.mode_select contains duplicate codec %q", codec)
			}
			seen[codec] = true
		}
		if !slices.Contains(value.Capabilities, "video.encoded") &&
			!slices.Contains(value.Capabilities, "video.mjpeg") {
			return fmt.Errorf("video settings require a video capability")
		}
		codec, ok := value.SettingsSchema.Properties["codec"]
		if !ok || codec.Type != "string" || len(codec.Enum) == 0 {
			return fmt.Errorf("video settings require an enumerated codec setting")
		}
		var declared []string
		for _, encoded := range codec.Enum {
			var mode string
			if json.Unmarshal(encoded, &mode) != nil {
				return fmt.Errorf("video codec enum must contain strings")
			}
			declared = append(declared, mode)
		}
		if !slices.Equal(declared, value.Video.ModeSelect) {
			return fmt.Errorf("video.mode_select must match the codec setting enum")
		}
	}
	for name, command := range map[string][]string{
		"enable": value.Lifecycle.Enable, "disable": value.Lifecycle.Disable,
	} {
		if len(command) == 0 {
			continue
		}
		if !safeRelativePath(command[0]) {
			return fmt.Errorf("unsafe lifecycle %s executable %q", name, command[0])
		}
		for _, argument := range command {
			if argument == "" || strings.IndexByte(argument, 0) >= 0 {
				return fmt.Errorf("lifecycle %s arguments must be non-empty strings", name)
			}
		}
	}
	seenKernelModules := make(map[string]bool, len(value.KernelModules))
	if len(value.KernelModules) > 16 {
		return fmt.Errorf("extension may require at most 16 kernel modules")
	}
	for _, module := range value.KernelModules {
		if !kernelModuleNamePattern.MatchString(module) {
			return fmt.Errorf("invalid kernel module name %q", module)
		}
		if seenKernelModules[module] {
			return fmt.Errorf("duplicate kernel module %q", module)
		}
		seenKernelModules[module] = true
	}
	if value.Controller != nil {
		controller := value.Controller
		if controller.Runtime != "executable" {
			return fmt.Errorf("unsupported controller runtime %q", controller.Runtime)
		}
		if !safeRelativePath(controller.Entrypoint) {
			return fmt.Errorf("unsafe controller entrypoint %q", controller.Entrypoint)
		}
		if controller.TimeoutSeconds < 1 || controller.TimeoutSeconds > 30 {
			return fmt.Errorf("controller timeout must be between 1 and 30 seconds")
		}
		for _, argument := range controller.Arguments {
			if argument == "" || strings.IndexByte(argument, 0) >= 0 {
				return fmt.Errorf("controller arguments must be non-empty strings")
			}
		}
		if len(value.Lifecycle.Enable) != 0 || len(value.Lifecycle.Disable) != 0 {
			return fmt.Errorf("controller extensions cannot also declare legacy lifecycle hooks")
		}
	}
	for name := range value.Methods {
		if !methodNamePattern.MatchString(name) {
			return fmt.Errorf("invalid public method name %q", name)
		}
		if value.Controller == nil {
			return fmt.Errorf("public methods require a controller")
		}
	}
	allowed := map[string]bool{
		"network": true, "device-video": true, "device-hid": true, "gpio": true,
		"device-i2c": true, "network-admin": true,
	}
	seen := make(map[string]bool)
	for _, permission := range value.Permissions {
		if !allowed[permission] {
			return fmt.Errorf("unsupported permission %q", permission)
		}
		if seen[permission] {
			return fmt.Errorf("duplicate permission %q", permission)
		}
		seen[permission] = true
	}
	seenConflicts := make(map[string]bool)
	for _, conflict := range value.ActivationConflicts {
		if !idPattern.MatchString(conflict.Extension) || conflict.Extension == value.ID {
			return fmt.Errorf("invalid activation conflict extension %q", conflict.Extension)
		}
		if seenConflicts[conflict.Extension] {
			return fmt.Errorf("duplicate activation conflict extension %q", conflict.Extension)
		}
		seenConflicts[conflict.Extension] = true
		seenMachines := make(map[string]bool)
		for _, machine := range conflict.Machines {
			if !idPattern.MatchString(machine) {
				return fmt.Errorf("invalid activation conflict machine %q", machine)
			}
			if seenMachines[machine] {
				return fmt.Errorf("duplicate activation conflict machine %q", machine)
			}
			seenMachines[machine] = true
		}
	}
	if value.Healthcheck.Type != "exec" || len(value.Healthcheck.Command) == 0 {
		return fmt.Errorf("an exec healthcheck is required")
	}
	if !safeRelativePath(value.Healthcheck.Command[0]) {
		return fmt.Errorf("unsafe healthcheck executable %q", value.Healthcheck.Command[0])
	}
	for _, argument := range value.Healthcheck.Command {
		if argument == "" || strings.IndexByte(argument, 0) >= 0 {
			return fmt.Errorf("healthcheck arguments must be non-empty strings")
		}
	}
	if value.Healthcheck.TimeoutSeconds < 1 || value.Healthcheck.TimeoutSeconds > 60 {
		return fmt.Errorf("healthcheck timeout must be between 1 and 60 seconds")
	}
	return nil
}

func validateManifestV2(value manifest) error {
	if len(value.I18n) == 0 {
		return fmt.Errorf("manifest i18n.default is required")
	}
	if _, ok := value.I18n["default"]; !ok {
		return fmt.Errorf("manifest i18n.default is required")
	}
	for locale, translation := range value.I18n {
		if locale != "default" && !localePattern.MatchString(locale) {
			return fmt.Errorf("invalid manifest locale %q", locale)
		}
		if strings.TrimSpace(translation.Name) == "" || len(translation.Name) > 80 {
			return fmt.Errorf("manifest %s name must contain 1 to 80 characters", locale)
		}
		if strings.TrimSpace(translation.Description) == "" || len(translation.Description) > 280 {
			return fmt.Errorf("manifest %s description must contain 1 to 280 characters", locale)
		}
	}
	if err := validatePageIcon(value.Icon); err != nil {
		return fmt.Errorf("extension icon: %w", err)
	}
	seenVariants := make(map[string]bool)
	for _, variant := range value.DeviceVariants {
		if !deviceVariantPattern.MatchString(variant) {
			return fmt.Errorf("invalid device variant %q", variant)
		}
		if seenVariants[variant] {
			return fmt.Errorf("duplicate device variant %q", variant)
		}
		seenVariants[variant] = true
	}
	if len(value.DeviceVariants) > 0 && len(value.DeviceCompatibility) > 0 {
		return fmt.Errorf("device_variants and device_compatibility are mutually exclusive")
	}
	seenMachines := make(map[string]bool)
	for _, compatibility := range value.DeviceCompatibility {
		if !idPattern.MatchString(compatibility.Machine) {
			return fmt.Errorf("invalid compatible machine %q", compatibility.Machine)
		}
		if seenMachines[compatibility.Machine] {
			return fmt.Errorf("duplicate compatible machine %q", compatibility.Machine)
		}
		seenMachines[compatibility.Machine] = true
		seenCompatibilityVariants := make(map[string]bool)
		for _, variant := range compatibility.Variants {
			if !deviceVariantPattern.MatchString(variant) {
				return fmt.Errorf("invalid device variant %q for machine %s", variant, compatibility.Machine)
			}
			if seenCompatibilityVariants[variant] {
				return fmt.Errorf("duplicate device variant %q for machine %s", variant, compatibility.Machine)
			}
			seenCompatibilityVariants[variant] = true
		}
	}
	seenServices := make(map[string]bool)
	for _, service := range value.Services {
		if !methodNamePattern.MatchString(service.ID) {
			return fmt.Errorf("invalid service id %q", service.ID)
		}
		if seenServices[service.ID] {
			return fmt.Errorf("duplicate service id %q", service.ID)
		}
		seenServices[service.ID] = true
		if len(service.I18n) == 0 {
			return fmt.Errorf("service %s i18n.default is required", service.ID)
		}
		if _, ok := service.I18n["default"]; !ok {
			return fmt.Errorf("service %s i18n.default is required", service.ID)
		}
		for locale, translation := range service.I18n {
			if locale != "default" && !localePattern.MatchString(locale) {
				return fmt.Errorf("invalid service %s locale %q", service.ID, locale)
			}
			if strings.TrimSpace(translation.Name) == "" || len(translation.Name) > 80 {
				return fmt.Errorf("service %s %s name must contain 1 to 80 characters", service.ID, locale)
			}
			if strings.TrimSpace(translation.Description) == "" || len(translation.Description) > 280 {
				return fmt.Errorf("service %s %s description must contain 1 to 280 characters", service.ID, locale)
			}
		}
	}
	if value.Kind != "protocol" && value.Kind != "service" {
		return fmt.Errorf("unsupported extension kind %q", value.Kind)
	}
	if value.SettingsReload != "" && value.SettingsReload != "watch" {
		return fmt.Errorf("unsupported settings_reload %q", value.SettingsReload)
	}
	if err := validateExtensionPage(value.Page); err != nil {
		return err
	}
	if err := validateExtensionRoutes(value.Routes, value.Permissions); err != nil {
		return err
	}
	allowedCapabilities := map[string]bool{
		"video.encoded": true, "video.mjpeg": true, "audio.encoded": true, "hid": true, "atx": true,
	}
	seen := make(map[string]bool)
	for _, capability := range value.Capabilities {
		if !allowedCapabilities[capability] {
			return fmt.Errorf("unsupported capability %q", capability)
		}
		if seen[capability] {
			return fmt.Errorf("duplicate capability %q", capability)
		}
		seen[capability] = true
	}
	if value.Kind == "protocol" {
		if len(value.KernelModules) != 0 {
			return fmt.Errorf("protocol extensions may not require kernel modules")
		}
		hasMedia := false
		hasNetwork := false
		for _, capability := range value.Capabilities {
			if strings.HasPrefix(capability, "video.") || strings.HasPrefix(capability, "audio.") {
				hasMedia = true
			}
		}
		for _, permission := range value.Permissions {
			if permission == "network" {
				hasNetwork = true
			}
			if strings.HasPrefix(permission, "device-") || permission == "gpio" || permission == "network-admin" {
				return fmt.Errorf("protocol extensions may not access devices directly")
			}
		}
		if !hasMedia {
			return fmt.Errorf("protocol extensions require a media capability")
		}
		if !hasNetwork {
			return fmt.Errorf("protocol extensions require network permission")
		}
	}
	if err := validateSettingsSchema(value.SettingsSchema, value.SecretFields); err != nil {
		return err
	}
	return validateResourceLimits(value.ResourceLimits)
}

var lucideIconPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var kernelModuleNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
var deviceVariantPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
var localePattern = regexp.MustCompile(`^[a-z]{2,3}(?:[-_][A-Za-z0-9]{2,8})*$`)
var methodNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
var routePathPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}(?:/[a-z0-9][a-z0-9._-]{0,62})*$`)

func validateExtensionRoutes(routes []extensionRoute, permissions []string) error {
	if len(routes) > 16 {
		return fmt.Errorf("extension may register at most 16 routes")
	}
	hasNetwork := false
	for _, permission := range permissions {
		hasNetwork = hasNetwork || permission == "network"
	}
	seen := make(map[string]bool, len(routes))
	for _, route := range routes {
		if route.Path != "" && (!routePathPattern.MatchString(route.Path) || len(route.Path) > 128) {
			return fmt.Errorf("invalid extension route path %q", route.Path)
		}
		if seen[route.Path] {
			return fmt.Errorf("duplicate extension route path %q", route.Path)
		}
		for existing := range seen {
			if route.Path == "" || existing == "" || strings.HasPrefix(route.Path, existing+"/") || strings.HasPrefix(existing, route.Path+"/") {
				return fmt.Errorf("extension route paths %q and %q overlap", existing, route.Path)
			}
		}
		seen[route.Path] = true
		if route.Auth != "session" && route.Auth != "passthrough" {
			return fmt.Errorf("extension route %q has unsupported auth mode %q", route.Path, route.Auth)
		}
		switch route.Backend {
		case "file":
			if route.Socket != "" || route.Port != 0 {
				return fmt.Errorf("extension file route %q does not accept socket or port", route.Path)
			}
		case "unix":
			if !safeRelativePath(route.Socket) || strings.Contains(route.Socket, "/") || route.Port != 0 {
				return fmt.Errorf("extension Unix route %q requires only a socket filename", route.Path)
			}
		case "http":
			if route.Socket != "" || route.Port < 1024 || route.Port > 65535 {
				return fmt.Errorf("extension HTTP route %q requires a loopback port between 1024 and 65535", route.Path)
			}
			if !hasNetwork {
				return fmt.Errorf("extension HTTP route %q requires network permission", route.Path)
			}
		default:
			return fmt.Errorf("extension route %q has unsupported backend %q", route.Path, route.Backend)
		}
	}
	return nil
}

func validateExtensionPage(pageValue *extensionPage) error {
	if pageValue == nil {
		return nil
	}
	if strings.TrimSpace(pageValue.Title) == "" || len(pageValue.Title) > 80 {
		return fmt.Errorf("extension page title must contain 1 to 80 characters")
	}
	if pageValue.Renderer != "html" && pageValue.Renderer != "layout" && pageValue.Renderer != "vue" {
		return fmt.Errorf("unsupported extension page renderer %q", pageValue.Renderer)
	}
	extension := ".html"
	if pageValue.Renderer == "layout" {
		extension = ".json"
	} else if pageValue.Renderer == "vue" {
		extension = ".js"
	}
	if !safeRelativePath(pageValue.Entrypoint) ||
		!strings.HasPrefix(pageValue.Entrypoint, "web/") ||
		path.Ext(pageValue.Entrypoint) != extension {
		return fmt.Errorf("extension %s page entrypoint must be a %s file under web/", pageValue.Renderer, extension)
	}
	return validatePageIcon(pageValue.Icon)
}

func validatePageIcon(icon *pageIcon) error {
	if icon == nil {
		return nil
	}
	switch icon.Source {
	case "lucide":
		if !lucideIconPattern.MatchString(icon.Name) || icon.Path != "" {
			return fmt.Errorf("lucide page icon requires only a kebab-case name")
		}
	case "custom":
		extension := strings.ToLower(path.Ext(icon.Path))
		if icon.Name != "" || !safeRelativePath(icon.Path) || !strings.HasPrefix(icon.Path, "web/") ||
			(extension != ".svg" && extension != ".png" && extension != ".webp") {
			return fmt.Errorf("custom page icon requires only an SVG, PNG, or WebP path under web/")
		}
	default:
		return fmt.Errorf("unsupported page icon source %q", icon.Source)
	}
	return nil
}

var settingNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

func validateSettingsSchema(schema settingsSchema, secretFields []string) error {
	if schema.Type != "object" || schema.AdditionalProperties {
		return fmt.Errorf("settings_schema must be an object with additionalProperties=false")
	}
	if schema.Properties == nil {
		return fmt.Errorf("settings_schema properties are required")
	}
	for name, property := range schema.Properties {
		if !settingNamePattern.MatchString(name) {
			return fmt.Errorf("invalid setting name %q", name)
		}
		if strings.TrimSpace(property.Title) == "" || len(property.Title) > 80 {
			return fmt.Errorf("setting %s title must contain 1 to 80 characters", name)
		}
		if len(property.I18n) != 0 {
			if err := validateLocalizedText("setting "+name, property.Title, property.I18n); err != nil {
				return err
			}
		}
		switch property.Type {
		case "string", "integer", "number", "boolean":
		default:
			return fmt.Errorf("setting %s has unsupported type %q", name, property.Type)
		}
		if property.Format != "" && property.Format != "password" && property.Format != "address" && property.Format != "network-address" && property.Format != "path" {
			return fmt.Errorf("setting %s has unsupported format %q", name, property.Format)
		}
		if property.Minimum != nil && property.Maximum != nil && *property.Minimum > *property.Maximum {
			return fmt.Errorf("setting %s minimum exceeds maximum", name)
		}
		if property.MaxLength != nil && (*property.MaxLength < 1 || *property.MaxLength > 4096) {
			return fmt.Errorf("setting %s maxLength is out of range", name)
		}
		if len(property.Default) != 0 {
			var defaultValue any
			if err := json.Unmarshal(property.Default, &defaultValue); err != nil {
				return fmt.Errorf("setting %s has invalid default: %w", name, err)
			}
			if err := validateSettingValue(name, property, defaultValue); err != nil {
				return fmt.Errorf("setting %s default: %w", name, err)
			}
		}
		if len(property.Enum) != 0 {
			seen := map[string]bool{}
			for _, encoded := range property.Enum {
				var enumValue any
				if err := json.Unmarshal(encoded, &enumValue); err != nil {
					return fmt.Errorf("setting %s has invalid enum value: %w", name, err)
				}
				if err := validateSettingValue(name, property.withoutEnum(), enumValue); err != nil {
					return fmt.Errorf("setting %s enum: %w", name, err)
				}
				key := string(encoded)
				if seen[key] {
					return fmt.Errorf("setting %s has duplicate enum value", name)
				}
				seen[key] = true
			}
		}
	}
	for name, property := range schema.Properties {
		for label, condition := range map[string]*settingCondition{
			"enabled_when": property.EnabledWhen, "required_when": property.RequiredWhen,
		} {
			if condition == nil {
				continue
			}
			if condition.Field == name || !settingNamePattern.MatchString(condition.Field) {
				return fmt.Errorf("setting %s %s has invalid field %q", name, label, condition.Field)
			}
			source, ok := schema.Properties[condition.Field]
			if !ok {
				return fmt.Errorf("setting %s %s references unknown setting %q", name, label, condition.Field)
			}
			if len(condition.Equals) == 0 {
				return fmt.Errorf("setting %s %s equals value is required", name, label)
			}
			var expected any
			if err := json.Unmarshal(condition.Equals, &expected); err != nil {
				return fmt.Errorf("setting %s %s has invalid equals value", name, label)
			}
			if err := validateSettingValue(condition.Field, source, expected); err != nil {
				return fmt.Errorf("setting %s %s equals: %w", name, label, err)
			}
		}
	}
	required := make(map[string]bool)
	for _, name := range schema.Required {
		if _, ok := schema.Properties[name]; !ok {
			return fmt.Errorf("required setting %q is not declared", name)
		}
		if required[name] {
			return fmt.Errorf("duplicate required setting %q", name)
		}
		required[name] = true
		if len(schema.Properties[name].Default) == 0 {
			return fmt.Errorf("required setting %q must define a default", name)
		}
	}
	secrets := make(map[string]bool)
	for _, pointer := range secretFields {
		name := strings.TrimPrefix(pointer, "/")
		property, ok := schema.Properties[name]
		if pointer != "/"+name || !ok || property.Type != "string" || property.Format != "password" {
			return fmt.Errorf("invalid secret field %q", pointer)
		}
		if secrets[pointer] {
			return fmt.Errorf("duplicate secret field %q", pointer)
		}
		secrets[pointer] = true
	}
	return nil
}

func (p settingProperty) withoutEnum() settingProperty {
	p.Enum = nil
	return p
}

func validateLocalizedText(label, fallback string, translations localizedText) error {
	defaultValue, ok := translations["default"]
	if !ok {
		return fmt.Errorf("%s i18n.default is required", label)
	}
	if defaultValue != fallback {
		return fmt.Errorf("%s i18n.default must match title", label)
	}
	for locale, value := range translations {
		if locale != "default" && !localePattern.MatchString(locale) {
			return fmt.Errorf("%s has invalid locale %q", label, locale)
		}
		if strings.TrimSpace(value) == "" || len(value) > 80 {
			return fmt.Errorf("%s locale %s must contain 1 to 80 characters", label, locale)
		}
	}
	return nil
}

func validateResourceLimits(limits resourceLimits) error {
	memoryPattern := regexp.MustCompile(`^[1-9][0-9]*(K|M|G)$`)
	cpuPattern := regexp.MustCompile(`^[1-9][0-9]{0,2}%$`)
	if !memoryPattern.MatchString(limits.MemoryMax) {
		return fmt.Errorf("invalid memory_max %q", limits.MemoryMax)
	}
	if !cpuPattern.MatchString(limits.CPUQuota) {
		return fmt.Errorf("invalid cpu_quota %q", limits.CPUQuota)
	}
	if limits.TasksMax < 1 || limits.TasksMax > 4096 {
		return fmt.Errorf("tasks_max is out of range")
	}
	if limits.LimitNOFILE < 1 || limits.LimitNOFILE > 1<<20 {
		return fmt.Errorf("limit_nofile is out of range")
	}
	return nil
}

func runtimeArchitecture() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	default:
		return runtime.GOARCH
	}
}

func safeRelativePath(name string) bool {
	return name != "" && !path.IsAbs(name) && path.Clean(name) == name &&
		name != "." && name != ".." && !strings.HasPrefix(name, "../") &&
		!strings.Contains(name, `\`) && strings.IndexByte(name, 0) < 0
}

type installedExtension struct {
	Manifest manifest
	Root     string
}

func loadInstalled(id, version string) (installedExtension, error) {
	if !idPattern.MatchString(id) {
		return installedExtension{}, fmt.Errorf("invalid extension id %q", id)
	}
	if version == "" {
		versions, err := installedVersions(id)
		if err != nil {
			return installedExtension{}, err
		}
		if len(versions) == 0 {
			return installedExtension{}, fmt.Errorf("extension %s is not installed", id)
		}
		version = versions[len(versions)-1]
	}
	if !versionPattern.MatchString(version) {
		return installedExtension{}, fmt.Errorf("invalid extension version %q", version)
	}
	root := filepath.Join(appsRoot, id, version)
	data, err := os.ReadFile(filepath.Join(root, "manifest.json"))
	if err != nil {
		return installedExtension{}, fmt.Errorf("read manifest: %w", err)
	}
	value, err := decodeManifest(data)
	if err != nil {
		return installedExtension{}, err
	}
	if value.ID != id || value.Version != version {
		return installedExtension{}, fmt.Errorf("manifest identity does not match installation path")
	}
	if err := validateInstalledTree(root, value); err != nil {
		return installedExtension{}, err
	}
	return installedExtension{Manifest: value, Root: root}, nil
}

func installedVersions(id string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(appsRoot, id))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var versions []string
	for _, entry := range entries {
		if entry.IsDir() && versionPattern.MatchString(entry.Name()) {
			versions = append(versions, entry.Name())
		}
	}
	sort.Strings(versions)
	return versions, nil
}

func validateInstalledTree(root string, value manifest) error {
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	err = filepath.WalkDir(root, func(name string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink == 0 {
			return nil
		}
		resolved, err := filepath.EvalSymlinks(name)
		if err != nil {
			return err
		}
		if !withinRoot(resolvedRoot, resolved) {
			return fmt.Errorf("symlink %s escapes extension root", name)
		}
		return nil
	})
	if err != nil {
		return err
	}
	executables := []string{value.Entrypoint, value.Healthcheck.Command[0]}
	if value.Controller != nil {
		executables = append(executables, value.Controller.Entrypoint)
	}
	if len(value.Lifecycle.Enable) != 0 {
		executables = append(executables, value.Lifecycle.Enable[0])
	}
	if len(value.Lifecycle.Disable) != 0 {
		executables = append(executables, value.Lifecycle.Disable[0])
	}
	for _, relative := range executables {
		name := filepath.Join(root, filepath.FromSlash(relative))
		resolved, err := filepath.EvalSymlinks(name)
		if err != nil || !withinRoot(resolvedRoot, resolved) {
			return fmt.Errorf("executable %s is missing or escapes extension root", relative)
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
			return fmt.Errorf("executable %s is not an executable regular file", relative)
		}
	}
	if value.Page != nil {
		name := filepath.Join(root, filepath.FromSlash(value.Page.Entrypoint))
		resolved, err := filepath.EvalSymlinks(name)
		if err != nil || !withinRoot(resolvedRoot, resolved) {
			return fmt.Errorf("extension page %s is missing or escapes extension root", value.Page.Entrypoint)
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("extension page %s is not a regular file", value.Page.Entrypoint)
		}
		if value.Page.Renderer == "layout" {
			data, err := os.ReadFile(resolved)
			if err != nil {
				return err
			}
			if _, err := decodeLayout(data, value.SettingsSchema); err != nil {
				return fmt.Errorf("extension layout page: %w", err)
			}
		}
		if value.Page.Icon != nil && value.Page.Icon.Source == "custom" {
			name := filepath.Join(root, filepath.FromSlash(value.Page.Icon.Path))
			resolved, err := filepath.EvalSymlinks(name)
			if err != nil || !withinRoot(resolvedRoot, resolved) {
				return fmt.Errorf("extension page icon %s is missing or escapes extension root", value.Page.Icon.Path)
			}
			info, err := os.Stat(resolved)
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("extension page icon %s is not a regular file", value.Page.Icon.Path)
			}
		}
	}
	if value.Icon != nil && value.Icon.Source == "custom" {
		name := filepath.Join(root, filepath.FromSlash(value.Icon.Path))
		resolved, err := filepath.EvalSymlinks(name)
		if err != nil || !withinRoot(resolvedRoot, resolved) {
			return fmt.Errorf("extension icon %s is missing or escapes extension root", value.Icon.Path)
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("extension icon %s is not a regular file", value.Icon.Path)
		}
	}
	return nil
}

func withinRoot(root, name string) bool {
	relative, err := filepath.Rel(root, name)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
