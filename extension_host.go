package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
)

const (
	extensionHostBusName     = "org.onekvm.ExtensionHost1"
	extensionHostPath        = dbus.ObjectPath("/org/onekvm/ExtensionHost1")
	extensionHostInterface   = "org.onekvm.ExtensionHost1"
	extensionHostError       = extensionHostBusName + ".Error.Failed"
	extensionHelperPath      = dbus.ObjectPath("/org/onekvm/ExtensionHelper1")
	extensionHelperInterface = "org.onekvm.ExtensionHelper1"
	extensionHelperCommand   = "/usr/bin/onekvm-extension-host"
	coreBusName              = "org.onekvm.Core1"
	extensionsSliceName      = "system-onekvm-extensions.slice"
)

var helperBusNamePattern = regexp.MustCompile(`^:[0-9]+\.[0-9]+$`)

var (
	systemdTransientUnitRoot = "/run/systemd/transient"
	systemdRuntimeUnitRoot   = "/run/systemd/system"
)

type controllerEvent struct {
	APIVersion     int             `json:"api_version"`
	Event          string          `json:"event"`
	ExtensionID    string          `json:"extension_id"`
	Revision       uint64          `json:"revision"`
	Enabled        bool            `json:"enabled"`
	Settings       map[string]any  `json:"settings"`
	ChangedKeys    []string        `json:"changed_keys,omitempty"`
	Reason         string          `json:"reason"`
	CoreGeneration string          `json:"core_generation,omitempty"`
	Method         string          `json:"method,omitempty"`
	Request        json.RawMessage `json:"request,omitempty"`
}

type controllerPlan struct {
	Actions  []controllerAction `json:"actions"`
	Response json.RawMessage    `json:"response,omitempty"`
}

type controllerAction struct {
	Type           string            `json:"type"`
	Name           string            `json:"name,omitempty"`
	Command        []string          `json:"command,omitempty"`
	Environment    map[string]string `json:"environment,omitempty"`
	Restart        string            `json:"restart,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
}

type extensionHost struct {
	mu             sync.Mutex
	coreGeneration string
}

type extensionHostObject struct{ host *extensionHost }

func hostDBusError(err error) *dbus.Error {
	if err == nil {
		return nil
	}
	return dbus.NewError(extensionHostError, []any{err.Error()})
}

func (o *extensionHostObject) ApplyConfig(id string, revision uint64, settingsJSON string, changedKeys []string) *dbus.Error {
	var settings map[string]any
	if err := json.Unmarshal([]byte(settingsJSON), &settings); err != nil {
		return hostDBusError(fmt.Errorf("settings payload is not valid JSON: %w", err))
	}
	_, err := o.host.apply(id, revision, "config_changed", "configure", changedKeys, "", nil)
	return hostDBusError(err)
}

func (o *extensionHostObject) Enable(id string, revision uint64) *dbus.Error {
	_, err := o.host.apply(id, revision, "enable", "enable", nil, "", nil)
	return hostDBusError(err)
}

func (o *extensionHostObject) Disable(id string, revision uint64) *dbus.Error {
	_, err := o.host.apply(id, revision, "disable", "disable", nil, "", nil)
	return hostDBusError(err)
}

func (o *extensionHostObject) Reconcile(id string, revision uint64) *dbus.Error {
	_, err := o.host.apply(id, revision, "reconcile", "reconcile", nil, "", nil)
	return hostDBusError(err)
}

func (o *extensionHostObject) ReconcileAll(coreGeneration string) *dbus.Error {
	return hostDBusError(o.host.reconcileAll(coreGeneration))
}

func (o *extensionHostObject) Invoke(id, method, requestJSON string) (string, *dbus.Error) {
	request := json.RawMessage(requestJSON)
	if len(request) == 0 {
		request = json.RawMessage(`null`)
	}
	if !json.Valid(request) {
		return "", hostDBusError(fmt.Errorf("public method request is not valid JSON"))
	}
	response, err := o.host.apply(id, 0, "invoke", "invoke", nil, method, request)
	if err != nil {
		return "", hostDBusError(err)
	}
	if len(response) == 0 {
		response = json.RawMessage(`null`)
	}
	return string(response), nil
}

func runExtensionHost(ctx context.Context) error {
	if err := repairSettingsOutputPermissions(); err != nil {
		return fmt.Errorf("repair extension settings output permissions: %w", err)
	}
	conn, err := dbus.SystemBusPrivate()
	if err != nil {
		return fmt.Errorf("connect system bus: %w", err)
	}
	defer conn.Close()
	if err := conn.Auth(nil); err != nil {
		return fmt.Errorf("authenticate system bus: %w", err)
	}
	if err := conn.Hello(); err != nil {
		return fmt.Errorf("hello system bus: %w", err)
	}
	host := &extensionHost{}
	object := &extensionHostObject{host: host}
	if err := conn.Export(object, extensionHostPath, extensionHostInterface); err != nil {
		return fmt.Errorf("export extension host: %w", err)
	}
	node := &introspect.Node{
		Name: string(extensionHostPath),
		Interfaces: []introspect.Interface{{
			Name: extensionHostInterface,
			Methods: []introspect.Method{
				{Name: "ApplyConfig", Args: []introspect.Arg{{Name: "id", Type: "s", Direction: "in"}, {Name: "revision", Type: "t", Direction: "in"}, {Name: "settings_json", Type: "s", Direction: "in"}, {Name: "changed_keys", Type: "as", Direction: "in"}}},
				{Name: "Enable", Args: []introspect.Arg{{Name: "id", Type: "s", Direction: "in"}, {Name: "revision", Type: "t", Direction: "in"}}},
				{Name: "Disable", Args: []introspect.Arg{{Name: "id", Type: "s", Direction: "in"}, {Name: "revision", Type: "t", Direction: "in"}}},
				{Name: "Reconcile", Args: []introspect.Arg{{Name: "id", Type: "s", Direction: "in"}, {Name: "revision", Type: "t", Direction: "in"}}},
				{Name: "ReconcileAll", Args: []introspect.Arg{{Name: "core_generation", Type: "s", Direction: "in"}}},
				{Name: "Invoke", Args: []introspect.Arg{{Name: "id", Type: "s", Direction: "in"}, {Name: "method", Type: "s", Direction: "in"}, {Name: "request_json", Type: "s", Direction: "in"}, {Name: "response_json", Type: "s", Direction: "out"}}},
			},
		}, introspect.IntrospectData},
	}
	if err := conn.Export(introspect.NewIntrospectable(node), extensionHostPath, "org.freedesktop.DBus.Introspectable"); err != nil {
		return fmt.Errorf("export extension host introspection: %w", err)
	}
	reply, err := conn.RequestName(extensionHostBusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return fmt.Errorf("request D-Bus name: %w", err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("D-Bus name %s is already owned", extensionHostBusName)
	}
	if err := conn.AddMatchSignal(
		dbus.WithMatchObjectPath("/org/freedesktop/DBus"),
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameOwnerChanged"),
		dbus.WithMatchArg(0, coreBusName),
	); err != nil {
		return fmt.Errorf("watch core D-Bus owner: %w", err)
	}
	signals := make(chan *dbus.Signal, 8)
	conn.Signal(signals)
	defer conn.RemoveSignal(signals)
	for {
		select {
		case <-ctx.Done():
			_ = stopExtensionSlice()
			return nil
		case signal := <-signals:
			if signal == nil || len(signal.Body) != 3 {
				continue
			}
			name, _ := signal.Body[0].(string)
			newOwner, _ := signal.Body[2].(string)
			if name == coreBusName && newOwner == "" {
				_ = stopExtensionSlice()
			}
		}
	}
}

func (h *extensionHost) reconcileAll(coreGeneration string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.coreGeneration = coreGeneration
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
		state, stateErr := readState(id)
		if stateErr != nil || state.ActiveVersion == "" {
			if stateErr != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", id, stateErr))
			}
			continue
		}
		extension, loadErr := loadInstalled(id, state.ActiveVersion)
		if loadErr != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", id, loadErr))
			continue
		}
		if extension.Manifest.Controller == nil {
			manager := newManager()
			if state.Enabled {
				if startErr := manager.startUnlocked(id); startErr != nil {
					failures = append(failures, fmt.Sprintf("%s: %v", id, startErr))
				}
			} else if stopErr := manager.stopUnlocked(id); stopErr != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", id, stopErr))
			}
			continue
		}
		if _, applyErr := h.applyLocked(extension, state, "reconcile", "core_ready", nil, "", nil); applyErr != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", id, applyErr))
		}
	}
	if len(failures) != 0 {
		return fmt.Errorf("reconcile failures: %s", strings.Join(failures, "; "))
	}
	return nil
}

func (h *extensionHost) apply(id string, revision uint64, event, reason string, changedKeys []string, method string, request json.RawMessage) (json.RawMessage, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !idPattern.MatchString(id) {
		return nil, fmt.Errorf("invalid extension id %q", id)
	}
	state, err := readState(id)
	if err != nil {
		return nil, err
	}
	if revision != 0 && revision != state.Revision {
		return nil, fmt.Errorf("stale extension revision %d; current revision is %d", revision, state.Revision)
	}
	extension, err := loadInstalled(id, state.ActiveVersion)
	if err != nil {
		return nil, err
	}
	if extension.Manifest.Controller == nil {
		return nil, fmt.Errorf("extension %s has no controller", id)
	}
	if method != "" {
		spec, ok := extension.Manifest.Methods[method]
		if !ok {
			return nil, fmt.Errorf("extension %s does not export method %q", id, method)
		}
		if !state.Enabled && !spec.AvailableWhenDisabled {
			return nil, fmt.Errorf("method %q is unavailable while extension %s is disabled", method, id)
		}
	}
	return h.applyLocked(extension, state, event, reason, changedKeys, method, request)
}

func (h *extensionHost) applyLocked(extension installedExtension, state pluginState, event, reason string, changedKeys []string, method string, request json.RawMessage) (json.RawMessage, error) {
	id := extension.Manifest.ID
	if err := prepareRuntimeDirs(id); err != nil {
		return nil, err
	}
	settings, err := settingsForState(extension, state)
	if err != nil {
		return nil, err
	}
	if err := writeRuntimeSettings(id, settings); err != nil {
		return nil, err
	}
	helperStarted, err := ensureExtensionHelper(extension)
	if err != nil {
		return nil, err
	}
	// A crashed helper loses all children with its service cgroup. Before
	// serving a public method on the replacement helper, replay reconciliation
	// once so the extension's managed processes are restored.
	if helperStarted && state.Enabled && event == "invoke" {
		reconcilePayload, marshalErr := json.Marshal(controllerEvent{
			APIVersion: 1, Event: "reconcile", ExtensionID: id, Revision: state.Revision,
			Enabled: true, Settings: settings, Reason: "helper_restarted",
			CoreGeneration: h.coreGeneration,
		})
		if marshalErr != nil {
			return nil, marshalErr
		}
		reconcilePlan, runErr := h.runController(extension, reconcilePayload, "reconcile")
		if runErr != nil {
			return nil, runErr
		}
		for _, action := range reconcilePlan.Actions {
			if actionErr := h.executeAction(extension, action); actionErr != nil {
				return nil, fmt.Errorf("reconcile controller action %s/%s: %w", action.Type, action.Name, actionErr)
			}
		}
	}
	payload, err := json.Marshal(controllerEvent{
		APIVersion: 1, Event: event, ExtensionID: id, Revision: state.Revision,
		Enabled: state.Enabled, Settings: settings, ChangedKeys: changedKeys,
		Reason: reason, CoreGeneration: h.coreGeneration, Method: method, Request: request,
	})
	if err != nil {
		return nil, err
	}
	plan, err := h.runController(extension, payload, event)
	if err != nil {
		return nil, err
	}
	for _, action := range plan.Actions {
		if err := h.executeAction(extension, action); err != nil {
			return nil, fmt.Errorf("controller action %s/%s: %w", action.Type, action.Name, err)
		}
	}
	if err := repairSettingsOutputPermission(id); err != nil {
		return nil, err
	}
	// Disabled extensions must not retain even the lightweight supervisor.
	// A method explicitly available while disabled starts it only for the
	// duration of that dispatch and reaches this same cleanup path.
	if !state.Enabled {
		if err := stopExtensionHelper(id); err != nil {
			return nil, err
		}
	}
	return plan.Response, nil
}

func (h *extensionHost) runController(extension installedExtension, payload []byte, event string) (controllerPlan, error) {
	spec := extension.Manifest.Controller
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(spec.TimeoutSeconds+2)*time.Second)
	defer cancel()
	var output []byte
	if err := callExtensionHelper(ctx, extension.Manifest.ID, "RunController", payload).Store(&output); err != nil {
		return controllerPlan{}, fmt.Errorf("controller %s failed: %w", event, err)
	}
	if len(output) > 1<<20 {
		return controllerPlan{}, fmt.Errorf("controller output exceeds 1 MiB")
	}
	var plan controllerPlan
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&plan); err != nil {
		return plan, fmt.Errorf("decode controller plan: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return plan, fmt.Errorf("controller plan contains trailing JSON")
	}
	if len(plan.Actions) > 32 {
		return plan, fmt.Errorf("controller plan contains too many actions")
	}
	return plan, nil
}

func (h *extensionHost) executeAction(extension installedExtension, action controllerAction) error {
	if action.Type != "remove_all" && !methodNamePattern.MatchString(action.Name) {
		return fmt.Errorf("invalid action instance name %q", action.Name)
	}
	switch action.Type {
	case "ensure":
		return ensureExtensionInstance(extension, action)
	case "remove":
		return removeExtensionInstance(extension.Manifest.ID, action.Name)
	case "remove_all":
		return removeAllExtensionInstances(extension.Manifest.ID)
	case "exec":
		return runExtensionAction(extension, action)
	default:
		return fmt.Errorf("unsupported action type %q", action.Type)
	}
}

func ensureExtensionInstance(extension installedExtension, action controllerAction) error {
	if err := validateActionCommand(extension, action.Command); err != nil {
		return err
	}
	restart := action.Restart
	if restart == "" {
		restart = "on-failure"
	}
	if restart != "no" && restart != "on-failure" && restart != "always" {
		return fmt.Errorf("unsupported restart policy %q", restart)
	}
	environment := make([]string, 0, len(action.Environment))
	keys := make([]string, 0, len(action.Environment))
	for key := range action.Environment {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !environmentNamePattern.MatchString(key) || strings.IndexByte(action.Environment[key], 0) >= 0 {
			return fmt.Errorf("invalid action environment variable %q", key)
		}
		environment = append(environment, key+"="+action.Environment[key])
	}
	command := append([]string{filepath.Join(extension.Root, filepath.FromSlash(action.Command[0]))}, action.Command[1:]...)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return callExtensionHelper(ctx, extension.Manifest.ID, "Ensure", action.Name, command, environment, restart).Err
}

func runExtensionAction(extension installedExtension, action controllerAction) error {
	if err := validateActionCommand(extension, action.Command); err != nil {
		return err
	}
	timeout := action.TimeoutSeconds
	if timeout == 0 {
		timeout = 10
	}
	if timeout < 1 || timeout > 30 {
		return fmt.Errorf("action timeout must be between 1 and 30 seconds")
	}
	command := append([]string{filepath.Join(extension.Root, filepath.FromSlash(action.Command[0]))}, action.Command[1:]...)
	environment := make([]string, 0, len(action.Environment))
	keys := make([]string, 0, len(action.Environment))
	for key := range action.Environment {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !environmentNamePattern.MatchString(key) || strings.IndexByte(action.Environment[key], 0) >= 0 {
			return fmt.Errorf("invalid action environment variable %q", key)
		}
		environment = append(environment, key+"="+action.Environment[key])
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout+2)*time.Second)
	defer cancel()
	return callExtensionHelper(ctx, extension.Manifest.ID, "Exec", command, environment, uint32(timeout)).Err
}

func validateActionCommand(extension installedExtension, command []string) error {
	if len(command) == 0 || !safeRelativePath(command[0]) {
		return fmt.Errorf("action command must start with a safe extension-relative executable")
	}
	for _, argument := range command {
		if argument == "" || strings.IndexByte(argument, 0) >= 0 {
			return fmt.Errorf("action command arguments must be non-empty strings")
		}
	}
	name := filepath.Join(extension.Root, filepath.FromSlash(command[0]))
	resolvedRoot, err := filepath.EvalSymlinks(extension.Root)
	if err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(name)
	if err != nil || !withinRoot(resolvedRoot, resolved) {
		return fmt.Errorf("action executable %s is missing or escapes extension root", command[0])
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("action executable %s is not executable", command[0])
	}
	return nil
}

func extensionHelperUnit(id string) string {
	return "onekvm-extension-" + id + "-helper.service"
}

func extensionHelperAddress(id string) string {
	return filepath.Join(pluginRuntimeRoot, id, "sockets", "helper.bus")
}

func callExtensionHelper(ctx context.Context, id, method string, arguments ...any) *dbus.Call {
	data, err := os.ReadFile(extensionHelperAddress(id))
	if err != nil {
		return &dbus.Call{Err: fmt.Errorf("read extension helper address: %w", err)}
	}
	name := strings.TrimSpace(string(data))
	if len(data) > 128 || !helperBusNamePattern.MatchString(name) {
		return &dbus.Call{Err: fmt.Errorf("extension helper address is invalid")}
	}
	conn, err := dbus.SystemBus()
	if err != nil {
		return &dbus.Call{Err: fmt.Errorf("connect system bus for extension helper: %w", err)}
	}
	return conn.Object(name, extensionHelperPath).CallWithContext(ctx, extensionHelperInterface+"."+method, 0, arguments...)
}

func extensionHelperReady(id string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var actual string
	return callExtensionHelper(ctx, id, "Ping").Store(&actual) == nil && actual == id
}

func extensionHelperInstances(id string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	var names []string
	if callExtensionHelper(ctx, id, "Instances").Store(&names) != nil {
		return nil
	}
	return names
}

func stopExtensionHelper(id string) error {
	unit := extensionHelperUnit(id)
	address := extensionHelperAddress(id)
	// A normally disabled extension has neither an address nor a transient
	// fragment.  Avoid two systemctl processes just to rediscover that fact on
	// every subsequent enable.
	if _, addressErr := os.Lstat(address); os.IsNotExist(addressErr) && !transientUnitExists(unit) {
		return nil
	}
	command := exec.Command(systemctlCommand, "stop", unit)
	if output, err := command.CombinedOutput(); err != nil && !unitMissing(err) {
		text := strings.TrimSpace(string(output))
		if !strings.Contains(text, "not loaded") {
			return fmt.Errorf("stop extension helper: %w: %s", err, text)
		}
	}
	_ = os.Remove(address)
	return nil
}

func transientUnitExists(unit string) bool {
	_, err := os.Lstat(filepath.Join(systemdTransientUnitRoot, unit))
	return err == nil
}

func removeLegacyPluginSlice(id string) error {
	name := "system-onekvm-extensions-" + strings.ReplaceAll(id, "-", `\x2d`) + ".slice"
	filename := filepath.Join(systemdRuntimeUnitRoot, name)
	if _, err := os.Lstat(filename); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	_ = exec.Command(systemctlCommand, "stop", name).Run()
	if err := os.Remove(filename); err != nil && !os.IsNotExist(err) {
		return err
	} else if err == nil {
		return runCommand(os.Stdout, os.Stderr, systemctlCommand, "daemon-reload")
	}
	return nil
}

func stopLegacyControllerUnits(id string) error {
	pattern := "onekvm-extension-" + id + "-*.service"
	matches, err := filepath.Glob(filepath.Join(systemdTransientUnitRoot, pattern))
	if err != nil {
		return err
	}
	hasLegacyUnit := false
	helper := extensionHelperUnit(id)
	for _, match := range matches {
		if filepath.Base(match) != helper {
			hasLegacyUnit = true
			break
		}
	}
	if !hasLegacyUnit {
		return removeLegacyPluginSlice(id)
	}
	command := exec.Command(systemctlCommand, "stop", pattern)
	if output, err := command.CombinedOutput(); err != nil && !unitMissing(err) {
		text := strings.TrimSpace(string(output))
		if !strings.Contains(text, "not loaded") {
			return fmt.Errorf("stop legacy extension units: %w: %s", err, text)
		}
	}
	return removeLegacyPluginSlice(id)
}

func ensureExtensionHelper(extension installedExtension) (bool, error) {
	id := extension.Manifest.ID
	unit := extensionHelperUnit(id)
	// A successful D-Bus ping proves both that the helper process is alive and
	// that its service cgroup is usable.  Running `systemctl is-active` first
	// only adds a process spawn to every public method/config dispatch.
	if extensionHelperReady(id) {
		return false, nil
	}
	if err := stopExtensionHelper(id); err != nil {
		return false, err
	}
	// Legacy units are migration work, not a steady-state dispatch check.  Do
	// it only while creating a missing helper instead of on every invocation.
	if err := stopLegacyExtensionUnit(id); err != nil {
		return false, fmt.Errorf("stop legacy extension unit: %w", err)
	}
	if err := stopLegacyControllerUnits(id); err != nil {
		return false, err
	}
	credentialPath, err := prepareCredential(extension.Manifest)
	if err != nil {
		return false, err
	}
	address := extensionHelperAddress(id)
	_ = os.Remove(address)
	arguments := []string{
		"--quiet", "--collect", "--unit=" + unit, "--slice=" + extensionsSliceName,
		"--property=Restart=no",
		"--property=KillMode=control-group", "--property=TimeoutStopSec=5s",
		"--property=BindsTo=onekvm.service", "--property=After=onekvm.service",
	}
	arguments = append(arguments, extensionHelperSandboxArguments(extension)...)
	arguments = append(arguments,
		"--property=LoadCredential=onekvm-token:"+credentialPath,
		"--working-directory="+extension.Root,
		"--setenv=ONEKVM_EXTENSION_ID="+id,
		"--setenv=ONEKVM_EXTENSION_DATA="+filepath.Join(appDataRoot, id),
		"--setenv=ONEKVM_EXTENSION_CONFIG="+filepath.Join(pluginRuntimeRoot, id),
		"--setenv=ONEKVM_EXTENSION_SOCKET="+filepath.Join(pluginRuntimeRoot, id, "sockets"),
		"--", extensionHelperCommand, "--plugin-helper", id,
		strconv.Itoa(extension.Manifest.Controller.TimeoutSeconds), address,
		filepath.Join(extension.Root, filepath.FromSlash(extension.Manifest.Controller.Entrypoint)),
	)
	arguments = append(arguments, extension.Manifest.Controller.Arguments...)
	if err := runCommand(os.Stdout, os.Stderr, systemdRunCommand, arguments...); err != nil {
		return false, fmt.Errorf("start extension helper: %w", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if extensionHelperReady(id) {
			return true, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = stopExtensionHelper(id)
	return false, fmt.Errorf("extension helper %s did not become ready", id)
}

func extensionHelperSandboxArguments(extension installedExtension) []string {
	arguments := sandboxArguments(extension)
	for index, argument := range arguments {
		if argument == "--property=ProtectControlGroups=yes" {
			// The helper only receives ownership of its own delegated unit
			// subtree. It needs that subtree writable to account each managed
			// instance separately without creating more systemd units/slices.
			arguments[index] = "--property=ProtectControlGroups=no"
		}
	}
	return append(arguments, "--property=Delegate=yes")
}

func removeExtensionInstance(id, name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return callExtensionHelper(ctx, id, "Remove", name).Err
}

// Controller-managed extensions use named instance units. Stop the old
// monolithic unit when an installed extension migrates from the legacy runtime
// so an executable replaced during upgrade cannot remain resident.
func stopLegacyExtensionUnit(id string) error {
	unit := unitName(id)
	if !transientUnitExists(unit) {
		return nil
	}
	if exec.Command(systemctlCommand, "is-active", "--quiet", unit).Run() != nil {
		_ = exec.Command(systemctlCommand, "reset-failed", unit).Run()
		return nil
	}
	command := exec.Command(systemctlCommand, "stop", unit)
	if output, err := command.CombinedOutput(); err != nil && !unitMissing(err) {
		return fmt.Errorf("stop %s: %w: %s", unit, err, bytes.TrimSpace(output))
	}
	_ = exec.Command(systemctlCommand, "reset-failed", unit).Run()
	return nil
}

func removeAllExtensionInstances(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return callExtensionHelper(ctx, id, "RemoveAll").Err
}

func stopExtensionSlice() error {
	command := exec.Command(systemctlCommand, "stop", extensionsSliceName)
	if output, err := command.CombinedOutput(); err != nil && !unitMissing(err) {
		return fmt.Errorf("stop extensions slice: %w: %s", err, bytes.TrimSpace(output))
	}
	return nil
}

var environmentNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,62}$`)
