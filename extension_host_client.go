package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/godbus/dbus/v5"
)

func callExtensionHost(method string, arguments ...any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	conn, err := dbus.SystemBus()
	if err != nil {
		return fmt.Errorf("connect extension host D-Bus: %w", err)
	}
	call := conn.Object(extensionHostBusName, extensionHostPath).CallWithContext(ctx, extensionHostInterface+"."+method, 0, arguments...)
	if call.Err != nil {
		return fmt.Errorf("extension host %s: %w", method, call.Err)
	}
	return nil
}

func notifyApplyConfig(id string, revision uint64, settings map[string]any, changedKeys []string) error {
	payload, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	return callExtensionHost("ApplyConfig", id, revision, string(payload), changedKeys)
}

func notifyEnable(id string, revision uint64) error {
	return callExtensionHost("Enable", id, revision)
}

func notifyDisable(id string, revision uint64) error {
	return callExtensionHost("Disable", id, revision)
}

func notifyReconcile(id string, revision uint64) error {
	return callExtensionHost("Reconcile", id, revision)
}

func invokeExtensionMethod(id, method string, request json.RawMessage) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	conn, err := dbus.SystemBus()
	if err != nil {
		return "", fmt.Errorf("connect extension host D-Bus: %w", err)
	}
	var response string
	call := conn.Object(extensionHostBusName, extensionHostPath).CallWithContext(ctx, extensionHostInterface+".Invoke", 0, id, method, string(request))
	if call.Err != nil {
		return "", fmt.Errorf("invoke extension method: %w", call.Err)
	}
	if err := call.Store(&response); err != nil {
		return "", err
	}
	return response, nil
}
