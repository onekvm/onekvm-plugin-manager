package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

type hostDispatchRequest struct {
	Method            string   `json:"method"`
	CoreGeneration    string   `json:"core_generation,omitempty"`
	ID                string   `json:"id,omitempty"`
	Revision          uint64   `json:"revision,omitempty"`
	SettingsJSON      string   `json:"settings_json,omitempty"`
	ChangedKeys       []string `json:"changed_keys,omitempty"`
	ExtensionMethod   string   `json:"extension_method,omitempty"`
	PublicRequestJSON string   `json:"request_json,omitempty"`
}

func dispatchExtensionHost(input io.Reader, output io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(input, (1<<20)+1))
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return errors.New("host dispatch request exceeds 1 MiB")
	}
	var request hostDispatchRequest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return fmt.Errorf("decode host dispatch request: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("host dispatch request contains trailing JSON")
	}
	if err := repairSettingsOutputPermissions(); err != nil {
		return fmt.Errorf("repair extension settings output permissions: %w", err)
	}
	host := &extensionHost{coreGeneration: request.CoreGeneration}
	switch request.Method {
	case "ApplyConfig":
		var settings map[string]any
		if err := json.Unmarshal([]byte(request.SettingsJSON), &settings); err != nil {
			return fmt.Errorf("settings payload is not valid JSON: %w", err)
		}
		_, err = host.apply(request.ID, request.Revision, "config_changed", "configure", request.ChangedKeys, "", nil)
		return err
	case "Enable":
		_, err = host.apply(request.ID, request.Revision, "enable", "enable", nil, "", nil)
		return err
	case "Disable":
		_, err = host.apply(request.ID, request.Revision, "disable", "disable", nil, "", nil)
		return err
	case "Reconcile":
		_, err = host.apply(request.ID, request.Revision, "reconcile", "reconcile", nil, "", nil)
		return err
	case "ReconcileAll":
		return host.reconcileAll(request.CoreGeneration)
	case "Invoke":
		publicRequest := json.RawMessage(request.PublicRequestJSON)
		if len(publicRequest) == 0 {
			publicRequest = json.RawMessage(`null`)
		}
		if !json.Valid(publicRequest) {
			return errors.New("public method request is not valid JSON")
		}
		response, err := host.apply(request.ID, 0, "invoke", "invoke", nil, request.ExtensionMethod, publicRequest)
		if err != nil {
			return err
		}
		if len(response) == 0 {
			response = json.RawMessage(`null`)
		}
		_, err = fmt.Fprintln(output, string(response))
		return err
	default:
		return fmt.Errorf("unsupported host dispatch method %q", request.Method)
	}
}
