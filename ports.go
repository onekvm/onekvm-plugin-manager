package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var (
	oneKVMConfigPath = "/etc/onekvm/config.json"
	procTCPPaths     = []string{"/proc/net/tcp", "/proc/net/tcp6"}
)

func validateExtensionPort(id string, settings map[string]any, allowCurrentListener bool) error {
	port, present := settingPort(settings)
	if !present {
		return nil
	}
	webPort, err := configuredWebPort(oneKVMConfigPath)
	if err != nil {
		return err
	}
	if port == webPort {
		return fmt.Errorf("port %d is configured for the OneKVM Web service", port)
	}
	owner, err := configuredExtensionPortOwner(id, port)
	if err != nil {
		return err
	}
	if owner != "" {
		return fmt.Errorf("port %d is configured for extension %s", port, owner)
	}
	if allowCurrentListener {
		return nil
	}
	listeners, err := listeningTCPPorts(procTCPPaths)
	if err != nil {
		return err
	}
	if listeners[port] {
		return fmt.Errorf("port %d is already used by a TCP service", port)
	}
	return nil
}

func settingPort(settings map[string]any) (int, bool) {
	value, ok := settings["port"].(float64)
	if !ok || value < 1 || value > 65535 || value != float64(int(value)) {
		return 0, false
	}
	return int(value), true
}

func configuredWebPort(filename string) (int, error) {
	data, err := os.ReadFile(filename)
	if os.IsNotExist(err) {
		return 80, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read OneKVM configuration: %w", err)
	}
	var value struct {
		Network struct {
			HTTPPort int `json:"http_port"`
		} `json:"network"`
	}
	if err := json.Unmarshal(data, &value); err != nil {
		return 0, fmt.Errorf("decode OneKVM configuration: %w", err)
	}
	if value.Network.HTTPPort <= 0 {
		return 80, nil
	}
	return value.Network.HTTPPort, nil
}

func configuredExtensionPortOwner(excludeID string, port int) (string, error) {
	entries, err := os.ReadDir(pluginConfigRoot)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read extension configurations: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		id := strings.TrimSuffix(name, ".json")
		if entry.IsDir() || !strings.HasSuffix(name, ".json") || id == excludeID || !idPattern.MatchString(id) {
			continue
		}
		state, err := readState(id)
		if err != nil {
			return "", err
		}
		candidate, present := settingPort(state.Settings)
		if present && candidate == port {
			return id, nil
		}
	}
	return "", nil
}

func listeningTCPPorts(filenames []string) (map[int]bool, error) {
	ports := make(map[int]bool)
	for _, filename := range filenames {
		file, err := os.Open(filepath.Clean(filename))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read TCP listeners: %w", err)
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 || fields[3] != "0A" {
				continue
			}
			_, encodedPort, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			port, parseErr := strconv.ParseUint(encodedPort, 16, 16)
			if parseErr == nil {
				ports[int(port)] = true
			}
		}
		scanErr := scanner.Err()
		closeErr := file.Close()
		if scanErr != nil {
			return nil, fmt.Errorf("read TCP listeners: %w", scanErr)
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}
	return ports, nil
}

func containsChangedKey(keys []string, wanted string) bool {
	for _, key := range keys {
		if key == wanted {
			return true
		}
	}
	return false
}
