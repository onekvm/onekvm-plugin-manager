package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

var procMeminfo = "/proc/meminfo"

type memoryBudgetStatus struct {
	TotalBytes uint64 `json:"total_bytes"`
	UsedBytes  uint64 `json:"used_bytes"`
}

func parseMemorySize(value string) (uint64, error) {
	if len(value) < 2 || value[0] < '1' || value[0] > '9' {
		return 0, fmt.Errorf("invalid memory size %q", value)
	}
	for _, character := range value[:len(value)-1] {
		if character < '0' || character > '9' {
			return 0, fmt.Errorf("invalid memory size %q", value)
		}
	}
	multiplier := uint64(0)
	switch value[len(value)-1] {
	case 'K':
		multiplier = 1 << 10
	case 'M':
		multiplier = 1 << 20
	case 'G':
		multiplier = 1 << 30
	default:
		return 0, fmt.Errorf("invalid memory size %q", value)
	}
	amount, err := strconv.ParseUint(value[:len(value)-1], 10, 64)
	if err != nil || amount == 0 || amount > math.MaxUint64/multiplier {
		return 0, fmt.Errorf("invalid memory size %q", value)
	}
	return amount * multiplier, nil
}

func totalExtensionMemoryBudget() (uint64, error) {
	data, err := os.ReadFile(machineProfile)
	if err == nil {
		var profile struct {
			ExtensionMemoryBudget string `json:"extension_memory_budget"`
		}
		if json.Unmarshal(data, &profile) == nil && profile.ExtensionMemoryBudget != "" {
			budget, parseErr := parseMemorySize(profile.ExtensionMemoryBudget)
			if parseErr != nil {
				return 0, fmt.Errorf("invalid machine extension_memory_budget: %w", parseErr)
			}
			return budget, nil
		}
	}
	file, err := os.Open(procMeminfo)
	if err != nil {
		return 0, fmt.Errorf("read system memory: %w", err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			kilobytes, parseErr := strconv.ParseUint(fields[1], 10, 64)
			if parseErr == nil && kilobytes > 0 && kilobytes <= math.MaxUint64/1024 {
				return kilobytes * 1024 / 2, nil
			}
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("read system memory: %w", err)
	}
	return 0, fmt.Errorf("system memory total is unavailable")
}

func usedExtensionMemoryBudget() (uint64, error) {
	entries, err := os.ReadDir(appsRoot)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var used uint64
	for _, entry := range entries {
		id := entry.Name()
		if !entry.IsDir() || !idPattern.MatchString(id) {
			continue
		}
		state, err := readState(id)
		if err != nil || !state.Enabled {
			continue
		}
		extension, err := loadInstalled(id, state.ActiveVersion)
		if err != nil || extension.Manifest.MemoryBudget == "" {
			continue
		}
		budget, err := parseMemorySize(extension.Manifest.MemoryBudget)
		if err != nil {
			return 0, err
		}
		if used > math.MaxUint64-budget {
			return 0, fmt.Errorf("enabled extension memory budget overflow")
		}
		used += budget
	}
	return used, nil
}

func currentMemoryBudgetStatus() (memoryBudgetStatus, error) {
	total, err := totalExtensionMemoryBudget()
	if err != nil {
		return memoryBudgetStatus{}, err
	}
	used, err := usedExtensionMemoryBudget()
	if err != nil {
		return memoryBudgetStatus{}, err
	}
	return memoryBudgetStatus{TotalBytes: total, UsedBytes: used}, nil
}

func validateExtensionMemoryBudget(id string, value manifest) error {
	if value.MemoryBudget == "" {
		return nil
	}
	required, err := parseMemorySize(value.MemoryBudget)
	if err != nil {
		return err
	}
	status, err := currentMemoryBudgetStatus()
	if err != nil {
		return err
	}
	available := uint64(0)
	if status.UsedBytes < status.TotalBytes {
		available = status.TotalBytes - status.UsedBytes
	}
	if required > available {
		return fmt.Errorf("extension %s memory budget is insufficient: required=%d available=%d used=%d total=%d",
			id, required, available, status.UsedBytes, status.TotalBytes)
	}
	return nil
}
