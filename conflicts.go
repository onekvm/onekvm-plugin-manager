package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func validateActivationConflicts(id string, value manifest) error {
	if len(value.ActivationConflicts) == 0 {
		return nil
	}
	machine, err := currentMachine()
	if err != nil {
		return err
	}
	for _, conflict := range value.ActivationConflicts {
		if !conflictAppliesToMachine(conflict, machine) {
			continue
		}
		state, err := readState(conflict.Extension)
		if err != nil {
			return err
		}
		if state.Enabled {
			return fmt.Errorf("extension %s conflicts with enabled extension %s on machine %s", id, conflict.Extension, machine)
		}
	}
	return nil
}

func currentMachine() (string, error) {
	data, err := os.ReadFile(machineProfile)
	if err != nil {
		return "", fmt.Errorf("read machine identity: %w", err)
	}
	var profile struct {
		Machine string `json:"machine"`
	}
	if err := json.Unmarshal(data, &profile); err != nil || !idPattern.MatchString(profile.Machine) {
		return "", fmt.Errorf("machine identity is unavailable")
	}
	return profile.Machine, nil
}

func conflictAppliesToMachine(conflict activationConflict, machine string) bool {
	if len(conflict.Machines) == 0 {
		return true
	}
	for _, candidate := range conflict.Machines {
		if candidate == machine {
			return true
		}
	}
	return false
}
