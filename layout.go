package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const maxLayoutSize = 64 * 1024

type layoutDocument struct {
	Version  int             `json:"version"`
	Columns  int             `json:"columns"`
	Sections []layoutSection `json:"sections"`
}

type layoutSection struct {
	Title    string        `json:"title"`
	I18n     localizedText `json:"i18n"`
	Columns  int           `json:"columns"`
	Settings []string      `json:"settings"`
}

func decodeLayout(data []byte, schema settingsSchema) (layoutDocument, error) {
	var layout layoutDocument
	if len(data) > maxLayoutSize {
		return layout, fmt.Errorf("layout exceeds %d bytes", maxLayoutSize)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&layout); err != nil {
		return layout, fmt.Errorf("decode layout: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return layout, fmt.Errorf("layout contains trailing JSON values")
	}
	if layout.Version != 1 {
		return layout, fmt.Errorf("unsupported layout version %d", layout.Version)
	}
	if layout.Columns < 1 || layout.Columns > 2 {
		return layout, fmt.Errorf("layout columns must be between 1 and 2")
	}
	if len(layout.Sections) == 0 || len(layout.Sections) > 32 {
		return layout, fmt.Errorf("layout requires 1 to 32 sections")
	}
	seen := make(map[string]bool)
	for index, section := range layout.Sections {
		if strings.TrimSpace(section.Title) == "" || len(section.Title) > 80 {
			return layout, fmt.Errorf("section %d title must contain 1 to 80 characters", index+1)
		}
		if err := validateLocalizedText(fmt.Sprintf("section %d", index+1), section.Title, section.I18n); err != nil {
			return layout, err
		}
		if section.Columns < 1 || section.Columns > 2 {
			return layout, fmt.Errorf("section %q columns must be between 1 and 2", section.Title)
		}
		if len(section.Settings) == 0 || len(section.Settings) > 64 {
			return layout, fmt.Errorf("section %q requires 1 to 64 settings", section.Title)
		}
		for _, name := range section.Settings {
			property, ok := schema.Properties[name]
			if !ok {
				return layout, fmt.Errorf("section %q references unknown setting %q", section.Title, name)
			}
			if err := validateLocalizedText("setting "+name, property.Title, property.I18n); err != nil {
				return layout, err
			}
			if seen[name] {
				return layout, fmt.Errorf("setting %q occurs more than once", name)
			}
			seen[name] = true
		}
	}
	return layout, nil
}
