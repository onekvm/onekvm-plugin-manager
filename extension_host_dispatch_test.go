package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestExtensionHostDispatchRejectsInvalidRequests(t *testing.T) {
	useTestManagerRoots(t)
	tests := []struct {
		name    string
		request string
		want    string
	}{
		{"unknown method", `{"method":"Unknown"}`, "unsupported host dispatch method"},
		{"unknown field", `{"method":"ReconcileAll","extra":true}`, "unknown field"},
		{"invalid settings", `{"method":"ApplyConfig","settings_json":"{"}`, "settings payload is not valid JSON"},
		{"invalid public request", `{"method":"Invoke","request_json":"{"}`, "public method request is not valid JSON"},
		{"trailing JSON", `{"method":"ReconcileAll"} {}`, "trailing JSON"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			err := dispatchExtensionHost(strings.NewReader(test.request), &output)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want substring %q", err, test.want)
			}
		})
	}
}

func TestExtensionHostDispatchRejectsOversizedRequest(t *testing.T) {
	useTestManagerRoots(t)
	request := strings.Repeat(" ", (1<<20)+1)
	err := dispatchExtensionHost(strings.NewReader(request), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "exceeds 1 MiB") {
		t.Fatalf("error = %v", err)
	}
}
