package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
)

var extensionAuthRoot = "/run/onekvm/extension-auth"

type extensionAuthorization struct {
	ID           string   `json:"id"`
	Token        string   `json:"token"`
	Capabilities []string `json:"capabilities"`
}

func prepareCredential(value manifest) (string, error) {
	if err := os.MkdirAll(extensionAuthRoot, 0o700); err != nil {
		return "", err
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	token := hex.EncodeToString(random)
	tokenPath := filepath.Join(extensionAuthRoot, value.ID+".token")
	if err := atomicPrivateWrite(tokenPath, []byte(token+"\n")); err != nil {
		return "", err
	}
	authorization, err := json.Marshal(extensionAuthorization{
		ID: value.ID, Token: token, Capabilities: value.Capabilities,
	})
	if err != nil {
		removeCredential(value.ID)
		return "", err
	}
	if err := atomicPrivateWrite(filepath.Join(extensionAuthRoot, value.ID+".json"), append(authorization, '\n')); err != nil {
		removeCredential(value.ID)
		return "", err
	}
	return tokenPath, nil
}

func removeCredential(id string) {
	_ = os.Remove(filepath.Join(extensionAuthRoot, id+".token"))
	_ = os.Remove(filepath.Join(extensionAuthRoot, id+".json"))
}

func atomicPrivateWrite(name string, data []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(name), ".credential-")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryName, name)
}
