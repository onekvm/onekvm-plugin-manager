package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	ipksFormat          = "onekvm-ipks"
	ipksVersion         = 1
	maxIPKSPackages     = 64
	maxIPKSManifestSize = 64 << 10
	maxIPKSExpandedSize = 128 << 20
	maxIPKSPackageSize  = 32 << 20
)

var (
	ipksFilenamePattern        = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]{0,126}\.ipk$`)
	sha256Pattern              = regexp.MustCompile(`^[0-9a-f]{64}$`)
	kernelModulePackagePattern = regexp.MustCompile(`^onekvm-kernel-module-[a-z0-9][a-z0-9-]{0,62}$`)
	kernelReleasePattern       = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+~-]{0,126}$`)
)

const kernelModulesBasePackage = "onekvm-kernel-modules-base"

type ipksManifest struct {
	Format   string                `json:"format"`
	Version  int                   `json:"version"`
	Root     string                `json:"root"`
	Packages []ipksManifestPackage `json:"packages"`
}

type ipksManifestPackage struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

type bundledIPK struct {
	Path         string
	Info         packageInfo
	Data         []byte
	ExpectedHash string
}

type inspectedIPKS struct {
	Root     packageInfo
	RootPath string
	Paths    []string
	Packages map[string]bundledIPK
}

func isIPKS(filename string) (bool, error) {
	file, err := os.Open(filename)
	if err != nil {
		return false, err
	}
	defer file.Close()
	var magic [2]byte
	if _, err := io.ReadFull(file, magic[:]); err != nil {
		return false, err
	}
	return magic == [2]byte{0x1f, 0x8b}, nil
}

func inspectIPKS(filename, extractionRoot string, acceptedArchitectures map[string]bool) (inspectedIPKS, error) {
	manifestData, extracted, err := extractIPKS(filename, extractionRoot)
	if err != nil {
		return inspectedIPKS{}, err
	}
	manifest, err := decodeIPKSManifest(manifestData)
	if err != nil {
		return inspectedIPKS{}, err
	}
	if len(extracted) != len(manifest.Packages) {
		return inspectedIPKS{}, fmt.Errorf("IPKS package list does not match archive contents")
	}

	declared := make(map[string]string, len(manifest.Packages))
	for _, item := range manifest.Packages {
		if !ipksFilenamePattern.MatchString(item.File) {
			return inspectedIPKS{}, fmt.Errorf("IPKS has invalid package filename %q", item.File)
		}
		if !sha256Pattern.MatchString(item.SHA256) {
			return inspectedIPKS{}, fmt.Errorf("IPKS package %s has invalid SHA-256", item.File)
		}
		if _, duplicate := declared[item.File]; duplicate {
			return inspectedIPKS{}, fmt.Errorf("IPKS repeats package %s", item.File)
		}
		declared[item.File] = item.SHA256
	}

	packages := make(map[string]bundledIPK, len(extracted))
	for filename, packagePath := range extracted {
		expectedHash, ok := declared[filename]
		if !ok {
			return inspectedIPKS{}, fmt.Errorf("IPKS contains undeclared package %s", filename)
		}
		actualHash, err := fileSHA256(packagePath)
		if err != nil {
			return inspectedIPKS{}, err
		}
		if actualHash != expectedHash {
			return inspectedIPKS{}, fmt.Errorf("IPKS package %s failed SHA-256 verification", filename)
		}
		value, err := inspectBundledIPK(packagePath, acceptedArchitectures)
		if err != nil {
			return inspectedIPKS{}, fmt.Errorf("reject bundled package %s: %w", filename, err)
		}
		if _, duplicate := packages[value.Info.Name]; duplicate {
			return inspectedIPKS{}, fmt.Errorf("IPKS repeats package name %s", value.Info.Name)
		}
		value.ExpectedHash = expectedHash
		packages[value.Info.Name] = value
	}

	rootPackage, ok := packages[manifest.Root]
	if !ok {
		return inspectedIPKS{}, fmt.Errorf("IPKS root package %s is missing", manifest.Root)
	}
	bundledNames := make(map[string]bool, len(packages)-1)
	for name := range packages {
		if name != manifest.Root {
			bundledNames[name] = true
		}
	}
	rootInfo, err := inspectIPKWithDependencies(rootPackage.Path, manifest.Root, acceptedArchitectures, bundledNames)
	if err != nil {
		return inspectedIPKS{}, fmt.Errorf("reject IPKS root package: %w", err)
	}
	extensionRoot := path.Join("data/onekvm/apps", rootInfo.Manifest.ID, rootInfo.Manifest.Version)
	privatePrefix := manifest.Root + "-"
	kernelRelease := ""
	for name, value := range packages {
		if name == manifest.Root {
			continue
		}
		if err := validatePackageDependencies(value.Info.Dependencies, bundledNames); err != nil {
			return inspectedIPKS{}, fmt.Errorf("bundled dependency %s: %w", name, err)
		}
		switch {
		case strings.HasPrefix(name, privatePrefix) && packagePattern.MatchString(name):
			if err := inspectDependencyData(value.Data, extensionRoot); err != nil {
				return inspectedIPKS{}, fmt.Errorf("bundled dependency %s: %w", name, err)
			}
		case isKernelSupportPackage(name):
			release, err := inspectKernelDependencyData(name, value.Data)
			if err != nil {
				return inspectedIPKS{}, fmt.Errorf("bundled dependency %s: %w", name, err)
			}
			if kernelRelease != "" && kernelRelease != release {
				return inspectedIPKS{}, fmt.Errorf("bundled kernel packages mix releases %s and %s", kernelRelease, release)
			}
			kernelRelease = release
		default:
			return inspectedIPKS{}, fmt.Errorf("bundled dependency %s is outside the extension or kernel support namespaces", name)
		}
	}
	if err := validateIPKSClosure(rootInfo, packages); err != nil {
		return inspectedIPKS{}, err
	}

	names := make([]string, 0, len(packages)-1)
	for name := range packages {
		if name != manifest.Root {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	paths := make([]string, 0, len(packages))
	for _, name := range names {
		paths = append(paths, packages[name].Path)
	}
	paths = append(paths, rootPackage.Path)
	return inspectedIPKS{Root: rootInfo, RootPath: rootPackage.Path, Paths: paths, Packages: packages}, nil
}

func isKernelSupportPackage(name string) bool {
	return name == kernelModulesBasePackage || kernelModulePackagePattern.MatchString(name)
}

func decodeIPKSManifest(data []byte) (ipksManifest, error) {
	var value ipksManifest
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, fmt.Errorf("decode IPKS manifest: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return value, fmt.Errorf("IPKS manifest has trailing data")
	}
	if value.Format != ipksFormat || value.Version != ipksVersion {
		return value, fmt.Errorf("unsupported IPKS format or version")
	}
	if !packagePattern.MatchString(value.Root) {
		return value, fmt.Errorf("IPKS has invalid root package %q", value.Root)
	}
	if len(value.Packages) == 0 || len(value.Packages) > maxIPKSPackages {
		return value, fmt.Errorf("IPKS must contain 1 to %d packages", maxIPKSPackages)
	}
	return value, nil
}

func extractIPKS(filename, extractionRoot string) ([]byte, map[string]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return nil, nil, fmt.Errorf("open IPKS archive: %w", err)
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	var manifestData []byte
	packages := make(map[string]string)
	var expanded int64
	for count := 0; ; count++ {
		if count > maxIPKSPackages+4 {
			return nil, nil, fmt.Errorf("IPKS has too many archive entries")
		}
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		name, err := cleanArchivePath(header.Name)
		if err != nil {
			return nil, nil, err
		}
		if header.Typeflag == tar.TypeDir {
			if name != "packages" {
				return nil, nil, fmt.Errorf("IPKS has unexpected directory %s", name)
			}
			continue
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			return nil, nil, fmt.Errorf("IPKS entry %s is not a regular file", name)
		}
		expanded += header.Size
		if header.Size < 0 || expanded > maxIPKSExpandedSize {
			return nil, nil, fmt.Errorf("IPKS expanded payload is too large")
		}
		if name == "bundle.json" {
			if manifestData != nil || header.Size > maxIPKSManifestSize {
				return nil, nil, fmt.Errorf("IPKS manifest is duplicate or too large")
			}
			manifestData, err = io.ReadAll(io.LimitReader(reader, maxIPKSManifestSize+1))
			if err != nil {
				return nil, nil, err
			}
			continue
		}
		if path.Dir(name) != "packages" || !ipksFilenamePattern.MatchString(path.Base(name)) {
			return nil, nil, fmt.Errorf("IPKS has unexpected entry %s", name)
		}
		packageName := path.Base(name)
		if _, duplicate := packages[packageName]; duplicate || header.Size > maxIPKSPackageSize {
			return nil, nil, fmt.Errorf("IPKS package %s is duplicate or too large", packageName)
		}
		destination := filepath.Join(extractionRoot, packageName)
		output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, nil, err
		}
		_, copyErr := io.CopyN(output, reader, header.Size)
		closeErr := output.Close()
		if copyErr != nil {
			return nil, nil, copyErr
		}
		if closeErr != nil {
			return nil, nil, closeErr
		}
		packages[packageName] = destination
	}
	if manifestData == nil {
		return nil, nil, fmt.Errorf("IPKS bundle.json is missing")
	}
	return manifestData, packages, nil
}

func inspectBundledIPK(filename string, acceptedArchitectures map[string]bool) (bundledIPK, error) {
	members, err := readAR(filename)
	if err != nil {
		return bundledIPK{}, err
	}
	if string(members["debian-binary"]) != "2.0\n" {
		return bundledIPK{}, fmt.Errorf("unsupported IPK format")
	}
	control, ok := members["control.tar.gz"]
	if !ok {
		return bundledIPK{}, fmt.Errorf("IPK has no control.tar.gz")
	}
	fields, err := inspectControl(control)
	if err != nil {
		return bundledIPK{}, err
	}
	dependencies, err := parsePackageDependencies(fields["Depends"])
	if err != nil {
		return bundledIPK{}, err
	}
	if !acceptedArchitectures[fields["Architecture"]] {
		return bundledIPK{}, fmt.Errorf("package architecture %q is not accepted by opkg", fields["Architecture"])
	}
	data, ok := members["data.tar.gz"]
	if !ok {
		return bundledIPK{}, fmt.Errorf("IPK has no supported data archive")
	}
	return bundledIPK{
		Path: filename,
		Info: packageInfo{Name: fields["Package"], Version: fields["Version"], Architecture: fields["Architecture"], Dependencies: dependencies},
		Data: data,
	}, nil
}

func inspectDependencyData(compressed []byte, root string) error {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return err
	}
	defer reader.Close()
	tarReader := tar.NewReader(reader)
	present := make(map[string]bool)
	files := 0
	for count := 0; ; count++ {
		if count > 10000 {
			return fmt.Errorf("dependency has too many archive entries")
		}
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name, err := cleanArchivePath(header.Name)
		if err != nil {
			return err
		}
		if name != root && !strings.HasPrefix(name, root+"/") && !strings.HasPrefix(root, name+"/") {
			return fmt.Errorf("payload path /%s escapes /%s", name, root)
		}
		if present[name] {
			return fmt.Errorf("duplicate archive path /%s", name)
		}
		present[name] = true
		switch header.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg, tar.TypeRegA:
			files++
			if name == path.Join(root, "manifest.json") {
				return fmt.Errorf("dependency may not provide manifest.json")
			}
		case tar.TypeSymlink, tar.TypeLink:
			target := header.Linkname
			if header.Typeflag == tar.TypeSymlink {
				target = path.Join(path.Dir(name), target)
			}
			cleanTarget, targetErr := cleanArchivePath(target)
			if targetErr != nil || (cleanTarget != root && !strings.HasPrefix(cleanTarget, root+"/")) {
				return fmt.Errorf("link /%s escapes extension root", name)
			}
		default:
			return fmt.Errorf("unsupported archive entry type for %s", name)
		}
	}
	if files == 0 {
		return fmt.Errorf("dependency payload is empty")
	}
	return nil
}

func inspectKernelDependencyData(packageName string, compressed []byte) (string, error) {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", err
	}
	defer reader.Close()
	archive := tar.NewReader(reader)
	present := make(map[string]bool)
	releases := make(map[string]bool)
	koFiles := 0
	modulesDep := false
	buildID := false
	expectedModule := strings.TrimPrefix(packageName, "onekvm-kernel-module-")
	metadataFiles := map[string]bool{
		"modules.alias": true, "modules.alias.bin": true,
		"modules.builtin": true, "modules.builtin.alias.bin": true,
		"modules.builtin.bin": true, "modules.builtin.modinfo": true,
		"modules.dep": true, "modules.dep.bin": true,
		"modules.devname": true, "modules.order": true,
		"modules.softdep": true, "modules.symbols": true,
		"modules.symbols.bin": true, "onekvm-build-id": true,
	}
	for count := 0; ; count++ {
		if count > 10000 {
			return "", fmt.Errorf("kernel dependency has too many archive entries")
		}
		header, nextErr := archive.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			return "", nextErr
		}
		name, cleanErr := cleanArchivePath(header.Name)
		if cleanErr != nil {
			return "", cleanErr
		}
		if present[name] {
			return "", fmt.Errorf("duplicate archive path /%s", name)
		}
		present[name] = true
		if header.Typeflag != tar.TypeDir && header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			return "", fmt.Errorf("unsupported archive entry type for /%s", name)
		}

		parts := strings.Split(name, "/")
		isModuleTree := len(parts) >= 4 && parts[0] == "usr" && parts[1] == "lib" && parts[2] == "modules"
		isModuleAncestor := name == "usr" || name == "usr/lib" || name == "usr/lib/modules"
		isConfigAncestor := name == "etc" || name == "etc/modules-load.d"
		if header.Typeflag == tar.TypeDir {
			if isModuleAncestor || isConfigAncestor || isModuleTree {
				continue
			}
			return "", fmt.Errorf("kernel dependency directory /%s is not allowed", name)
		}

		if isModuleTree {
			release := parts[3]
			if !kernelReleasePattern.MatchString(release) {
				return "", fmt.Errorf("invalid kernel release directory %q", release)
			}
			releases[release] = true
			relative := strings.Join(parts[4:], "/")
			if packageName == kernelModulesBasePackage {
				if strings.Contains(relative, "/") || !metadataFiles[relative] {
					return "", fmt.Errorf("kernel metadata package contains unexpected file /%s", name)
				}
				modulesDep = modulesDep || relative == "modules.dep"
				buildID = buildID || relative == "onekvm-build-id"
				continue
			}
			if relative == "" || !strings.HasSuffix(relative, ".ko") {
				return "", fmt.Errorf("kernel module package contains unexpected file /%s", name)
			}
			koFiles++
			continue
		}

		if packageName != kernelModulesBasePackage && strings.HasPrefix(name, "etc/modules-load.d/") && strings.HasSuffix(name, ".conf") {
			if header.Size < 0 || header.Size > 4096 {
				return "", fmt.Errorf("kernel module load configuration is too large")
			}
			content, readErr := io.ReadAll(io.LimitReader(archive, 4097))
			if readErr != nil {
				return "", readErr
			}
			for _, line := range strings.Split(string(content), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if line != expectedModule {
					return "", fmt.Errorf("modules-load entry %q does not match package module %q", line, expectedModule)
				}
			}
			continue
		}
		return "", fmt.Errorf("kernel dependency file /%s is not allowed", name)
	}
	if len(releases) != 1 {
		return "", fmt.Errorf("kernel dependency must target exactly one release")
	}
	var release string
	for value := range releases {
		release = value
	}
	if packageName == kernelModulesBasePackage {
		if !modulesDep || !buildID {
			return "", fmt.Errorf("kernel metadata package requires modules.dep and onekvm-build-id")
		}
	} else if koFiles == 0 {
		return "", fmt.Errorf("kernel module package requires at least one .ko")
	}
	return release, nil
}

func validateIPKSClosure(root packageInfo, packages map[string]bundledIPK) error {
	reachable := map[string]bool{root.Name: true}
	queue := []packageInfo{root}
	for len(queue) != 0 {
		current := queue[0]
		queue = queue[1:]
		for _, dependency := range current.Dependencies {
			value, bundled := packages[dependency.Name]
			if !bundled || reachable[dependency.Name] {
				continue
			}
			reachable[dependency.Name] = true
			queue = append(queue, value.Info)
		}
	}
	for name := range packages {
		if !reachable[name] {
			return fmt.Errorf("IPKS contains unreferenced package %s", name)
		}
	}
	return nil
}

func fileSHA256(filename string) (string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
