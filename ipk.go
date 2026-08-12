package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
)

const maxIPKMember = 256 << 20
const maxPreviewIconSize = 1 << 20

var dependencyPattern = regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]*)(?: \((=|>=|<=|>|<) ([0-9A-Za-z.+~:-]+)\))?$`)

var platformDependencies = map[string]bool{
	"kmod":                  true,
	"libcrypto3":            true,
	"libgcc1":               true,
	"libjson-c5":            true,
	"libssl3":               true,
	"libstdc++6":            true,
	"libsystemd0":           true,
	"musl":                  true,
	"onekvm-core":           true,
	"onekvm-plugin-manager": true,
}

type packageDependency struct {
	Name    string
	Compare string
	Version string
}

type packageInfo struct {
	Name               string
	Version            string
	Architecture       string
	Dependencies       []packageDependency
	Manifest           manifest
	PreviewIconDataURL string
}

func inspectIPK(filename, expectedPackage string, acceptedArchitectures map[string]bool) (packageInfo, error) {
	return inspectIPKWithDependencies(filename, expectedPackage, acceptedArchitectures, nil)
}

func inspectIPKWithDependencies(filename, expectedPackage string, acceptedArchitectures, bundled map[string]bool) (packageInfo, error) {
	members, err := readAR(filename)
	if err != nil {
		return packageInfo{}, err
	}
	if string(members["debian-binary"]) != "2.0\n" {
		return packageInfo{}, fmt.Errorf("unsupported IPK format")
	}
	control, ok := members["control.tar.gz"]
	if !ok {
		return packageInfo{}, fmt.Errorf("IPK has no control.tar.gz")
	}
	fields, err := inspectControl(control)
	if err != nil {
		return packageInfo{}, err
	}
	dependencies, err := parsePackageDependencies(fields["Depends"])
	if err != nil {
		return packageInfo{}, err
	}
	info := packageInfo{
		Name: fields["Package"], Version: fields["Version"], Architecture: fields["Architecture"],
		Dependencies: dependencies,
	}
	if expectedPackage != "" && info.Name != expectedPackage {
		return info, fmt.Errorf("downloaded package is %q, expected %q", info.Name, expectedPackage)
	}
	if !packagePattern.MatchString(info.Name) {
		return info, fmt.Errorf("package %q is outside the extension namespace", info.Name)
	}
	if !acceptedArchitectures[info.Architecture] {
		return info, fmt.Errorf("package architecture %q is not accepted by opkg", info.Architecture)
	}
	if err := validatePackageDependencies(dependencies, bundled); err != nil {
		return info, err
	}
	data, ok := members["data.tar.gz"]
	if !ok {
		if _, zstd := members["data.tar.zst"]; zstd {
			return info, fmt.Errorf("extension IPK uses zstd; rebuild it with onekvm-extension.bbclass")
		}
		return info, fmt.Errorf("IPK has no supported data archive")
	}
	value, err := inspectData(data, strings.TrimPrefix(info.Name, "onekvm-extension-"))
	if err != nil {
		return info, err
	}
	info.Manifest = value
	info.PreviewIconDataURL, err = extractPreviewIconDataURL(data, value)
	if err != nil {
		return info, err
	}
	return info, nil
}

// extractPreviewIconDataURL makes an uploaded package's custom icon available
// before installation. Installed asset URLs do not exist yet at this stage,
// so returning the small validated image inline avoids exposing the staged IPK
// through an HTTP file-extraction endpoint.
func extractPreviewIconDataURL(compressed []byte, value manifest) (string, error) {
	icon := value.Icon
	if icon == nil && value.Page != nil {
		icon = value.Page.Icon
	}
	if icon == nil || icon.Source != "custom" {
		return "", nil
	}
	mimeType := map[string]string{
		".svg":  "image/svg+xml",
		".png":  "image/png",
		".webp": "image/webp",
	}[strings.ToLower(path.Ext(icon.Path))]
	if mimeType == "" {
		return "", nil
	}
	target := path.Join("data/onekvm/apps", value.ID, value.Version, icon.Path)
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", err
	}
	defer reader.Close()
	archive := tar.NewReader(reader)
	for {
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
		if name != target {
			continue
		}
		if header.Size < 0 || header.Size > maxPreviewIconSize {
			return "", nil
		}
		content, readErr := io.ReadAll(io.LimitReader(archive, maxPreviewIconSize+1))
		if readErr != nil {
			return "", readErr
		}
		return "data:" + mimeType + ";base64," + base64.StdEncoding.EncodeToString(content), nil
	}
	return "", nil
}

func validateExtensionDependencies(value string) error {
	dependencies, err := parsePackageDependencies(value)
	if err != nil {
		return err
	}
	return validatePackageDependencies(dependencies, nil)
}

func parsePackageDependencies(value string) ([]packageDependency, error) {
	if value == "" {
		return nil, nil
	}
	seen := make(map[string]bool)
	dependencies := make([]packageDependency, 0, strings.Count(value, ",")+1)
	for _, field := range strings.Split(value, ",") {
		dependency := strings.TrimSpace(field)
		matches := dependencyPattern.FindStringSubmatch(dependency)
		if matches == nil {
			return nil, fmt.Errorf("extension package has invalid dependency %q", dependency)
		}
		name := matches[1]
		if seen[name] {
			return nil, fmt.Errorf("extension package repeats dependency %q", name)
		}
		seen[name] = true
		dependencies = append(dependencies, packageDependency{Name: name, Compare: matches[2], Version: matches[3]})
	}
	return dependencies, nil
}

func validatePackageDependencies(dependencies []packageDependency, bundled map[string]bool) error {
	for _, dependency := range dependencies {
		if !platformDependencies[dependency.Name] && !bundled[dependency.Name] {
			return fmt.Errorf("extension package has unsupported dependency %q", dependency.Name)
		}
	}
	return nil
}

func readAR(filename string) (map[string][]byte, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	magic := make([]byte, 8)
	if _, err := io.ReadFull(file, magic); err != nil || string(magic) != "!<arch>\n" {
		return nil, fmt.Errorf("invalid ar archive")
	}
	members := make(map[string][]byte)
	for {
		header := make([]byte, 60)
		_, err := io.ReadFull(file, header)
		if err == io.EOF {
			break
		}
		if err != nil || string(header[58:60]) != "`\n" {
			return nil, fmt.Errorf("invalid ar member header")
		}
		name := strings.TrimSuffix(strings.TrimSpace(string(header[:16])), "/")
		size, err := strconv.ParseInt(strings.TrimSpace(string(header[48:58])), 10, 64)
		if err != nil || size < 0 || size > maxIPKMember {
			return nil, fmt.Errorf("invalid ar member size")
		}
		content := make([]byte, size)
		if _, err := io.ReadFull(file, content); err != nil {
			return nil, fmt.Errorf("read ar member %s: %w", name, err)
		}
		if _, duplicate := members[name]; duplicate {
			return nil, fmt.Errorf("duplicate ar member %s", name)
		}
		members[name] = content
		if size%2 != 0 {
			var padding [1]byte
			if _, err := io.ReadFull(file, padding[:]); err != nil {
				return nil, fmt.Errorf("read ar padding: %w", err)
			}
		}
	}
	return members, nil
}

func inspectControl(compressed []byte) (map[string]string, error) {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	tarReader := tar.NewReader(reader)
	var control []byte
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := path.Base(path.Clean(strings.TrimPrefix(header.Name, "./")))
		switch name {
		case "preinst", "postinst", "prerm", "postrm":
			return nil, fmt.Errorf("package maintenance script %s is forbidden", name)
		case "control":
			if header.Size > 64*1024 {
				return nil, fmt.Errorf("control file is too large")
			}
			control, err = io.ReadAll(io.LimitReader(tarReader, 64*1024+1))
			if err != nil {
				return nil, err
			}
		}
	}
	if control == nil {
		return nil, fmt.Errorf("package control file is missing")
	}
	return parseControl(control)
}

func parseControl(data []byte) (map[string]string, error) {
	fields := make(map[string]string)
	var current string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if current == "" {
				return nil, fmt.Errorf("invalid control continuation")
			}
			fields[current] += "\n" + strings.TrimSpace(line)
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			if line == "" {
				continue
			}
			return nil, fmt.Errorf("invalid control line %q", line)
		}
		current = key
		fields[key] = strings.TrimSpace(value)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	for _, required := range []string{"Package", "Version", "Architecture"} {
		if fields[required] == "" {
			return nil, fmt.Errorf("control field %s is missing", required)
		}
	}
	return fields, nil
}

type archiveEntry struct {
	name     string
	linkname string
	mode     int64
	typeflag byte
}

func inspectData(compressed []byte, expectedID string) (manifest, error) {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return manifest{}, err
	}
	defer reader.Close()
	t := tar.NewReader(reader)
	var entries []archiveEntry
	var manifestData []byte
	regularJSON := make(map[string][]byte)
	for count := 0; ; count++ {
		if count > 10000 {
			return manifest{}, fmt.Errorf("extension has too many archive entries")
		}
		header, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return manifest{}, err
		}
		name, err := cleanArchivePath(header.Name)
		if err != nil {
			return manifest{}, err
		}
		switch header.Typeflag {
		case tar.TypeDir, tar.TypeReg, tar.TypeRegA, tar.TypeSymlink, tar.TypeLink:
		default:
			return manifest{}, fmt.Errorf("unsupported archive entry type for %s", name)
		}
		entries = append(entries, archiveEntry{name: name, linkname: header.Linkname, mode: header.Mode, typeflag: header.Typeflag})
		if path.Base(name) == "manifest.json" && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if header.Size > 64*1024 {
				return manifest{}, fmt.Errorf("manifest is too large")
			}
			manifestData, err = io.ReadAll(io.LimitReader(t, 64*1024+1))
			if err != nil {
				return manifest{}, err
			}
		} else if strings.Contains(name, "/web/") && path.Ext(name) == ".json" &&
			(header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if header.Size > maxLayoutSize {
				regularJSON[name] = nil
				continue
			}
			content, err := io.ReadAll(io.LimitReader(t, maxLayoutSize+1))
			if err != nil {
				return manifest{}, err
			}
			regularJSON[name] = content
		}
	}
	if manifestData == nil {
		return manifest{}, fmt.Errorf("manifest.json is missing")
	}
	value, err := decodeManifest(manifestData)
	if err != nil {
		return value, err
	}
	if value.ID != expectedID {
		return value, fmt.Errorf("manifest id %q does not match package", value.ID)
	}
	root := path.Join("data/onekvm/apps", value.ID, value.Version)
	present := make(map[string]archiveEntry)
	for _, entry := range entries {
		if entry.name != root && !strings.HasPrefix(entry.name, root+"/") && !strings.HasPrefix(root, entry.name+"/") {
			return value, fmt.Errorf("payload path /%s escapes /%s", entry.name, root)
		}
		if entry.typeflag == tar.TypeSymlink || entry.typeflag == tar.TypeLink {
			target := entry.linkname
			if entry.typeflag == tar.TypeSymlink {
				target = path.Join(path.Dir(entry.name), target)
			}
			cleanTarget, err := cleanArchivePath(target)
			if err != nil || (cleanTarget != root && !strings.HasPrefix(cleanTarget, root+"/")) {
				return value, fmt.Errorf("link /%s escapes extension root", entry.name)
			}
		}
		if _, duplicate := present[entry.name]; duplicate {
			return value, fmt.Errorf("duplicate archive path /%s", entry.name)
		}
		present[entry.name] = entry
	}
	executables := []string{value.Entrypoint, value.Healthcheck.Command[0]}
	if len(value.Lifecycle.Enable) != 0 {
		executables = append(executables, value.Lifecycle.Enable[0])
	}
	if len(value.Lifecycle.Disable) != 0 {
		executables = append(executables, value.Lifecycle.Disable[0])
	}
	for _, executable := range executables {
		entry, ok := present[path.Join(root, executable)]
		if !ok || (entry.typeflag != tar.TypeReg && entry.typeflag != tar.TypeRegA) || entry.mode&0111 == 0 {
			return value, fmt.Errorf("%s is not an executable regular file", executable)
		}
	}
	if value.Page != nil {
		entry, ok := present[path.Join(root, value.Page.Entrypoint)]
		if !ok || (entry.typeflag != tar.TypeReg && entry.typeflag != tar.TypeRegA) {
			return value, fmt.Errorf("%s is not a regular file", value.Page.Entrypoint)
		}
		if value.Page.Renderer == "layout" {
			content, ok := regularJSON[path.Join(root, value.Page.Entrypoint)]
			if !ok || content == nil {
				return value, fmt.Errorf("%s is missing or too large", value.Page.Entrypoint)
			}
			if _, err := decodeLayout(content, value.SettingsSchema); err != nil {
				return value, fmt.Errorf("extension layout page: %w", err)
			}
		}
		if value.Page.Icon != nil && value.Page.Icon.Source == "custom" {
			icon, ok := present[path.Join(root, value.Page.Icon.Path)]
			if !ok || (icon.typeflag != tar.TypeReg && icon.typeflag != tar.TypeRegA) {
				return value, fmt.Errorf("%s is not a regular file", value.Page.Icon.Path)
			}
		}
	}
	if value.Icon != nil && value.Icon.Source == "custom" {
		icon, ok := present[path.Join(root, value.Icon.Path)]
		if !ok || (icon.typeflag != tar.TypeReg && icon.typeflag != tar.TypeRegA) {
			return value, fmt.Errorf("%s is not a regular file", value.Icon.Path)
		}
	}
	return value, nil
}

func cleanArchivePath(name string) (string, error) {
	name = strings.TrimPrefix(name, "./")
	if name == "" || path.IsAbs(name) || strings.Contains(name, `\`) || strings.IndexByte(name, 0) >= 0 {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	return clean, nil
}
