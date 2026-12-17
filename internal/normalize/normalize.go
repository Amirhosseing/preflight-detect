package normalize

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ParseBytes normalizes one input buffer.
func ParseBytes(data []byte, path string, opt Options) (Document, error) {
	if opt.Format == "" {
		opt.Format = FormatAuto
	}
	if opt.MaxTextBytes <= 0 {
		opt.MaxTextBytes = 8 * 1024
	}
	format := strings.ToLower(strings.TrimSpace(opt.Format))
	if format == FormatAuto || format == "" {
		format = DetectFormat(data, path)
	}
	var doc Document
	switch format {
	case FormatClaude:
		doc = normalizeClaude(data, path, opt)
	case FormatCodex:
		doc = normalizeCodex(data, path, opt)
	case FormatOpenCode:
		doc = normalizeOpenCode(data, path, opt)
	case FormatGeneric:
		doc = normalizeGeneric(data, path, opt)
	case FormatAgentIR:
		doc = normalizeAgentIR(data, path, opt)
	case FormatOTLP:
		doc = normalizeOTLP(data, path, opt)
	default:
		return Document{}, fmt.Errorf("unknown input format %q (want auto, claude, codex, opencode, generic, agentir or otlp)", format)
	}
	doc.Path = filepath.ToSlash(path)
	doc.Format = format
	if opt.Agent != "" {
		doc.Agent = opt.Agent
	} else {
		doc.Agent = format
	}
	return doc, nil
}

// ParseFile reads and normalizes one file.
func ParseFile(path string, opt Options) (Document, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Document{}, err
	}
	if info.IsDir() {
		return Document{}, fmt.Errorf("%s is a directory", path)
	}
	if opt.MaxFileBytes > 0 && info.Size() > opt.MaxFileBytes {
		return Document{}, fmt.Errorf("%s is %d bytes, above the %d byte limit", path, info.Size(), opt.MaxFileBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Document{}, err
	}
	return ParseBytes(data, path, opt)
}

// IsSupportedFile reports whether a path looks like agent telemetry.
func IsSupportedFile(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".jsonl", ".ndjson", ".json", ".log":
		return true
	default:
		return false
	}
}

// CollectFiles expands files and directories into a sorted, de-duplicated list.
func CollectFiles(paths []string) ([]string, error) {
	seen := map[string]bool{}
	var files []string
	add := func(p string) {
		clean := filepath.Clean(p)
		key := strings.ToLower(clean)
		if !seen[key] {
			seen[key] = true
			files = append(files, clean)
		}
	}
	for _, root := range paths {
		info, err := os.Stat(root)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			add(root)
			continue
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != root && strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if IsSupportedFile(p) {
				add(p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(files, func(i, j int) bool { return strings.ToLower(files[i]) < strings.ToLower(files[j]) })
	return files, nil
}

// NormalizePaths normalizes files and directories into one aggregated result.
func NormalizePaths(paths []string, opt Options) (Result, error) {
	var res Result
	globalSeq := 0
	files, err := CollectFiles(paths)
	if err != nil {
		return res, err
	}
	if len(files) == 0 {
		return res, fmt.Errorf("no supported telemetry files found (want .jsonl, .ndjson, .json or .log)")
	}
	for _, file := range files {
		doc, err := ParseFile(file, opt)
		if err != nil {
			res.FilesUnreadable++
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %v", file, err))
			continue
		}
		res.FilesScanned++
		for _, ev := range doc.Events {
			globalSeq++
			ev["event.id"] = fmt.Sprintf("evt-%06d", globalSeq)
		}
		res.Documents = append(res.Documents, doc)
		res.Events = append(res.Events, doc.Events...)
		res.Redactions += doc.Redactions
		for _, w := range doc.Warnings {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %s", file, w))
		}
		if len(doc.Events) == 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: no events recognized (%s)", file, doc.Format))
		}
	}
	if res.FilesScanned == 0 {
		return res, fmt.Errorf("no files could be normalized: %s", strings.Join(res.Warnings, "; "))
	}
	return res, nil
}
