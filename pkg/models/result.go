// Copyright (C) 2026 boostsecurity.io
// SPDX-License-Identifier: GPL-3.0-or-later

package models

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// DetectionContext provides probe-specific context to detectors
// This allows probes to pass metadata that gets included in findings
type DetectionContext struct {
	// Source indicates where the content came from (e.g., "env:GITHUB_TOKEN", "file:/path/to/config")
	Source string

	// ProbeName is the name of the probe that invoked the detector
	ProbeName string

	// LineNumber is the 1-based line number where the content was found (0 if not applicable)
	LineNumber int

	// EnvVarName is the environment variable name (empty if not from env)
	EnvVarName string

	// Extra allows probes to pass additional arbitrary metadata
	Extra map[string]any

	// FingerprintSalt is a machine-specific salt (os:arch:hostname:username)
	// used by detectors to produce machine-unique secret fingerprints
	FingerprintSalt string
}

// NewDetectionContext creates a new DetectionContext with required fields
type NewDetectionContextInput struct {
	Source    string
	ProbeName string
}

func NewDetectionContext(input NewDetectionContextInput) *DetectionContext {
	return &DetectionContext{
		Source:    input.Source,
		ProbeName: input.ProbeName,
	}
}

// WithLineNumber sets the line number and returns the context for chaining
func (c *DetectionContext) WithLineNumber(line int) *DetectionContext {
	c.LineNumber = line
	return c
}

// WithEnvVarName sets the environment variable name and returns the context for chaining
func (c *DetectionContext) WithEnvVarName(name string) *DetectionContext {
	c.EnvVarName = name
	return c
}

// WithExtra sets an extra metadata key-value pair and returns the context for chaining
func (c *DetectionContext) WithExtra(key string, value any) *DetectionContext {
	if c.Extra == nil {
		c.Extra = make(map[string]any)
	}
	c.Extra[key] = value
	return c
}

// FormatSource returns a formatted source string that includes line number if present
func (c *DetectionContext) FormatSource() string {
	if c.LineNumber > 0 {
		return fmt.Sprintf("%s:%d", c.Source, c.LineNumber)
	}
	return c.Source
}

// ScanResult represents the complete scan output
type ScanResult struct {
	Metadata Metadata  `json:"metadata"`
	Host     HostInfo  `json:"host"`
	Findings []Finding `json:"findings"`
	// FailedProbes names the probes that returned an error.
	FailedProbes []string `json:"-"`
}

// Metadata contains scan metadata
type Metadata struct {
	Version   string    `json:"version"`
	Timestamp time.Time `json:"timestamp"`
	Duration  string    `json:"duration"`
}

// HostInfo contains information about the scanned host
type HostInfo struct {
	Hostname string      `json:"hostname"`
	OS       string      `json:"os"`
	Arch     string      `json:"arch"`
	Username string      `json:"username"`
	System   *SystemInfo `json:"system,omitempty"`
}

// SystemInfo contains detailed system information
type SystemInfo struct {
	OSVersion     string    `json:"os_version,omitempty"`
	KernelVersion string    `json:"kernel_version,omitempty"`
	CPUModel      string    `json:"cpu_model,omitempty"`
	CPUCores      int       `json:"cpu_cores,omitempty"`
	RAMTotalGB    float64   `json:"ram_total_gb,omitempty"`
	BootTime      time.Time `json:"boot_time,omitempty"`
	Timezone      string    `json:"timezone,omitempty"`
}

// FingerprintSalt returns a machine-specific salt derived from host identity fields.
// Used by detectors to produce machine-unique secret fingerprints.
func (h *HostInfo) FingerprintSalt() string {
	return strings.Join([]string{h.OS, h.Arch, h.Hostname, h.Username}, ":")
}

// Fingerprint computes a SHA-256 hash of a value for deduplication purposes.
// This allows identifying the same secret across different locations without storing the actual value.
func Fingerprint(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}

// SaltedFingerprint computes an HMAC-SHA256 of value using salt as the key.
// Used by detectors to produce machine-unique fingerprints for detected secrets.
func SaltedFingerprint(value, salt string) string {
	mac := hmac.New(sha256.New, []byte(salt))
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

// FingerprintFromFields computes a fingerprint from multiple identifying fields.
// Use this for config-based findings where the fingerprint is derived from stable attributes
// like finding ID, path, and other discriminating fields.
func FingerprintFromFields(fields ...string) string {
	// Use an unambiguous encoding (JSON) to avoid collisions when fields contain ":" or other separators.
	data, err := json.Marshal(fields)
	if err != nil {
		// Fallback to the previous behavior if JSON encoding unexpectedly fails.
		return Fingerprint(strings.Join(fields, ":"))
	}
	return Fingerprint(string(data))
}

// FindingType classifies the category of a security finding.
type FindingType string

const (
	FindingTypeSecret           FindingType = "secret"
	FindingTypeMisconfiguration FindingType = "misconfiguration"
)

// FindingTypeName is the human-readable display name for a FindingType.
type FindingTypeName string

const (
	FindingTypeNameSecret           FindingTypeName = "Secret"
	FindingTypeNameMisconfiguration FindingTypeName = "Misconfiguration"
)

// findingTypeNames maps each FindingType to its display name.
var findingTypeNames = map[FindingType]FindingTypeName{
	FindingTypeSecret:           FindingTypeNameSecret,
	FindingTypeMisconfiguration: FindingTypeNameMisconfiguration,
}

// TypeName returns the human-readable display name for a FindingType.
func (t FindingType) TypeName() FindingTypeName {
	if name, ok := findingTypeNames[t]; ok {
		return name
	}
	return FindingTypeName(t)
}

// Finding represents a single security finding
type Finding struct {
	ID          string                 `json:"id"`
	Type        FindingType            `json:"type"`
	TypeName    FindingTypeName        `json:"type_name"`
	Fingerprint string                 `json:"fingerprint"`
	Probe       string                 `json:"probe"`
	Severity    string                 `json:"severity"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Message     string                 `json:"message"`
	Path        string                 `json:"path,omitempty"`
	Locations   []string               `json:"locations,omitempty"` // Additional locations when deduplicated
	Metadata    map[string]interface{} `json:"metadata,omitempty"`
}

// MarshalJSON implements json.Marshaler, auto-populating TypeName from Type.
func (f Finding) MarshalJSON() ([]byte, error) {
	type Alias Finding
	data, err := json.Marshal(&struct {
		Alias
		TypeName FindingTypeName `json:"type_name"`
	}{
		Alias:    Alias(f),
		TypeName: f.Type.TypeName(),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal finding: %w", err)
	}
	return data, nil
}

// DeduplicateFindings groups findings by fingerprint and consolidates duplicate
// occurrences onto the first finding for that fingerprint, accumulating each
// location ("path:line") in Locations. Findings without a fingerprint can't be
// deduplicated and are kept as-is. The input is not mutated; a new ScanResult
// is returned. This is the canonical finding-identity semantics shared by every
// consumer (the reporter, and library consumers via this function).
func DeduplicateFindings(result *ScanResult) *ScanResult {
	if result == nil || len(result.Findings) == 0 {
		return result
	}

	seen := make(map[string]int) // fingerprint -> index in dedupedFindings
	var dedupedFindings []Finding

	for _, finding := range result.Findings {
		fingerprint := finding.Fingerprint

		// If no fingerprint, keep the finding as-is (no dedup possible).
		if fingerprint == "" {
			dedupedFindings = append(dedupedFindings, finding)
			continue
		}

		location := FindingLocation(finding)

		if idx, exists := seen[fingerprint]; exists {
			// Add this location to the existing finding.
			if dedupedFindings[idx].Locations == nil {
				// First duplicate - add the original path as first location.
				dedupedFindings[idx].Locations = []string{
					FindingLocation(dedupedFindings[idx]),
				}
			}
			dedupedFindings[idx].Locations = append(dedupedFindings[idx].Locations, location)
		} else {
			// First occurrence of this fingerprint.
			seen[fingerprint] = len(dedupedFindings)
			dedupedFindings = append(dedupedFindings, finding)
		}
	}

	return &ScanResult{
		Metadata:     result.Metadata,
		Host:         result.Host,
		Findings:     dedupedFindings,
		FailedProbes: result.FailedProbes,
	}
}

// FindingLocation renders a finding's location as "path" or "path:line" (when a
// line_number is present in metadata), or "-" when there is no path.
func FindingLocation(finding Finding) string {
	if finding.Path == "" {
		return "-"
	}

	location := finding.Path
	if lineNum, ok := finding.Metadata["line_number"]; ok {
		location = fmt.Sprintf("%s:%v", location, lineNum)
	}

	return location
}
