package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// Protocol represents a network protocol with its detection methods
type Protocol struct {
	Name        string            `json:"name"`
	Port        int               `json:"port"`
	Transport   string            `json:"transport"` // "tcp", "udp", "both"
	CredTest    bool              `json:"cred_test"`
	Category    string            `json:"category"`
	Description string            `json:"description"`
	Probes      []ProbeSignature  `json:"probes,omitempty"`
	Fingerprint FingerprintRule   `json:"fingerprint,omitempty"`
}

// ProbeSignature defines how to probe a service
type ProbeSignature struct {
	Name        string   `json:"name"`
	Payload     string   `json:"payload"`     // Hex encoded payload
	Matches     []string `json:"matches"`     // Strong matches
	SoftMatches []string `json:"soft_matches"` // Weak matches
}

// FingerprintRule defines how to identify service versions and details
type FingerprintRule struct {
	BannerPatterns []string `json:"banner_patterns"`
	ResponseCodes  []string `json:"response_codes,omitempty"`
	VersionRegex   string   `json:"version_regex,omitempty"`
}

// PortScanResult represents the result of scanning a single port (matches response_sample.json format)
type PortScanResult struct {
	Number       int    `json:"number"`
	Service      string `json:"service"`
	Banner       string `json:"Banner"`        // Capital B to match sample
	State        string `json:"state,omitempty"` // Not in sample, make optional
	Transport    string `json:"transport,omitempty"` // Not in sample, make optional
	ResponseTime int    `json:"response_time_ms,omitempty"` // Not in sample, make optional
}

// Asset represents a discovered network asset (matches response_sample.json format exactly)
type Asset struct {
	Address     string              `json:"address"`
	Hostname    string              `json:"Hostname"`     // Capital H to match sample
	OS          string              `json:"Os"`           // Capital O to match sample  
	Type        string              `json:"Type"`         // Capital T to match sample
	Hardware    string              `json:"Hardware"`     // Capital H to match sample
	MacVendor   string              `json:"Mac_vendor"`   // Underscore to match sample
	Mac         string              `json:"Mac"`          // Capital M to match sample
	Screenshot  string              `json:"screenshot,omitempty"`
	Date        time.Time           `json:"Date"`         // Capital D to match sample
	Ports       []PortScanResult    `json:"Ports"`        // Capital P to match sample
	CredTest    []CredentialTest    `json:"credtest"`
}

// CredentialTest represents credential testing results
type CredentialTest struct {
	ServiceToTest string `json:"serviceToTest"`
	IsSuccess     bool   `json:"isSuccess"`
}

// AssetResponse represents the API response format
type AssetResponse struct {
	TotalAssets int     `json:"total_assets"`
	CurrentPage int     `json:"current_page"`
	PageSize    int     `json:"page_size"`
	TotalPages  int     `json:"total_pages"`
	Data        []Asset `json:"data"`
}

// ServiceDetectionResult contains detailed service information
type ServiceDetectionResult struct {
	ServiceName    string            `json:"service_name"`
	Version        string            `json:"version,omitempty"`
	Product        string            `json:"product,omitempty"`
	ExtraInfo      string            `json:"extra_info,omitempty"`
	Confidence     int               `json:"confidence"` // 0-100
	DetectionMethod string           `json:"detection_method"`
	RawBanner      string            `json:"raw_banner,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

// PortProber handles probing individual ports for service detection
type PortProber struct {
	protocols map[int][]Protocol // Port -> Protocols mapping
	timeout   time.Duration
}

// NewPortProber creates a new port prober with protocol definitions
func NewPortProber(protocols []Protocol, timeout time.Duration) *PortProber {
	prober := &PortProber{
		protocols: make(map[int][]Protocol),
		timeout:   timeout,
	}

	// Build port -> protocols mapping
	for _, protocol := range protocols {
		if protocol.Port > 0 {
			prober.protocols[protocol.Port] = append(prober.protocols[protocol.Port], protocol)
		}
	}

	return prober
}

// ProbePort performs service detection on a specific port
func (p *PortProber) ProbePort(host string, port int, transport string) (*ServiceDetectionResult, error) {
	// Get protocols for this port
	protocols, exists := p.protocols[port]
	if !exists {
		// Try generic detection for unknown ports
		return p.genericProbe(host, port, transport)
	}

	// Try each protocol for this port
	for _, protocol := range protocols {
		if protocol.Transport != transport && protocol.Transport != "both" {
			continue
		}

		result, err := p.probeWithProtocol(host, port, transport, protocol)
		if err == nil && result != nil {
			return result, nil
		}
	}

	// Fall back to generic probing
	return p.genericProbe(host, port, transport)
}

// probeWithProtocol tests a specific protocol against a port
func (p *PortProber) probeWithProtocol(host string, port int, transport string, protocol Protocol) (*ServiceDetectionResult, error) {
	address := fmt.Sprintf("%s:%d", host, port)
	
	conn, err := net.DialTimeout(transport, address, p.timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// Set read timeout
	conn.SetReadDeadline(time.Now().Add(p.timeout))

	var banner string
	
	// Try each probe for this protocol
	for _, probe := range protocol.Probes {
		// Send probe payload if provided
		if probe.Payload != "" {
			payload, err := hex.DecodeString(probe.Payload)
			if err != nil {
				continue
			}
			
			_, err = conn.Write(payload)
			if err != nil {
				continue
			}
		}

		// Read response
		buffer := make([]byte, 4096)
		n, err := conn.Read(buffer)
		if err != nil {
			continue
		}

		response := string(buffer[:n])
		banner = response

		// Check for matches
		confidence := p.checkMatches(response, probe.Matches, probe.SoftMatches)
		if confidence > 0 {
			result := &ServiceDetectionResult{
				ServiceName:     protocol.Name,
				RawBanner:       strings.TrimSpace(response),
				Confidence:      confidence,
				DetectionMethod: fmt.Sprintf("probe:%s", probe.Name),
				Metadata:        make(map[string]string),
			}

			// Extract version info using fingerprint rules
			p.extractVersionInfo(result, protocol.Fingerprint, response)
			
			return result, nil
		}
	}

	// If no probes worked but we got a banner, try fingerprint matching
	if banner != "" {
		confidence := p.checkFingerprint(banner, protocol.Fingerprint)
		if confidence > 0 {
			result := &ServiceDetectionResult{
				ServiceName:     protocol.Name,
				RawBanner:       strings.TrimSpace(banner),
				Confidence:      confidence,
				DetectionMethod: "banner_match",
				Metadata:        make(map[string]string),
			}

			p.extractVersionInfo(result, protocol.Fingerprint, banner)
			return result, nil
		}
	}

	return nil, fmt.Errorf("no match found for protocol %s", protocol.Name)
}

// genericProbe performs basic banner grabbing for unknown services
func (p *PortProber) genericProbe(host string, port int, transport string) (*ServiceDetectionResult, error) {
	address := fmt.Sprintf("%s:%d", host, port)
	
	conn, err := net.DialTimeout(transport, address, p.timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(p.timeout))

	// Try to read banner without sending anything first
	buffer := make([]byte, 1024)
	n, err := conn.Read(buffer)
	
	var banner string
	if err == nil && n > 0 {
		banner = strings.TrimSpace(string(buffer[:n]))
	} else {
		// Try sending HTTP GET request for web services
		if port == 80 || port == 8080 || port == 8000 {
			httpGet := "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
			conn.Write([]byte(httpGet))
			
			n, err := conn.Read(buffer)
			if err == nil && n > 0 {
				banner = strings.TrimSpace(string(buffer[:n]))
			}
		}
	}

	if banner != "" {
		return &ServiceDetectionResult{
			ServiceName:     "unknown",
			RawBanner:       banner,
			Confidence:      30, // Low confidence for generic detection
			DetectionMethod: "generic_banner",
			Metadata:        make(map[string]string),
		}, nil
	}

	return nil, fmt.Errorf("no banner received")
}

// checkMatches evaluates probe matches and returns confidence score
func (p *PortProber) checkMatches(response string, matches []string, softMatches []string) int {
	confidence := 0
	
	// Strong matches give high confidence
	for _, match := range matches {
		if strings.Contains(response, match) {
			confidence += 40
		}
	}
	
	// Soft matches give lower confidence
	for _, match := range softMatches {
		if strings.Contains(response, match) {
			confidence += 20
		}
	}
	
	// Cap confidence at 100
	if confidence > 100 {
		confidence = 100
	}
	
	return confidence
}

// checkFingerprint evaluates fingerprint rules
func (p *PortProber) checkFingerprint(response string, fingerprint FingerprintRule) int {
	confidence := 0
	
	for _, pattern := range fingerprint.BannerPatterns {
		if strings.Contains(response, pattern) {
			confidence += 30
		}
	}
	
	for _, code := range fingerprint.ResponseCodes {
		if strings.Contains(response, code) {
			confidence += 20
		}
	}
	
	if confidence > 100 {
		confidence = 100
	}
	
	return confidence
}

// extractVersionInfo extracts version information using regex
func (p *PortProber) extractVersionInfo(result *ServiceDetectionResult, fingerprint FingerprintRule, response string) {
	if fingerprint.VersionRegex == "" {
		return
	}
	
	regex, err := regexp.Compile(fingerprint.VersionRegex)
	if err != nil {
		return
	}
	
	matches := regex.FindStringSubmatch(response)
	if len(matches) > 1 {
		result.Version = matches[1]
		if len(matches) > 2 {
			result.Product = matches[2]
		}
	}
}
