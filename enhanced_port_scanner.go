package main

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// EnhancedPortScanner provides comprehensive and accurate port scanning
type EnhancedPortScanner struct {
	protocols       []Protocol
	maxConcurrency  int
	baseTimeout     time.Duration
	retryCount      int
	enableSYNScan   bool
	enableUDPScan   bool
	verboseMode     bool
}

// EnhancedScanOptions provides detailed configuration for thorough scanning
type EnhancedScanOptions struct {
	ScanAllPorts     bool          // Scan all 65535 ports
	ScanCommonPorts  bool          // Scan protocol-defined ports
	ScanTopPorts     int           // Scan top N ports (0 = disabled)
	CustomPorts      []int         // Additional custom ports
	MaxConcurrency   int           // Max concurrent connections (lower = more thorough)
	BaseTimeout      time.Duration // Base timeout per port
	RetryCount       int           // Number of retries for each port
	EnableSYNScan    bool          // Use SYN scanning for stealth
	EnableUDPScan    bool          // Include UDP scanning
	EnableBannerGrab bool          // Perform banner grabbing
	VerboseMode      bool          // Detailed output
	SlowAndThorough  bool          // Prioritize accuracy over speed
}

// EnhancedPortResult contains detailed port information
type EnhancedPortResult struct {
	Port            int                    `json:"port"`
	Protocol        string                 `json:"protocol"` // tcp/udp
	State           string                 `json:"state"`    // open/closed/filtered
	Service         string                 `json:"service"`
	Version         string                 `json:"version,omitempty"`
	Banner          string                 `json:"banner,omitempty"`
	ResponseTime    time.Duration          `json:"response_time"`
	DetectionMethod string                 `json:"detection_method"`
	Confidence      int                    `json:"confidence"` // 0-100
	ExtraInfo       map[string]interface{} `json:"extra_info,omitempty"`
	Attempts        int                    `json:"attempts"` // How many attempts were made
}

// NewEnhancedPortScanner creates a new enhanced port scanner
func NewEnhancedPortScanner(options EnhancedScanOptions) *EnhancedPortScanner {
	// Set defaults for high-speed scanning
	if options.MaxConcurrency == 0 {
		if options.SlowAndThorough {
			options.MaxConcurrency = 50 // Increased for speed
		} else {
			options.MaxConcurrency = 200 // Much higher for speed
		}
	}
	
	if options.BaseTimeout == 0 {
		if options.SlowAndThorough {
			options.BaseTimeout = 3 * time.Second // Fast even in thorough mode
		} else {
			options.BaseTimeout = 1500 * time.Millisecond // Very fast
		}
	}
	
	if options.RetryCount == 0 {
		if options.SlowAndThorough {
			options.RetryCount = 2 // Reduced from 3
		} else {
			options.RetryCount = 1
		}
	}

	return &EnhancedPortScanner{
		protocols:       DefaultProtocols,
		maxConcurrency:  options.MaxConcurrency,
		baseTimeout:     options.BaseTimeout,
		retryCount:      options.RetryCount,
		enableSYNScan:   options.EnableSYNScan,
		enableUDPScan:   options.EnableUDPScan,
		verboseMode:     options.VerboseMode,
	}
}

// ScanHostThoroughly performs comprehensive port scanning on a single host
func (e *EnhancedPortScanner) ScanHostThoroughly(host string, options EnhancedScanOptions) ([]EnhancedPortResult, error) {
	// Build comprehensive port list
	ports := e.buildPortList(options)
	
	if e.verboseMode {
		fmt.Printf("Starting enhanced port scan on %s\n", host)
		fmt.Printf("Scanning %d ports with %d max concurrent connections\n", len(ports), e.maxConcurrency)
		fmt.Printf("Base timeout: %v, Retries: %d\n", e.baseTimeout, e.retryCount)
	}

	var (
		results = make([]EnhancedPortResult, 0)
		mu      sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, e.maxConcurrency)
	)

	// Progress tracking
	completed := 0
	total := len(ports)
	if e.enableUDPScan {
		total *= 2 // TCP + UDP
	}

	// Progress reporting - less frequent for speed
	var progressTicker *time.Ticker
	if e.verboseMode {
		progressTicker = time.NewTicker(15 * time.Second) // Reduced frequency
		defer progressTicker.Stop()

		go func() {
			for range progressTicker.C {
				mu.Lock()
				current := completed
				openPorts := 0
				for _, result := range results {
					if result.State == "open" {
						openPorts++
					}
				}
				mu.Unlock()
				if current > 0 {
					fmt.Printf("Enhanced scan progress: %d/%d (%.1f%%) - Found %d open ports\n", 
						current, total, float64(current)/float64(total)*100, openPorts)
				}
			}
		}()
	}

	// TCP Scanning
	for _, port := range ports {
		wg.Add(1)
		sem <- struct{}{}

		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()

			result := e.scanPortThoroughly(host, p, "tcp", options)
			if result != nil {
				mu.Lock()
				results = append(results, *result)
				// Removed verbose output for speed
				mu.Unlock()
			}

			mu.Lock()
			completed++
			mu.Unlock()
		}(port)
	}

	// UDP Scanning if enabled
	if e.enableUDPScan {
		udpPorts := e.getUDPPorts()
		for _, port := range udpPorts {
			wg.Add(1)
			sem <- struct{}{}

			go func(p int) {
				defer wg.Done()
				defer func() { <-sem }()

				result := e.scanPortThoroughly(host, p, "udp", options)
				if result != nil {
					mu.Lock()
					results = append(results, *result)
					// Removed verbose output for speed
					mu.Unlock()
				}

				mu.Lock()
				completed++
				mu.Unlock()
			}(port)
		}
	}

	wg.Wait()
	if progressTicker != nil {
		progressTicker.Stop()
	}

	// Sort results by port number
	sort.Slice(results, func(i, j int) bool {
		if results[i].Port == results[j].Port {
			return results[i].Protocol < results[j].Protocol
		}
		return results[i].Port < results[j].Port
	})

	openPorts := 0
	for _, result := range results {
		if result.State == "open" {
			openPorts++
		}
	}

	if e.verboseMode {
		fmt.Printf("Enhanced scan completed: %d open ports found out of %d total ports scanned\n", 
			openPorts, len(results))
	}

	return results, nil
}

// scanPortThoroughly performs comprehensive scanning of a single port
func (e *EnhancedPortScanner) scanPortThoroughly(host string, port int, protocol string, options EnhancedScanOptions) *EnhancedPortResult {
	result := &EnhancedPortResult{
		Port:         port,
		Protocol:     protocol,
		State:        "closed",
		Service:      "unknown",
		ExtraInfo:    make(map[string]interface{}),
		Attempts:     0,
	}

	// Multiple connection attempts with increasing timeouts
	var lastErr error
	connected := false
	
	for attempt := 1; attempt <= e.retryCount; attempt++ {
		result.Attempts = attempt
		
		// Progressive timeout increase - reduced increment
		timeout := e.baseTimeout + (time.Duration(attempt-1) * 1 * time.Second)
		
		start := time.Now()
		conn, err := net.DialTimeout(protocol, fmt.Sprintf("%s:%d", host, port), timeout)
		result.ResponseTime = time.Since(start)
		
		if err == nil {
			connected = true
			conn.Close()
			result.State = "open"
			break
		}
		
		lastErr = err
		
		// Shorter delay between attempts for speed
		if attempt < e.retryCount {
			time.Sleep(200 * time.Millisecond) // Reduced from 500ms
		}
	}

	// If not connected after retries, check if it's filtered vs closed
	if !connected {
		if e.isPortFiltered(lastErr) {
			result.State = "filtered"
		} else {
			result.State = "closed"
		}
		return result // Don't continue with closed/filtered ports
	}

	// Port is open - perform service detection
	e.performServiceDetection(host, port, protocol, result, options)

	return result
}

// performServiceDetection performs comprehensive service detection
func (e *EnhancedPortScanner) performServiceDetection(host string, port int, protocol string, result *EnhancedPortResult, options EnhancedScanOptions) {
	if !options.EnableBannerGrab {
		// Just guess the service from protocol definitions
		result.Service = e.guessServiceFromProtocols(port, protocol)
		result.DetectionMethod = "protocol_guess"
		result.Confidence = 30
		return
	}

	// Find matching protocols for this port
	var matchingProtocols []Protocol
	for _, p := range e.protocols {
		if p.Port == port && (p.Transport == protocol || p.Transport == "both") {
			matchingProtocols = append(matchingProtocols, p)
		}
	}

	// Try each protocol's probes
	bestMatch := ServiceDetectionResult{
		Confidence: 0,
	}

	for _, proto := range matchingProtocols {
		if len(proto.Probes) > 0 {
			detection := e.probeServiceWithProtocol(host, port, protocol, proto)
			if detection.Confidence > bestMatch.Confidence {
				bestMatch = *detection
			}
		}
	}

	// Try generic banner grabbing if no specific probes worked
	if bestMatch.Confidence < 50 {
		genericResult := e.performGenericBannerGrab(host, port, protocol)
		if genericResult.Confidence > bestMatch.Confidence {
			bestMatch = *genericResult
		}
	}

	// Update result with best detection
	if bestMatch.ServiceName != "" {
		result.Service = bestMatch.ServiceName
		result.Version = bestMatch.Version
		result.Banner = bestMatch.RawBanner
		result.DetectionMethod = bestMatch.DetectionMethod
		result.Confidence = bestMatch.Confidence
		
		if bestMatch.Metadata != nil {
			for k, v := range bestMatch.Metadata {
				result.ExtraInfo[k] = v
			}
		}
	} else {
		// Fallback to protocol guess
		result.Service = e.guessServiceFromProtocols(port, protocol)
		result.DetectionMethod = "protocol_fallback"
		result.Confidence = 20
	}
}

// probeServiceWithProtocol tests specific protocol probes
func (e *EnhancedPortScanner) probeServiceWithProtocol(host string, port int, transport string, protocol Protocol) *ServiceDetectionResult {
	for _, probe := range protocol.Probes {
		// Extended timeout for banner grabbing
		timeout := e.baseTimeout + 5*time.Second
		
		conn, err := net.DialTimeout(transport, fmt.Sprintf("%s:%d", host, port), timeout)
		if err != nil {
			continue
		}
		defer conn.Close()

		conn.SetReadDeadline(time.Now().Add(timeout))
		conn.SetWriteDeadline(time.Now().Add(timeout))

		// Send probe if payload exists
		if probe.Payload != "" {
			payload, err := e.decodeHexPayload(probe.Payload)
			if err != nil {
				continue
			}
			
			_, err = conn.Write(payload)
			if err != nil {
				continue
			}
		}

		// Read response with larger buffer
		buffer := make([]byte, 8192)
		n, err := conn.Read(buffer)
		if err != nil && n == 0 {
			continue
		}

		response := string(buffer[:n])
		
		// Check matches
		confidence := 0
		for _, match := range probe.Matches {
			if strings.Contains(response, match) {
				confidence += 40
			}
		}
		
		for _, softMatch := range probe.SoftMatches {
			if strings.Contains(response, softMatch) {
				confidence += 20
			}
		}

		if confidence > 0 {
			result := &ServiceDetectionResult{
				ServiceName:     protocol.Name,
				RawBanner:       strings.TrimSpace(response),
				Confidence:      confidence,
				DetectionMethod: fmt.Sprintf("probe:%s", probe.Name),
				Metadata:        make(map[string]string),
			}

			// Extract version info
			e.extractVersionFromBanner(result, protocol.Fingerprint, response)
			
			return result
		}
	}

	return &ServiceDetectionResult{Confidence: 0}
}

// performGenericBannerGrab performs generic banner grabbing
func (e *EnhancedPortScanner) performGenericBannerGrab(host string, port int, protocol string) *ServiceDetectionResult {
	timeout := e.baseTimeout + 3*time.Second
	
	conn, err := net.DialTimeout(protocol, fmt.Sprintf("%s:%d", host, port), timeout)
	if err != nil {
		return &ServiceDetectionResult{Confidence: 0}
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(timeout))
	
	// Try to read banner without sending anything first
	buffer := make([]byte, 4096)
	n, err := conn.Read(buffer)
	
	var banner string
	if err == nil && n > 0 {
		banner = strings.TrimSpace(string(buffer[:n]))
	} else {
		// Try common probes for different services
		probes := e.getGenericProbes(port)
		for _, probe := range probes {
			conn.Write([]byte(probe))
			n, err := conn.Read(buffer)
			if err == nil && n > 0 {
				banner = strings.TrimSpace(string(buffer[:n]))
				break
			}
		}
	}

	if banner != "" {
		// Clean banner
		banner = strings.ReplaceAll(banner, "\r", "")
		banner = strings.ReplaceAll(banner, "\n", " ")
		if len(banner) > 200 {
			banner = banner[:200] + "..."
		}

		return &ServiceDetectionResult{
			ServiceName:     e.guessServiceFromProtocols(port, protocol),
			RawBanner:       banner,
			Confidence:      40,
			DetectionMethod: "generic_banner",
			Metadata:        make(map[string]string),
		}
	}

	return &ServiceDetectionResult{Confidence: 0}
}

// Helper functions
func (e *EnhancedPortScanner) buildPortList(options EnhancedScanOptions) []int {
	portSet := make(map[int]bool)

	if options.ScanAllPorts {
		// Scan all ports 1-65535 (very slow but comprehensive)
		for port := 1; port <= 65535; port++ {
			portSet[port] = true
		}
	} else if options.ScanCommonPorts {
		// Scan all protocol-defined ports
		for _, protocol := range e.protocols {
			if protocol.Port > 0 && protocol.Port <= 65535 {
				portSet[protocol.Port] = true
			}
		}
	}

	if options.ScanTopPorts > 0 {
		// Add top N most common ports
		topPorts := e.getTopPorts(options.ScanTopPorts)
		for _, port := range topPorts {
			portSet[port] = true
		}
	}

	// Add custom ports
	for _, port := range options.CustomPorts {
		if port > 0 && port <= 65535 {
			portSet[port] = true
		}
	}

	// Convert to sorted slice
	var ports []int
	for port := range portSet {
		ports = append(ports, port)
	}
	sort.Ints(ports)

	return ports
}

func (e *EnhancedPortScanner) getUDPPorts() []int {
	var udpPorts []int
	for _, protocol := range e.protocols {
		if (protocol.Transport == "udp" || protocol.Transport == "both") && protocol.Port > 0 {
			udpPorts = append(udpPorts, protocol.Port)
		}
	}
	sort.Ints(udpPorts)
	return udpPorts
}

func (e *EnhancedPortScanner) guessServiceFromProtocols(port int, transport string) string {
	for _, protocol := range e.protocols {
		if protocol.Port == port && (protocol.Transport == transport || protocol.Transport == "both") {
			return protocol.Name
		}
	}
	return "unknown"
}

func (e *EnhancedPortScanner) isPortFiltered(err error) bool {
	if err == nil {
		return false
	}
	
	errStr := err.Error()
	// Check for timeout or connection refused vs other errors
	return strings.Contains(errStr, "timeout") || strings.Contains(errStr, "no route")
}

func (e *EnhancedPortScanner) decodeHexPayload(hexPayload string) ([]byte, error) {
	// Simple hex decoder - you might want to use encoding/hex for production
	payload := make([]byte, len(hexPayload)/2)
	for i := 0; i < len(payload); i++ {
		var b byte
		fmt.Sscanf(hexPayload[i*2:i*2+2], "%02x", &b)
		payload[i] = b
	}
	return payload, nil
}

func (e *EnhancedPortScanner) getGenericProbes(port int) []string {
	switch port {
	case 80, 8080, 8000, 8888:
		return []string{"GET / HTTP/1.1\r\nHost: test\r\n\r\n"}
	case 443, 8443:
		return []string{} // HTTPS needs SSL handshake
	case 21:
		return []string{} // FTP sends banner automatically
	case 22:
		return []string{} // SSH sends banner automatically
	case 25:
		return []string{"EHLO test\r\n"}
	case 110:
		return []string{"USER test\r\n"}
	case 143:
		return []string{"A001 CAPABILITY\r\n"}
	default:
		return []string{"\r\n", "\n", "GET / HTTP/1.1\r\n\r\n"}
	}
}

func (e *EnhancedPortScanner) getTopPorts(n int) []int {
	// Most common ports in order of frequency
	topPorts := []int{
		80, 23, 443, 21, 22, 25, 53, 110, 111, 995, 993, 143, 993, 995, 587, 465, 135, 139, 445,
		1433, 3306, 5432, 1521, 3389, 5900, 5901, 6379, 27017, 11211, 6667, 6697, 8080, 8443,
		8000, 8888, 9000, 3000, 5000, 9100, 631, 515, 2049, 873, 1194, 1701, 500, 4500, 161,
		162, 123, 67, 68, 69, 514, 513, 512, 1812, 1813, 389, 636, 88, 464, 749, 1900, 5353,
		554, 8008, 7000, 5683, 1883, 8883, 502, 47808, 102, 44818, 20000, 102, 9600, 4840,
		// Add more common ports...
	}

	if n > len(topPorts) {
		n = len(topPorts)
	}

	return topPorts[:n]
}

func (e *EnhancedPortScanner) extractVersionFromBanner(result *ServiceDetectionResult, fingerprint FingerprintRule, response string) {
	// Implementation similar to the original but with more detailed extraction
	// This is a simplified version
	if fingerprint.VersionRegex != "" {
		// Use regex to extract version info
		// Implementation would go here
	}
}
