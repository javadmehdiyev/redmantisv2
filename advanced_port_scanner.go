package main

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// AdvancedPortScanner performs comprehensive port scanning with service detection
type AdvancedPortScanner struct {
	prober          *PortProber
	maxConcurrent   int
	timeout         time.Duration
	commonPorts     []int
	fullPorts       []int
	protocols       []Protocol
}

// ScanMode defines different scanning modes
type ScanMode int

const (
	ScanModeCommon ScanMode = iota // Scan only common ports
	ScanModeFull                   // Scan all known protocol ports
	ScanModeTop1000                // Scan top 1000 ports
	ScanModeCustom                 // Scan custom port list
)

// ScanOptions configures the scanning behavior
type ScanOptions struct {
	Mode            ScanMode
	CustomPorts     []int
	MaxConcurrent   int
	Timeout         time.Duration
	EnableUDP       bool
	ServiceDetection bool
	BannerGrabbing  bool
}

// NewAdvancedPortScanner creates a new advanced port scanner
func NewAdvancedPortScanner(options ScanOptions) *AdvancedPortScanner {
	if options.MaxConcurrent == 0 {
		options.MaxConcurrent = 100
	}
	if options.Timeout == 0 {
		options.Timeout = 2 * time.Second
	}

	scanner := &AdvancedPortScanner{
		prober:        NewPortProber(DefaultProtocols, options.Timeout),
		maxConcurrent: options.MaxConcurrent,
		timeout:       options.Timeout,
		protocols:     DefaultProtocols,
	}

	// Build port lists based on scan mode
	scanner.buildPortLists(options)

	return scanner
}

// buildPortLists creates port lists based on scan mode and protocols
func (s *AdvancedPortScanner) buildPortLists(options ScanOptions) {
	portSet := make(map[int]bool)
	
	// Extract common ports from protocols based on categories
	commonCategories := []string{
		"web", "remote-access", "file-transfer", "database", 
		"email", "network", "authentication", "directory",
	}
	
	var commonPortsList []int
	
	// Build common ports list from protocols
	for _, protocol := range s.protocols {
		if protocol.Port > 0 && protocol.Port <= 65535 {
			// Add to common ports if it's in a common category
			for _, category := range commonCategories {
				if protocol.Category == category {
					commonPortsList = append(commonPortsList, protocol.Port)
					break
				}
			}
		}
	}

	switch options.Mode {
	case ScanModeCommon:
		for _, port := range commonPortsList {
			portSet[port] = true
		}

	case ScanModeFull:
		// Add all protocol ports
		for _, protocol := range s.protocols {
			if protocol.Port > 0 && protocol.Port <= 65535 {
				portSet[protocol.Port] = true
			}
		}

	case ScanModeTop1000:
		// Add all protocol ports (we have 140+ protocols, this gives us comprehensive coverage)
		for _, protocol := range s.protocols {
			if protocol.Port > 0 && protocol.Port <= 65535 {
				portSet[protocol.Port] = true
			}
		}

	case ScanModeCustom:
		for _, port := range options.CustomPorts {
			if port > 0 && port <= 65535 {
				portSet[port] = true
			}
		}
	}

	// Convert to sorted slice
	for port := range portSet {
		s.fullPorts = append(s.fullPorts, port)
	}
	sort.Ints(s.fullPorts)

	// Common ports is a subset for quick scanning
	s.commonPorts = commonPortsList
	
	// Remove duplicates from common ports
	commonSet := make(map[int]bool)
	var uniqueCommonPorts []int
	for _, port := range commonPortsList {
		if !commonSet[port] {
			commonSet[port] = true
			uniqueCommonPorts = append(uniqueCommonPorts, port)
		}
	}
	sort.Ints(uniqueCommonPorts)
	s.commonPorts = uniqueCommonPorts
}

// ScanHost performs comprehensive port scanning on a single host
func (s *AdvancedPortScanner) ScanHost(host string, options ScanOptions) ([]PortScanResult, error) {
	var ports []int
	
	switch options.Mode {
	case ScanModeCommon:
		ports = s.commonPorts
	default:
		ports = s.fullPorts
	}

	if len(ports) == 0 {
		return nil, fmt.Errorf("no ports to scan")
	}

	fmt.Printf("Starting advanced port scan on %s (%d ports)\n", host, len(ports))

	var (
		results = make([]PortScanResult, 0)
		mu      sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, s.maxConcurrent)
	)

	// Progress tracking
	completed := 0
	total := len(ports)
	if options.EnableUDP {
		total *= 2 // TCP + UDP
	}

	progressTicker := time.NewTicker(5 * time.Second)
	defer progressTicker.Stop()

	go func() {
		for range progressTicker.C {
			mu.Lock()
			current := completed
			mu.Unlock()
			if current > 0 {
				fmt.Printf("Port scan progress: %d/%d (%.1f%%)\n", 
					current, total, float64(current)/float64(total)*100)
			}
		}
	}()

	// Scan TCP ports
	for _, port := range ports {
		wg.Add(1)
		sem <- struct{}{}

		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()

			result := s.scanSinglePort(host, p, "tcp", options)
			if result != nil {
				mu.Lock()
				results = append(results, *result)
				mu.Unlock()
			}

			mu.Lock()
			completed++
			mu.Unlock()
		}(port)
	}

	// Scan UDP ports if enabled
	if options.EnableUDP {
		udpPorts := s.getUDPPorts()
		for _, port := range udpPorts {
			wg.Add(1)
			sem <- struct{}{}

			go func(p int) {
				defer wg.Done()
				defer func() { <-sem }()

				result := s.scanSinglePort(host, p, "udp", options)
				if result != nil {
					mu.Lock()
					results = append(results, *result)
					mu.Unlock()
				}

				mu.Lock()
				completed++
				mu.Unlock()
			}(port)
		}
	}

	wg.Wait()
	progressTicker.Stop()

	// Sort results by port number
	sort.Slice(results, func(i, j int) bool {
		return results[i].Number < results[j].Number
	})

	openPorts := 0
	for _, result := range results {
		if result.State == "open" {
			openPorts++
		}
	}

	fmt.Printf("Port scan completed: %d open ports found out of %d scanned\n", openPorts, len(results))

	return results, nil
}

// scanSinglePort scans a single port with service detection
func (s *AdvancedPortScanner) scanSinglePort(host string, port int, transport string, options ScanOptions) *PortScanResult {
	start := time.Now()
	address := fmt.Sprintf("%s:%d", host, port)

	// Basic connectivity test
	conn, err := net.DialTimeout(transport, address, s.timeout)
	if err != nil {
		// Port is closed or filtered
		return nil
	}
	conn.Close()

	responseTime := int(time.Since(start).Milliseconds())

	result := &PortScanResult{
		Number:       port,
		Service:      "unknown",
		State:        "open",
		Transport:    transport,
		ResponseTime: responseTime,
	}

	// Perform service detection if enabled
	if options.ServiceDetection || options.BannerGrabbing {
		serviceResult, err := s.prober.ProbePort(host, port, transport)
		if err == nil && serviceResult != nil {
			result.Service = serviceResult.ServiceName
			if serviceResult.Version != "" {
				result.Banner = fmt.Sprintf("%s %s", serviceResult.Product, serviceResult.Version)
			} else if serviceResult.RawBanner != "" {
				// Clean and truncate banner
				banner := strings.ReplaceAll(serviceResult.RawBanner, "\r", "")
				banner = strings.ReplaceAll(banner, "\n", " ")
				if len(banner) > 100 {
					banner = banner[:100] + "..."
				}
				result.Banner = banner
			}
		}
	}

	// If service is still unknown, try to guess based on common port assignments
	if result.Service == "unknown" {
		result.Service = s.guessServiceByPort(port, transport)
	}

	return result
}

// getUDPPorts returns ports that should be scanned via UDP from protocol definitions
func (s *AdvancedPortScanner) getUDPPorts() []int {
	portSet := make(map[int]bool)
	
	// Get all UDP ports from protocol definitions
	for _, protocol := range s.protocols {
		if (protocol.Transport == "udp" || protocol.Transport == "both") && protocol.Port > 0 {
			portSet[protocol.Port] = true
		}
	}

	// Convert to sorted slice
	var udpPorts []int
	for port := range portSet {
		udpPorts = append(udpPorts, port)
	}

	sort.Ints(udpPorts)
	return udpPorts
}

// guessServiceByPort provides fallback service identification using protocol definitions
func (s *AdvancedPortScanner) guessServiceByPort(port int, transport string) string {
	// Look up the service from our protocol definitions
	for _, protocol := range s.protocols {
		if protocol.Port == port && (protocol.Transport == transport || protocol.Transport == "both") {
			return protocol.Name
		}
	}

	// If not found, try without transport restriction
	for _, protocol := range s.protocols {
		if protocol.Port == port {
			return protocol.Name
		}
	}

	return "unknown"
}

// ScanMultipleHosts scans multiple hosts efficiently
func (s *AdvancedPortScanner) ScanMultipleHosts(hosts []HostStatus, options ScanOptions) map[string][]PortScanResult {
	results := make(map[string][]PortScanResult)
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Limit concurrent host scanning
	hostSem := make(chan struct{}, 5) // Max 5 hosts simultaneously

	fmt.Printf("Starting port scan on %d hosts\n", len(hosts))

	for _, host := range hosts {
		if !host.IsAlive {
			continue
		}

		wg.Add(1)
		hostSem <- struct{}{}

		go func(h HostStatus) {
			defer wg.Done()
			defer func() { <-hostSem }()

			fmt.Printf("Scanning ports on %s...\n", h.IPAddress)
			
			hostResults, err := s.ScanHost(h.IPAddress, options)
			if err != nil {
				fmt.Printf("Error scanning %s: %v\n", h.IPAddress, err)
				return
			}

			mu.Lock()
			results[h.IPAddress] = hostResults
			mu.Unlock()

			openCount := 0
			for _, result := range hostResults {
				if result.State == "open" {
					openCount++
				}
			}
			fmt.Printf("Completed scanning %s: %d open ports\n", h.IPAddress, openCount)
		}(host)
	}

	wg.Wait()
	fmt.Printf("Port scanning completed for all hosts\n")

	return results
}

// ExportResults exports scan results to JSON
func (s *AdvancedPortScanner) ExportResults(results map[string][]PortScanResult, filename string) error {
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return err
	}

	return writeFile(filename, data)
}

// Helper function to write file (you might want to implement this)
func writeFile(filename string, data []byte) error {
	// Implementation depends on your file writing preferences
	// This is a placeholder
	fmt.Printf("Would write %d bytes to %s\n", len(data), filename)
	return nil
}
