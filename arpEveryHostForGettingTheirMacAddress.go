package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// HostStatus represents a host with its IP address, MAC address, and alive status
type HostStatus struct {
	IPAddress  string
	MACAddress string
	IsAlive    bool
}

// ArpScanResults holds the results of an ARP scan
type ArpScanResults struct {
	Hosts    []HostStatus
	Duration time.Duration
}

// performARPScan sends ARP requests to all hosts in the given network
// and collects responses to determine which hosts are alive
func performARPScan(hosts []Host, iface NetworkInfo, timeout time.Duration) (ArpScanResults, error) {
	start := time.Now()

	// Open the device for capturing
	handle, err := pcap.OpenLive(iface.InterfaceName, 65536, true, timeout)
	if err != nil {
		return ArpScanResults{}, fmt.Errorf("failed to open device %s: %w", iface.InterfaceName, err)
	}
	defer handle.Close()

	// Set BPF filter to only capture ARP packets
	err = handle.SetBPFFilter("arp")
	if err != nil {
		return ArpScanResults{}, fmt.Errorf("failed to set BPF filter: %w", err)
	}

	// Get the interface hardware address (MAC)
	ifaceObj, err := net.InterfaceByName(iface.InterfaceName)
	if err != nil {
		return ArpScanResults{}, fmt.Errorf("failed to get interface %s: %w", iface.InterfaceName, err)
	}
	srcMAC := ifaceObj.HardwareAddr

	// Parse the source IP address
	srcIP := net.ParseIP(iface.IPAddress).To4()
	if srcIP == nil {
		return ArpScanResults{}, fmt.Errorf("failed to parse source IP %s", iface.IPAddress)
	}

	// Create a map to store results
	var (
		results = make(map[string]HostStatus)
		mu      sync.Mutex
		wg      sync.WaitGroup
	)

	// Start the packet capture goroutine
	stopChan := make(chan struct{})
	packetsChan := make(chan gopacket.Packet, 100)

	go func() {
		defer close(packetsChan)
		packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
		for {
			select {
			case <-stopChan:
				return
			default:
				packet, err := packetSource.NextPacket()
				if err != nil {
					continue
				}
				packetsChan <- packet
			}
		}
	}()

	// Process captured packets
	go func() {
		for packet := range packetsChan {
			arpLayer := packet.Layer(layers.LayerTypeARP)
			if arpLayer == nil {
				continue
			}

			arp := arpLayer.(*layers.ARP)

			// We're only interested in ARP replies
			if arp.Operation != layers.ARPReply {
				continue
			}

			// Extract the sender's IP and MAC addresses
			ip := net.IP(arp.SourceProtAddress).String()
			mac := net.HardwareAddr(arp.SourceHwAddress).String()

			mu.Lock()
			results[ip] = HostStatus{
				IPAddress:  ip,
				MACAddress: mac,
				IsAlive:    true,
			}
			mu.Unlock()
		}
	}()

	// Pre-populate the results map with all hosts as "dead"
	for _, host := range hosts {
		results[host.IPAddress] = HostStatus{
			IPAddress:  host.IPAddress,
			MACAddress: "unknown",
			IsAlive:    false,
		}
	}

	// Function to send an ARP packet to a host
	sendARPRequest := func(hostIP string) error {
		dstIP := net.ParseIP(hostIP).To4()
		if dstIP == nil {
			return fmt.Errorf("failed to parse destination IP %s", hostIP)
		}

		// Create the ARP packet
		eth := layers.Ethernet{
			SrcMAC:       srcMAC,
			DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, // Broadcast
			EthernetType: layers.EthernetTypeARP,
		}

		arp := layers.ARP{
			AddrType:          layers.LinkTypeEthernet,
			Protocol:          layers.EthernetTypeIPv4,
			HwAddressSize:     6,
			ProtAddressSize:   4,
			Operation:         layers.ARPRequest,
			SourceHwAddress:   []byte(srcMAC),
			SourceProtAddress: []byte(srcIP),
			DstHwAddress:      []byte{0, 0, 0, 0, 0, 0}, // Unknown
			DstProtAddress:    []byte(dstIP),
		}

		// Serialize the packet
		buffer := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{
			FixLengths:       true,
			ComputeChecksums: true,
		}

		err := gopacket.SerializeLayers(buffer, opts, &eth, &arp)
		if err != nil {
			return fmt.Errorf("failed to serialize ARP packet: %w", err)
		}

		// Send the packet
		return handle.WritePacketData(buffer.Bytes())
	}

	// Send ARP requests to all hosts with retries
	fmt.Println("Sending ARP requests to all hosts...")

	// Define retry parameters
	maxRetries := 3
	batchSize := 25 // Send requests in batches to avoid flooding the network

	// Use increasing delays for more thorough scanning
	initialDelay := 800 * time.Millisecond
	retryDelays := []time.Duration{
		2 * time.Second, // First retry: longer delay
		3 * time.Second, // Second retry: even longer
		5 * time.Second, // Third retry: longest delay
	}

	// Keep track of alive hosts count after each scan for reporting
	var aliveCountHistory []int

	// Function to count alive hosts
	countAliveHosts := func() int {
		mu.Lock()
		defer mu.Unlock()
		count := 0
		for _, status := range results {
			if status.IsAlive {
				count++
			}
		}
		return count
	}

	// First scan: send ARP requests to all hosts
	for i := 0; i < len(hosts); i += batchSize {
		end := i + batchSize
		if end > len(hosts) {
			end = len(hosts)
		}

		for j := i; j < end; j++ {
			wg.Add(1)
			go func(host Host) {
				defer wg.Done()

				err := sendARPRequest(host.IPAddress)
				if err != nil {
					fmt.Printf("Warning: Failed to send ARP packet to %s: %v\n", host.IPAddress, err)
				}
			}(hosts[j])
		}

		// Wait for the current batch to complete
		wg.Wait()

		// Give some time for replies to be received
		time.Sleep(initialDelay)
	}

	// Wait a bit to collect responses - increase this for the initial scan
	time.Sleep(4 * time.Second)

	// Record how many hosts responded to the initial scan
	initialAliveCount := countAliveHosts()
	aliveCountHistory = append(aliveCountHistory, initialAliveCount)
	fmt.Printf("Initial scan: Found %d hosts\n", initialAliveCount)

	// Retry for hosts that didn't respond
	for retry := 1; retry <= maxRetries; retry++ {
		// Get the list of hosts that didn't respond yet
		var nonRespondingHosts []Host
		mu.Lock()
		for _, host := range hosts {
			if status, exists := results[host.IPAddress]; exists && !status.IsAlive {
				nonRespondingHosts = append(nonRespondingHosts, host)
			}
		}
		mu.Unlock()

		// If all hosts have responded, no need for more retries
		if len(nonRespondingHosts) == 0 {
			fmt.Println("All hosts have responded, no need for retries.")
			break
		}

		// Calculate percentage of hosts that responded
		respondingPercent := float64(len(hosts)-len(nonRespondingHosts)) / float64(len(hosts)) * 100

		fmt.Printf("Retry #%d: %.1f%% of hosts have responded. Sending ARP requests to %d non-responding hosts...\n",
			retry, respondingPercent, len(nonRespondingHosts))

		// Get current retry delay (use the corresponding index, or the last one if out of bounds)
		currentRetryDelay := retryDelays[0]
		if retry-1 < len(retryDelays) {
			currentRetryDelay = retryDelays[retry-1]
		} else if len(retryDelays) > 0 {
			currentRetryDelay = retryDelays[len(retryDelays)-1]
		}

		fmt.Printf("Using timeout of %.1f seconds for retry #%d\n", currentRetryDelay.Seconds(), retry)

		// Send ARP requests to non-responding hosts
		for i := 0; i < len(nonRespondingHosts); i += batchSize {
			end := i + batchSize
			if end > len(nonRespondingHosts) {
				end = len(nonRespondingHosts)
			}

			for j := i; j < end; j++ {
				wg.Add(1)
				go func(host Host) {
					defer wg.Done()

					// Send multiple packets for each retry to increase chances of response
					// Increase the number of packets sent with each retry
					packetCount := retry + 1
					for p := 0; p < packetCount; p++ {
						_ = sendARPRequest(host.IPAddress)
						time.Sleep(50 * time.Millisecond)
					}
				}(nonRespondingHosts[j])
			}

			// Wait for the current batch to complete
			wg.Wait()

			// Give some time for replies to be received, increasing with each retry
			time.Sleep(currentRetryDelay)
		}

		// Wait longer after each retry to collect responses - progressively increase
		waitTime := time.Duration(retry*2+1) * time.Second
		fmt.Printf("Waiting %.1f seconds for responses...\n", waitTime.Seconds())
		time.Sleep(waitTime)

		// Record how many hosts responded after this retry
		currentAliveCount := countAliveHosts()
		newHostsDiscovered := currentAliveCount - aliveCountHistory[len(aliveCountHistory)-1]
		aliveCountHistory = append(aliveCountHistory, currentAliveCount)

		fmt.Printf("Retry #%d: Found %d new hosts (total: %d)\n",
			retry, newHostsDiscovered, currentAliveCount)
	}

	// Give additional time for any remaining replies
	time.Sleep(timeout + 2*time.Second)

	// Print summary of discoveries
	fmt.Println("\nScan Summary:")
	fmt.Printf("Initial scan: %d hosts\n", aliveCountHistory[0])
	for i := 1; i < len(aliveCountHistory); i++ {
		fmt.Printf("Retry #%d: +%d hosts (total: %d)\n",
			i, aliveCountHistory[i]-aliveCountHistory[i-1], aliveCountHistory[i])
	}

	// Stop the packet capture
	close(stopChan)

	// Convert results map to slice
	var hostStatuses []HostStatus
	for _, status := range results {
		hostStatuses = append(hostStatuses, status)
	}

	return ArpScanResults{
		Hosts:    hostStatuses,
		Duration: time.Since(start),
	}, nil
}

// ScanHosts performs a multi-technique scan of all hosts in the provided network
func ScanHosts() {
	// Get all network interfaces
	interfaces, err := GetNetworkInterfaces()
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}

	// Get the primary network interface
	primary := GetPrimaryNetworkInterface(interfaces)
	fmt.Printf("Using network interface: %s (%s)\n", primary.InterfaceName, primary.IPAddress)

	// Get all hosts in the primary network
	hosts, err := GetAllHostsInNetwork(primary.NetworkCIDR)
	if err != nil {
		fmt.Printf("Error getting hosts: %v\n", err)
		return
	}

	fmt.Printf("Scanning %d hosts on network %s...\n", len(hosts), primary.NetworkCIDR)
	fmt.Println("Starting comprehensive multi-technique scanning for better host discovery...")

	// Step 0: Passive discovery phase - listen for traffic before active scanning
	fmt.Println("\n=== Phase 0: Passive Network Discovery ===")
	
	// Start mDNS discovery in parallel with passive discovery for efficiency
	fmt.Println("Starting mDNS discovery in parallel...")
	var mdnsResults *DiscoveryResult
	var mdnsWg sync.WaitGroup
	
	mdnsWg.Add(1)
	go func() {
		defer mdnsWg.Done()
		mdnsResults = performMDNSDiscovery()
	}()
	
	passiveResults, err := performPassiveDiscovery(primary, 8*time.Second)
	if err != nil {
		fmt.Printf("Error during passive discovery: %v - continuing with active scanning\n", err)
		// Continue with just active scanning
	}
	
	// Wait for mDNS to complete
	mdnsWg.Wait()

	passiveHostCount := len(passiveResults.Hosts)
	fmt.Printf("Passive discovery found %d hosts\n", passiveHostCount)

	// Step 1: Perform the ARP scan with increased timeout and retries
	fmt.Println("\n=== Phase 1: ARP Scanning ===")
	arpResults, err := performARPScan(hosts, primary, 5*time.Second)
	if err != nil {
		fmt.Printf("Error during ARP scan: %v\n", err)
		return
	}

	// Count alive hosts from ARP scan
	arpAliveCount := 0
	for _, host := range arpResults.Hosts {
		if host.IsAlive {
			arpAliveCount++
		}
	}

	fmt.Printf("\nARP scan found %d alive hosts\n", arpAliveCount)

	// Step 2: Perform ICMP ping scan for hosts that didn't respond to ARP
	fmt.Println("\n=== Phase 2: ICMP Ping Scanning ===")
	pingResults, err := performPingScan(hosts)
	if err != nil {
		fmt.Printf("Error during ICMP scan: %v - continuing with ARP results only\n", err)
		// Continue with just the ARP results
	}

	// Step 3: Merge results from both scanning techniques
	mergedHosts := MergeARPAndPingResults(arpResults, pingResults)

	// Step 4: TCP scan for remaining hosts
	fmt.Println("\n=== Phase 3: TCP Port Scanning ===")
	tcpScannedHosts := OptionalTCPScan(mergedHosts)

	// Step 5: SYN scan as a final attempt for remaining hosts
	fmt.Println("\n=== Phase 4: SYN Scanning (Advanced) ===")
	activeScannedHosts, err := performSYNScan(tcpScannedHosts, primary)
	if err != nil {
		fmt.Printf("Error during SYN scan: %v - continuing with previous results\n", err)
		activeScannedHosts = tcpScannedHosts
	}

	// Step 6: Merge passive and active scan results
	finalHosts := MergePassiveAndActiveResults(passiveResults, activeScannedHosts, primary.NetworkCIDR)

	// Step 7: Advanced Port Scanning for alive hosts
	fmt.Println("\n=== Phase 5: Advanced Port Scanning ===")
	portScanResults := performAdvancedPortScanning(finalHosts)
	
	// Step 8: Merge all results with hostnames
	finalAssets := mergeAllResults(finalHosts, portScanResults, mdnsResults)
	
	// Step 9: Take screenshots of HTTP services
	fmt.Println("\n=== Phase 6: HTTP Screenshot Capture ===")
	finalAssets = performScreenshotCapture(finalAssets)

	// Count alive hosts after all scans
	aliveCount := 0
	for _, host := range finalHosts {
		if host.IsAlive {
			aliveCount++
		}
	}

	// Print the results
	fmt.Printf("\n🎯 Final Asset Discovery Results:\n")
	fmt.Printf("=====================================\n")
	fmt.Printf("Multi-technique scan completed\n")
	fmt.Printf("Found %d alive hosts out of %d total hosts\n\n", aliveCount, len(finalHosts))

	// Print asset summary
	if len(finalAssets) > 0 {
		fmt.Printf("📋 Asset Inventory Summary:\n")
		fmt.Printf("============================\n")
		
		// Count by device type
		deviceTypes := make(map[string]int)
		hostsWithNames := 0
		totalPorts := 0
		
		for _, asset := range finalAssets {
			deviceTypes[asset.Type]++
			if asset.Hostname != "unknown" {
				hostsWithNames++
			}
			totalPorts += len(asset.Ports)
		}
		
		fmt.Printf("Total Assets: %d\n", len(finalAssets))
		fmt.Printf("Resolved Hostnames: %d\n", hostsWithNames)
		fmt.Printf("Total Open Ports: %d\n", totalPorts)
		fmt.Println("\nDevice Types:")
		for deviceType, count := range deviceTypes {
			fmt.Printf("  %s: %d\n", deviceType, count)
		}
		
		fmt.Printf("\n📱 Sample Assets (first 5):\n")
		fmt.Printf("============================\n")
		for i, asset := range finalAssets {
			if i >= 5 {
				break
			}
			fmt.Printf("Asset %d:\n", i+1)
			fmt.Printf("  IP: %s\n", asset.Address)
			fmt.Printf("  Hostname: %s\n", asset.Hostname)
			fmt.Printf("  Type: %s\n", asset.Type)
			fmt.Printf("  OS: %s\n", asset.OS)
			fmt.Printf("  Hardware: %s\n", asset.Hardware)
			fmt.Printf("  MAC Vendor: %s\n", asset.MacVendor)
			fmt.Printf("  Open Ports: %d\n", len(asset.Ports))
			if len(asset.Ports) > 0 {
				fmt.Printf("  Services: ")
				for j, port := range asset.Ports {
					if j < 3 { // Show first 3 services
						fmt.Printf("%s(%d) ", port.Service, port.Number)
					}
				}
				if len(asset.Ports) > 3 {
					fmt.Printf("...")
				}
				fmt.Println()
			}
			fmt.Println()
		}
		
		if len(finalAssets) > 5 {
			fmt.Printf("... and %d more assets\n", len(finalAssets)-5)
		}
		
		// Export assets to JSON file for API consumption
		err := exportAssetsToJSON(finalAssets)
		if err != nil {
			fmt.Printf("Error exporting to JSON: %v\n", err)
		}
	}

	// Print the breakdown of how many hosts were found with each method
	fmt.Printf("Passive discovery: %d hosts\n", passiveHostCount)
	fmt.Printf("ARP scan: %d hosts\n", arpAliveCount)

	pingAliveCount := 0
	for _, host := range pingResults.Hosts {
		if host.IsAlive {
			pingAliveCount++
		}
	}
	fmt.Printf("ICMP scan: %d hosts\n", pingAliveCount)

	// Calculate hosts found by TCP and SYN scan
	tcpAliveCount := 0
	for _, host := range tcpScannedHosts {
		if host.IsAlive {
			tcpAliveCount++
		}
	}

	// Calculate TCP-only hosts
	tcpOnlyCount := tcpAliveCount - arpAliveCount - pingAliveCount
	if tcpOnlyCount < 0 {
		tcpOnlyCount = 0 // Handle overlap between scanning methods
	}
	fmt.Printf("TCP scan: %d additional hosts\n", tcpOnlyCount)

	// Calculate SYN-only hosts
	activeCount := 0
	for _, host := range activeScannedHosts {
		if host.IsAlive {
			activeCount++
		}
	}

	synOnlyCount := activeCount - tcpAliveCount
	if synOnlyCount < 0 {
		synOnlyCount = 0 // Handle overlap
	}
	fmt.Printf("SYN scan: %d additional hosts\n", synOnlyCount)

	// Calculate unique passive-only hosts
	passiveOnlyCount := aliveCount - activeCount
	if passiveOnlyCount < 0 {
		passiveOnlyCount = 0
	}
	fmt.Printf("Unique passive-only hosts: %d\n\n", passiveOnlyCount)

	fmt.Printf("%-15s %-17s %-10s\n", "IP Address", "MAC Address", "Status")
	fmt.Printf("%-15s %-17s %-10s\n", "---------------", "-----------------", "----------")

	// Sort hosts by IP address numerically
	sort.Slice(finalHosts, func(i, j int) bool {
		// Convert IP to integers for comparison
		ipA := net.ParseIP(finalHosts[i].IPAddress).To4()
		ipB := net.ParseIP(finalHosts[j].IPAddress).To4()

		if ipA == nil || ipB == nil {
			return finalHosts[i].IPAddress < finalHosts[j].IPAddress
		}

		// Compare IP addresses as integers
		ipAInt := (uint32(ipA[0]) << 24) | (uint32(ipA[1]) << 16) | (uint32(ipA[2]) << 8) | uint32(ipA[3])
		ipBInt := (uint32(ipB[0]) << 24) | (uint32(ipB[1]) << 16) | (uint32(ipB[2]) << 8) | uint32(ipB[3])

		return ipAInt < ipBInt
	})

	// First print alive hosts
	for _, host := range finalHosts {
		if host.IsAlive {
			fmt.Printf("%-15s %-17s %-10s\n", host.IPAddress, host.MACAddress, "Alive")
		}
	}

	// Then print dead hosts if the user wants to see them
	fmt.Println("\nShow dead hosts? (y/n):")
	var input string
	fmt.Scanln(&input)

	if strings.ToLower(input) == "y" {
		for _, host := range finalHosts {
			if !host.IsAlive {
				fmt.Printf("%-15s %-17s %-10s\n", host.IPAddress, host.MACAddress, "Dead")
			}
		}
	}
}

// performAdvancedPortScanning performs comprehensive port scanning on alive hosts
func performAdvancedPortScanning(hosts []HostStatus) map[string][]PortScanResult {
	// Count alive hosts
	aliveHosts := []HostStatus{}
	for _, host := range hosts {
		if host.IsAlive {
			aliveHosts = append(aliveHosts, host)
		}
	}

	if len(aliveHosts) == 0 {
		fmt.Println("No alive hosts found for port scanning")
		return make(map[string][]PortScanResult)
	}

	// Configure enhanced scanning options - using custom port list
	customTCPPorts := []int{
		21, 22, 23, 25, 53, 80, 81, 110, 111, 123, 135, 139, 389, 443, 445, 465, 500, 515, 548, 623, 636, 873, 902, 1080, 1099, 1433, 1521, 1883, 2049, 2181, 2375, 2379, 3128, 3306, 3389, 4730, 5222, 5432, 5555, 5601, 5672, 5900, 5938, 5984, 6000, 6379, 7001, 7077, 8080, 8081, 8443, 8545, 8686, 9000, 9001, 9042, 9092, 9200, 9418, 9999, 11211, 27017, 37777, 50000, 50070, 61616,
	}
	
	// Custom UDP ports from your list (ports marked with U:)
	customUDPPorts := []int{
		53, 69, 88, 111, 123, 137, 161, 177, 427, 520, 523, 626, 1434, 1604, 1645, 1701, 1900, 2425, 5060, 5351, 5353, 5683, 11211, 33848,
	}

	fmt.Printf("Starting enhanced port scanning on %d alive hosts\n", len(aliveHosts))
	fmt.Println("Using SIMPLE validation - if we can connect, port is open")
	fmt.Printf("Scanning %d TCP ports and %d UDP ports per host\n", len(customTCPPorts), len(customUDPPorts))
	fmt.Printf("Direct connection test - no complex validation\n")
	fmt.Printf("Scanning %d hosts simultaneously for maximum detection\n", 15)
	
	enhancedOptions := EnhancedScanOptions{
		ScanAllPorts:     false,        // Don't scan all 65535 ports
		ScanCommonPorts:  false,        // Don't use default common ports
		ScanTopPorts:     0,            // Don't use top ports
		CustomPorts:      customTCPPorts, // Use our specific custom TCP port list
		CustomUDPPorts:   customUDPPorts, // Use our specific custom UDP port list
		MaxConcurrency:   120,          // Balanced concurrency
		BaseTimeout:      2 * time.Second, // Balanced timeout
		RetryCount:       2,            // Reduced retries for speed
		EnableSYNScan:    false,        // Disable SYN scan for now
		EnableUDPScan:    true,         // Enable UDP scanning for UDP ports
		EnableBannerGrab: true,         // Enable comprehensive banner grabbing
		VerboseMode:      false,        // No verbose output
		SlowAndThorough:  false,        // Balanced mode
	}

	// Create enhanced port scanner
	scanner := NewEnhancedPortScanner(enhancedOptions)

	// Perform parallel scanning on hosts
	results := make(map[string][]PortScanResult)
	var mu sync.Mutex
	var wg sync.WaitGroup
	
	// Limit concurrent host scanning - increased for speed
	hostSem := make(chan struct{}, 15) // Scan 15 hosts simultaneously
	
	for i, host := range aliveHosts {
		wg.Add(1)
		hostSem <- struct{}{}
		
		go func(hostIndex int, h HostStatus) {
			defer wg.Done()
			defer func() { <-hostSem }()
			
			fmt.Printf("[%d/%d] Enhanced scanning %s...\n", hostIndex+1, len(aliveHosts), h.IPAddress)
			
			enhancedResults, err := scanner.ScanHostThoroughly(h.IPAddress, enhancedOptions)
			if err != nil {
				fmt.Printf("Error scanning %s: %v\n", h.IPAddress, err)
				return
			}

			// Convert EnhancedPortResult to PortScanResult for compatibility
			var portResults []PortScanResult
			for _, result := range enhancedResults {
				portResults = append(portResults, PortScanResult{
					Number:    result.Port,
					Service:   result.Service,
					Banner:    result.Banner,
					State:     result.State,
					Transport: result.Protocol,
					ResponseTime: int(result.ResponseTime.Milliseconds()),
				})
			}
			openCount := len(portResults) // All results are open ports now
			
			mu.Lock()
			results[h.IPAddress] = portResults
			mu.Unlock()
			
			if openCount > 0 {
				fmt.Printf("Completed %s: %d open ports found\n", h.IPAddress, openCount)
			}
		}(i, host)
	}
	
	wg.Wait()

	// Print summary
	totalOpenPorts := 0
	hostsWithOpenPorts := 0
	
	for ip, portResults := range results {
		openPorts := len(portResults) // All results are open ports now
		totalOpenPorts += openPorts
		if openPorts > 0 {
			hostsWithOpenPorts++
			fmt.Printf("Host %s: %d open ports\n", ip, openPorts)
		}
	}

	fmt.Printf("\nPort scanning summary:\n")
	fmt.Printf("Hosts with open ports: %d/%d\n", hostsWithOpenPorts, len(aliveHosts))
	fmt.Printf("Total open ports found: %d\n", totalOpenPorts)

	// Show detailed results for hosts with interesting ports
	fmt.Println("\nDetailed Port Scan Results:")
	fmt.Println("===========================")
	
	for ip, portResults := range results {
		openPorts := []PortScanResult{}
		for _, result := range portResults {
			if result.State == "open" {
				openPorts = append(openPorts, result)
			}
		}
		
		if len(openPorts) > 0 {
			fmt.Printf("\nHost: %s (%d open ports)\n", ip, len(openPorts))
			fmt.Printf("%-6s %-12s %-50s\n", "Port", "Service", "Banner")
			fmt.Printf("%-6s %-12s %-50s\n", "------", "------------", "--------------------------------------------------")
			
			for _, port := range openPorts {
				banner := port.Banner
				if banner == "" {
					banner = "No banner"
				}
				if len(banner) > 50 {
					banner = banner[:47] + "..."
				}
				fmt.Printf("%-6d %-12s %-50s\n", port.Number, port.Service, banner)
			}
		}
	}

	return results
}

// performMDNSDiscovery performs mDNS discovery to get hostnames - based on mdns.md specs
func performMDNSDiscovery() *DiscoveryResult {
	fmt.Println("Starting mDNS discovery for hostname resolution...")
	fmt.Println("This will help identify device names and services")

	// Suppress mDNS library logs to avoid IPv6 spam
	originalOutput := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(originalOutput)

	// Discovery instance oluştur (mdns.md'den)
	discovery := NewMDNSDiscovery()
	
	// Konfigürasyon (mdns.md'den)
	discovery.SetTimeout(8 * time.Second)
	discovery.SetMaxConcurrency(8)

	// Discovery yap (mdns.md'den)
	result, err := discovery.Discover()
	if err != nil {
		fmt.Printf("mDNS discovery error: %v\n", err)
		return &DiscoveryResult{
			Services:     make([]ServiceInfo, 0),
			Hosts:        make([]HostInfo, 0),
			ServiceTypes: make(map[string]int),
			Timestamp:    time.Now(),
		}
	}

	fmt.Printf("mDNS discovery completed: found %d hosts with hostnames\n", len(result.Hosts))
	fmt.Printf("Discovered %d services across %d service types\n", len(result.Services), len(result.ServiceTypes))

	// Structured data'ya erişim (mdns.md'den)
	if len(result.Hosts) > 0 {
		fmt.Println("Discovered hostnames:")
		for _, host := range result.Hosts {
			if len(host.IPv4) > 0 {
				fmt.Printf("  Host: %s, IPs: %v, Services: %v\n", 
					host.Hostname, host.IPv4, host.Services)
			}
		}
	} else {
		fmt.Println("No mDNS hostnames discovered - devices may not support mDNS or network may be filtered")
	}

	return result
}

// mergeAllResults merges host discovery, port scanning, and mDNS results - based on mdns.md asset management entegrasyonu
func mergeAllResults(hosts []HostStatus, portResults map[string][]PortScanResult, mdnsResults *DiscoveryResult) []Asset {
	var assets []Asset
	
	fmt.Printf("\n🔗 Asset Management Entegrasyonu (mdns.md'den)\n")
	fmt.Printf("Creating asset inventory with mDNS hostname mapping...\n")

	// Create hostname lookup map from mDNS results
	hostnameMap := make(map[string]string) // IP -> Hostname
	serviceMap := make(map[string][]string) // IP -> Services
	
	// Her host için asset kayıt et (mdns.md'den)
	for _, host := range mdnsResults.Hosts {
		for _, ipv4 := range host.IPv4 {
			hostnameMap[ipv4] = host.Hostname
			serviceMap[ipv4] = host.Services
		}
	}

	fmt.Printf("Found hostname mappings for %d IP addresses\n", len(hostnameMap))

	// Collect all MAC addresses for bulk lookup
	var macAddresses []string
	for _, host := range hosts {
		if host.IsAlive && host.MACAddress != "" && host.MACAddress != "unknown" {
			macAddresses = append(macAddresses, host.MACAddress)
		}
	}

	// Perform bulk MAC lookup for better performance
	fmt.Printf("Looking up MAC vendors for %d devices...\n", len(macAddresses))
	initMacLookupClient()
	macVendorResults := macLookupClient.LookupMultipleMACs(macAddresses)

	// Process each discovered host
	for _, host := range hosts {
		if !host.IsAlive {
			continue // Skip dead hosts
		}

		// Asset kayıt et (mdns.md formatında)
		asset := Asset{
			Address:    host.IPAddress,
			Mac:        host.MACAddress,
			Date:       time.Now(), // LastSeen equivalent
			Ports:      []PortScanResult{},
			CredTest:   []CredentialTest{},
		}

		// mDNS'den hostname ve servisler (mdns.md'den)
		if hostname, found := hostnameMap[host.IPAddress]; found {
			asset.Hostname = hostname
		} else {
			asset.Hostname = "unknown"
		}

		// Add port scan results
		if ports, found := portResults[host.IPAddress]; found {
			asset.Ports = ports
		}

		// Get MAC vendor from bulk lookup results
		if vendorResult, found := macVendorResults[host.MACAddress]; found && vendorResult.Found {
			asset.MacVendor = vendorResult.Company
		} else {
			asset.MacVendor = determineMacVendorFallback(host.MACAddress)
		}

		// Try to determine device type and OS from hostname and services
		asset.Type = determineDeviceType(asset.Hostname, asset.Ports)
		asset.OS = determineOS(asset.Hostname, asset.Ports)
		asset.Hardware = determineHardware(asset.Hostname)

		assets = append(assets, asset)
	}

	fmt.Printf("Created %d assets with hostname information\n", len(assets))
	
	// Print sample results
	hostsWithNames := 0
	for _, asset := range assets {
		if asset.Hostname != "unknown" {
			hostsWithNames++
		}
	}
	fmt.Printf("Successfully resolved hostnames for %d out of %d hosts\n", hostsWithNames, len(assets))

	return assets
}

// exportAssetsToJSON exports assets to results.json in response_sample.json format (data array only)
func exportAssetsToJSON(assets []Asset) error {
	fmt.Println("\n💾 Exporting assets to results.json...")
	
	// Convert assets to JSON (only the data array, no metadata)
	jsonData, err := json.MarshalIndent(assets, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal assets to JSON: %w", err)
	}

	// Write to results.json
	file, err := os.Create("results.json")
	if err != nil {
		return fmt.Errorf("failed to create results.json: %w", err)
	}
	defer file.Close()

	_, err = file.Write(jsonData)
	if err != nil {
		return fmt.Errorf("failed to write to results.json: %w", err)
	}

	fmt.Printf("Successfully exported %d assets to results.json\n", len(assets))
	fmt.Printf("File size: %d bytes\n", len(jsonData))
	
	return nil
}

// Helper functions for asset classification
func determineDeviceType(hostname string, ports []PortScanResult) string {
	hostname = strings.ToLower(hostname)
	
	// Check for specific device types in hostname
	if strings.Contains(hostname, "iphone") || strings.Contains(hostname, "android") {
		return "mobile"
	}
	if strings.Contains(hostname, "printer") || strings.Contains(hostname, "hp-") || strings.Contains(hostname, "canon") {
		return "printer"
	}
	if strings.Contains(hostname, "tv") || strings.Contains(hostname, "apple-tv") {
		return "tv"
	}
	if strings.Contains(hostname, "nas") || strings.Contains(hostname, "synology") {
		return "nas"
	}
	if strings.Contains(hostname, "server") {
		return "server"
	}
	if strings.Contains(hostname, "macbook") || strings.Contains(hostname, "laptop") {
		return "laptop"
	}
	if strings.Contains(hostname, "desktop") || strings.Contains(hostname, "pc") {
		return "desktop"
	}

	// Check ports for device type hints
	for _, port := range ports {
		switch port.Number {
		case 9100: // JetDirect
			return "printer"
		case 5900, 5901: // VNC
			return "desktop"
		case 3389: // RDP
			return "desktop"
		case 22: // SSH
			if strings.Contains(port.Banner, "Raspberry") {
				return "iot"
			}
		}
	}

	return "unknown"
}

func determineOS(hostname string, ports []PortScanResult) string {
	hostname = strings.ToLower(hostname)
	
	// Check hostname for OS hints
	if strings.Contains(hostname, "iphone") || strings.Contains(hostname, "ipad") || strings.Contains(hostname, "apple") {
		return "iOS"
	}
	if strings.Contains(hostname, "android") {
		return "Android"
	}
	if strings.Contains(hostname, "macbook") || strings.Contains(hostname, "mac") {
		return "macOS"
	}
	if strings.Contains(hostname, "ubuntu") {
		return "Ubuntu Linux"
	}
	if strings.Contains(hostname, "raspberry") || strings.Contains(hostname, "raspberrypi") {
		return "Raspberry Pi OS"
	}

	// Check port banners for OS hints
	for _, port := range ports {
		banner := strings.ToLower(port.Banner)
		if strings.Contains(banner, "microsoft") || strings.Contains(banner, "windows") {
			return "Windows"
		}
		if strings.Contains(banner, "ubuntu") {
			return "Ubuntu Linux"
		}
		if strings.Contains(banner, "openssh") {
			if strings.Contains(banner, "ubuntu") {
				return "Ubuntu Linux"
			}
			return "Linux"
		}
		if strings.Contains(banner, "apache") && strings.Contains(banner, "ubuntu") {
			return "Ubuntu Linux"
		}
	}

	return "unknown"
}

func determineHardware(hostname string) string {
	hostname = strings.ToLower(hostname)
	
	if strings.Contains(hostname, "macbook") {
		return "MacBook"
	}
	if strings.Contains(hostname, "iphone") {
		return "iPhone"
	}
	if strings.Contains(hostname, "ipad") {
		return "iPad"
	}
	if strings.Contains(hostname, "raspberry") || strings.Contains(hostname, "raspberrypi") {
		return "Raspberry Pi"
	}
	if strings.Contains(hostname, "synology") {
		return "Synology NAS"
	}
	
	return "unknown"
}

// Global MAC lookup client
var macLookupClient *MacLookupClient

// initMacLookupClient initializes the MAC lookup client
func initMacLookupClient() {
	if macLookupClient == nil {
		macLookupClient = NewMacLookupClient("") // No API key for now (free tier)
	}
}

func determineMacVendor(mac string) string {
	// Initialize client if needed
	initMacLookupClient()
	
	if mac == "" || mac == "unknown" {
		return "unknown"
	}
	
	// Try API lookup first
	result, err := macLookupClient.LookupMAC(mac)
	if err == nil && result.Success && result.Found {
		return result.Company
	}
	
	// Fallback to local mappings if API fails
	parts := strings.Split(mac, ":")
	if len(parts) < 3 {
		return "unknown"
	}
	
	oui := strings.ToUpper(strings.Join(parts[:3], ":"))
	
	// Common vendor mappings (fallback)
	vendors := map[string]string{
		"00:1B:63": "Apple, Inc.",
		"00:25:00": "Apple, Inc.", 
		"A4:5E:60": "Apple, Inc.",
		"B8:27:EB": "Raspberry Pi Foundation",
		"DC:A6:32": "Raspberry Pi Foundation",
		"00:11:32": "Synology Inc.",
		"00:50:56": "VMware, Inc.",
	}
	
	if vendor, found := vendors[oui]; found {
		return vendor
	}
	
	return "unknown"
}

// performScreenshotCapture takes screenshots of HTTP services on discovered assets
func performScreenshotCapture(assets []Asset) []Asset {
	fmt.Printf("Starting screenshot capture for HTTP services...\n")
	
	// Find assets with HTTP services
	var httpAssets []Asset
	for _, asset := range assets {
		hasHTTP := false
		for _, port := range asset.Ports {
			if isHTTPService(port.Service, port.Number) {
				hasHTTP = true
				break
			}
		}
		if hasHTTP {
			httpAssets = append(httpAssets, asset)
		}
	}
	
	if len(httpAssets) == 0 {
		fmt.Println("No HTTP services found for screenshot capture")
		return assets
	}
	
	fmt.Printf("Found %d assets with HTTP services\n", len(httpAssets))
	
	// Configure screenshot settings for asset management
	config := DefaultScreenshotConfig()
	config.Timeout = 15 * time.Second // Shorter timeout for network scanning
	config.Width = 1280
	config.Height = 720
	
	// Take screenshots with concurrency control
	var mu sync.Mutex
	var wg sync.WaitGroup
	maxConcurrency := 3 // Conservative for network scanning
	semaphore := make(chan struct{}, maxConcurrency)
	
	// Create asset map for easy updates
	assetMap := make(map[string]*Asset)
	for i := range assets {
		assetMap[assets[i].Address] = &assets[i]
	}
	
	successCount := 0
	
	for _, asset := range httpAssets {
		for _, port := range asset.Ports {
			if !isHTTPService(port.Service, port.Number) {
				continue
			}
			
			wg.Add(1)
			go func(ip string, portNum int, service string) {
				defer wg.Done()
				semaphore <- struct{}{}
				defer func() { <-semaphore }()
				
				fmt.Printf("Taking screenshot: %s:%d (%s)\n", ip, portNum, service)
				
				// Try HTTPS first if it's likely HTTPS, otherwise try HTTP first
				var result *ScreenshotResult
				if portNum == 443 || portNum == 8443 || service == "https" {
					result = ScreenshotHTTPServiceWithHTTPS(ip, portNum, "/")
				} else {
					result = ScreenshotHTTPService(ip, portNum, "/")
				}
				
				mu.Lock()
				if result.Success {
					if asset, exists := assetMap[ip]; exists {
						asset.Screenshot = result.Base64
						successCount++
						fmt.Printf("✓ Screenshot captured for %s:%d (%d bytes)\n", 
							ip, portNum, result.Size)
					}
				} else {
					fmt.Printf("✗ Screenshot failed for %s:%d: %s\n", 
						ip, portNum, result.Error)
				}
				mu.Unlock()
			}(asset.Address, port.Number, port.Service)
			
			// Only take screenshot of the first HTTP service per host to avoid duplicates
			break
		}
	}
	
	wg.Wait()
	
	fmt.Printf("\nScreenshot capture completed: %d/%d successful\n", successCount, len(httpAssets))
	
	return assets
}

// isHTTPService determines if a service is HTTP-based
func isHTTPService(service string, port int) bool {
	// Check by service name
	httpServices := []string{"http", "https", "http-proxy", "http-alt", "https-alt", "web", "www"}
	for _, httpSvc := range httpServices {
		if strings.Contains(strings.ToLower(service), httpSvc) {
			return true
		}
	}
	
	// Check by common HTTP ports
	httpPorts := []int{80, 443, 8080, 8443, 8000, 8008, 8888, 3000, 5000, 9000, 9080, 9443}
	for _, httpPort := range httpPorts {
		if port == httpPort {
			return true
		}
	}
	
	return false
}

// determineMacVendorFallback provides fallback MAC vendor lookup when API fails
func determineMacVendorFallback(mac string) string {
	if mac == "" || mac == "unknown" {
		return "unknown"
	}
	
	// Extract OUI (first 3 octets)
	parts := strings.Split(mac, ":")
	if len(parts) < 3 {
		return "unknown"
	}
	
	oui := strings.ToUpper(strings.Join(parts[:3], ":"))
	
	// Extended vendor mappings (fallback when API fails)
	vendors := map[string]string{
		"00:1B:63": "Apple, Inc.",
		"00:25:00": "Apple, Inc.", 
		"A4:5E:60": "Apple, Inc.",
		"E2:0F:5C": "Apple, Inc.",
		"A2:43:EB": "Apple, Inc.",
		"B8:27:EB": "Raspberry Pi Foundation",
		"DC:A6:32": "Raspberry Pi Foundation",
		"00:11:32": "Synology Inc.",
		"00:50:56": "VMware, Inc.",
		"78:18:EC": "Unknown Vendor",
		"FE:BB:86": "Unknown Vendor",
		"E4:0D:36": "Unknown Vendor",
	}
	
	if vendor, found := vendors[oui]; found {
		return vendor
	}
	
	return "unknown"
}
