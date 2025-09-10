package main

import (
	"fmt"
	"io"
	"log"
	"time"
)

// TestScreenshotIntegration demonstrates the screenshot integration
func TestScreenshotIntegration() {
	fmt.Println("🔍 Screenshot Integration Test")
	fmt.Println("==============================")
	
	// Create sample assets with HTTP services for testing
	testAssets := []Asset{
		{
			Address:   "httpbin.org",
			Hostname:  "httpbin.org",
			OS:        "Linux",
			Type:      "server",
			Hardware:  "unknown",
			MacVendor: "unknown",
			Mac:       "unknown",
			Date:      time.Now(),
			Ports: []PortScanResult{
				{Number: 80, Service: "http", Banner: "nginx"},
				{Number: 443, Service: "https", Banner: "nginx"},
			},
			CredTest: []CredentialTest{},
		},
		{
			Address:   "example.com",
			Hostname:  "example.com", 
			OS:        "unknown",
			Type:      "server",
			Hardware:  "unknown",
			MacVendor: "unknown",
			Mac:       "unknown",
			Date:      time.Now(),
			Ports: []PortScanResult{
				{Number: 80, Service: "http", Banner: "Apache"},
			},
			CredTest: []CredentialTest{},
		},
	}
	
	fmt.Printf("Testing screenshot capture on %d assets...\n", len(testAssets))
	
	// Test the screenshot capture function
	results := performScreenshotCapture(testAssets)
	
	// Display results
	fmt.Println("\n📸 Screenshot Results:")
	fmt.Println("======================")
	
	for _, asset := range results {
		fmt.Printf("Asset: %s\n", asset.Address)
		if asset.Screenshot != "" {
			fmt.Printf("  ✅ Screenshot captured: %d bytes (base64)\n", len(asset.Screenshot))
			fmt.Printf("  📋 Preview: %s...\n", asset.Screenshot[:min(50, len(asset.Screenshot))])
		} else {
			fmt.Printf("  ❌ No screenshot captured\n")
		}
		fmt.Println()
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func main() {
	// Suppress logs during testing
	log.SetOutput(io.Discard)
	
	fmt.Println("RedMantis v2 - Screenshot Integration Test")
	fmt.Println("==========================================")
	
	TestScreenshotIntegration()
	
	fmt.Println("Test completed! 🎉")
}
