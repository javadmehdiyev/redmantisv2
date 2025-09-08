package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/chromedp"
)

// ScreenshotResult represents the result of a screenshot operation
type ScreenshotResult struct {
	URL      string `json:"url"`
	Success  bool   `json:"success"`
	Base64   string `json:"base64,omitempty"`
	Error    string `json:"error,omitempty"`
	Size     int    `json:"size,omitempty"`
	Duration int64  `json:"duration_ms"`
}

// ScreenshotConfig holds configuration for screenshot operations
type ScreenshotConfig struct {
	Width      int           `json:"width"`
	Height     int           `json:"height"`
	Timeout    time.Duration `json:"timeout"`
	Quality    int           `json:"quality"`
	FullPage   bool          `json:"full_page"`
	UserAgent  string        `json:"user_agent"`
}

// DefaultScreenshotConfig returns default configuration for screenshots
func DefaultScreenshotConfig() *ScreenshotConfig {
	return &ScreenshotConfig{
		Width:     1920,
		Height:    1080,
		Timeout:   30 * time.Second,
		Quality:   90,
		FullPage:  false,
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	}
}

// TakeScreenshot takes a screenshot of the given URL and returns base64 encoded image
func TakeScreenshot(targetURL string, config *ScreenshotConfig) *ScreenshotResult {
	startTime := time.Now()
	result := &ScreenshotResult{
		URL:     targetURL,
		Success: false,
	}

	// Validate and normalize URL
	normalizedURL, err := normalizeURL(targetURL)
	if err != nil {
		result.Error = fmt.Sprintf("Invalid URL: %v", err)
		return result
	}
	result.URL = normalizedURL

	// Set default config if nil
	if config == nil {
		config = DefaultScreenshotConfig()
	}

	// Create context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), config.Timeout)
	defer cancel()

	// Create chromedp context
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-extensions", true),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-setuid-sandbox", true),
		chromedp.Flag("disable-web-security", true),
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("ignore-ssl-errors", true),
		chromedp.Flag("ignore-certificate-errors-spki-list", true),
		chromedp.UserAgent(config.UserAgent),
	)

	allocCtx, cancel := chromedp.NewExecAllocator(ctx, opts...)
	defer cancel()

	chromeCtx, cancel := chromedp.NewContext(allocCtx, chromedp.WithLogf(log.Printf))
	defer cancel()

	// Set viewport size
	if err := chromedp.Run(chromeCtx, chromedp.EmulateViewport(int64(config.Width), int64(config.Height))); err != nil {
		result.Error = fmt.Sprintf("Failed to set viewport: %v", err)
		return result
	}

	// Navigate to the URL and take screenshot
	var buf []byte
	err = chromedp.Run(chromeCtx,
		chromedp.Navigate(normalizedURL),
		chromedp.WaitVisible("body", chromedp.ByQuery),
		chromedp.Sleep(2*time.Second), // Wait for page to fully load
		chromedp.CaptureScreenshot(&buf),
	)

	if err != nil {
		result.Error = fmt.Sprintf("Screenshot failed: %v", err)
		return result
	}

	// Convert to base64
	base64String := base64.StdEncoding.EncodeToString(buf)
	result.Base64 = base64String
	result.Success = true
	result.Size = len(buf)
	result.Duration = time.Since(startTime).Milliseconds()

	return result
}

// TakeScreenshotBatch takes screenshots of multiple URLs concurrently
func TakeScreenshotBatch(urls []string, config *ScreenshotConfig, maxConcurrency int) []*ScreenshotResult {
	if maxConcurrency <= 0 {
		maxConcurrency = 5 // Default concurrency limit
	}

	// Create semaphore for concurrency control
	semaphore := make(chan struct{}, maxConcurrency)
	results := make([]*ScreenshotResult, len(urls))
	var wg sync.WaitGroup

	// Process URLs concurrently
	for i, url := range urls {
		wg.Add(1)
		go func(index int, targetURL string) {
			defer wg.Done()
			semaphore <- struct{}{} // Acquire semaphore
			defer func() { <-semaphore }() // Release semaphore

			results[index] = TakeScreenshot(targetURL, config)
		}(i, url)
	}

	// Wait for all goroutines to complete
	wg.Wait()

	return results
}

// normalizeURL validates and normalizes the URL
func normalizeURL(rawURL string) (string, error) {
	// Add http:// if no scheme is provided
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		rawURL = "http://" + rawURL
	}

	// Parse URL to validate
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}

	// Ensure we have a host
	if parsedURL.Host == "" {
		return "", fmt.Errorf("no host specified")
	}

	return parsedURL.String(), nil
}

// ScreenshotHTTPService is a convenience function for asset management
// It takes a screenshot of an HTTP service and returns the result
func ScreenshotHTTPService(host string, port int, path string) *ScreenshotResult {
	var targetURL string
	
	// Construct URL
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	
	targetURL = fmt.Sprintf("http://%s:%d%s", host, port, path)
	
	// Use default config for asset management
	config := DefaultScreenshotConfig()
	config.Timeout = 15 * time.Second // Shorter timeout for asset management
	
	return TakeScreenshot(targetURL, config)
}

// ScreenshotHTTPServiceWithHTTPS tries HTTPS first, then falls back to HTTP
func ScreenshotHTTPServiceWithHTTPS(host string, port int, path string) *ScreenshotResult {
	var targetURL string
	
	// Construct URL
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	
	// Try HTTPS first
	targetURL = fmt.Sprintf("https://%s:%d%s", host, port, path)
	result := TakeScreenshot(targetURL, DefaultScreenshotConfig())
	
	// If HTTPS fails, try HTTP
	if !result.Success {
		targetURL = fmt.Sprintf("http://%s:%d%s", host, port, path)
		result = TakeScreenshot(targetURL, DefaultScreenshotConfig())
	}
	
	return result
}

// GetScreenshotInfo returns information about the screenshot without taking it
func GetScreenshotInfo(targetURL string) map[string]interface{} {
	normalizedURL, err := normalizeURL(targetURL)
	if err != nil {
		return map[string]interface{}{
			"url":     targetURL,
			"valid":   false,
			"error":   err.Error(),
		}
	}

	return map[string]interface{}{
		"url":     normalizedURL,
		"valid":   true,
		"scheme":  "http/https",
		"ready":   true,
	}
}
