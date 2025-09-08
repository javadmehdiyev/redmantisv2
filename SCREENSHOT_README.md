# Screenshot Functionality for RedMantis v2

Bu modül, RedMantis v2 asset management tool'u için HTTP servislerinin screenshot'ını çekip base64 formatına çeviren özellik sağlar.

## Özellikler

- ✅ HTTP/HTTPS servislerinin screenshot'ını çekme
- ✅ Base64 formatında görüntü döndürme
- ✅ Batch screenshot işlemleri (çoklu URL)
- ✅ Özelleştirilebilir konfigürasyon
- ✅ Timeout ve hata yönetimi
- ✅ Asset management için özel fonksiyonlar
- ✅ HTTPS/HTTP fallback desteği

## Kurulum

Gerekli bağımlılık zaten eklenmiştir:
```bash
go get github.com/chromedp/chromedp
```

## Kullanım

### 1. Basit Screenshot

```go
result := TakeScreenshot("https://example.com", nil)
if result.Success {
    fmt.Printf("Screenshot başarılı: %d bytes\n", result.Size)
    // result.Base64 içinde base64 encoded görüntü
} else {
    fmt.Printf("Hata: %s\n", result.Error)
}
```

### 2. Asset Management için HTTP Servis Screenshot

```go
// HTTP servisinin screenshot'ını çek
result := ScreenshotHTTPService("192.168.1.100", 8080, "/admin")
if result.Success {
    // Base64 görüntüyü kaydet veya işle
    saveToDatabase(result.Base64, result.URL)
}
```

### 3. HTTPS ile HTTP Fallback

```go
// Önce HTTPS dene, başarısız olursa HTTP'ye geç
result := ScreenshotHTTPServiceWithHTTPS("192.168.1.100", 443, "/")
```

### 4. Özelleştirilmiş Konfigürasyon

```go
config := &ScreenshotConfig{
    Width:     1280,
    Height:    720,
    Timeout:   15 * time.Second,
    Quality:   80,
    FullPage:  false,
    UserAgent: "RedMantis/1.0",
}

result := TakeScreenshot("https://example.com", config)
```

### 5. Batch Screenshots

```go
urls := []string{
    "http://192.168.1.1:80",
    "http://192.168.1.2:8080",
    "http://192.168.1.3:3000",
}

results := TakeScreenshotBatch(urls, nil, 3) // 3 concurrent
for _, result := range results {
    if result.Success {
        processScreenshot(result)
    }
}
```

## API Referansı

### ScreenshotResult

```go
type ScreenshotResult struct {
    URL      string `json:"url"`           // Screenshot alınan URL
    Success  bool   `json:"success"`       // İşlem başarılı mı
    Base64   string `json:"base64"`        // Base64 encoded görüntü
    Error    string `json:"error"`         // Hata mesajı (varsa)
    Size     int    `json:"size"`          // Görüntü boyutu (bytes)
    Duration int64  `json:"duration_ms"`   // İşlem süresi (ms)
}
```

### ScreenshotConfig

```go
type ScreenshotConfig struct {
    Width      int           `json:"width"`       // Görüntü genişliği
    Height     int           `json:"height"`      // Görüntü yüksekliği
    Timeout    time.Duration `json:"timeout"`     // Timeout süresi
    Quality    int           `json:"quality"`     // Görüntü kalitesi (1-100)
    FullPage   bool          `json:"full_page"`   // Tam sayfa screenshot
    UserAgent  string        `json:"user_agent"`  // User agent string
}
```

## Fonksiyonlar

### TakeScreenshot(url, config)
Belirtilen URL'nin screenshot'ını çeker.

### ScreenshotHTTPService(host, port, path)
Asset management için HTTP servis screenshot'ı çeker.

### ScreenshotHTTPServiceWithHTTPS(host, port, path)
HTTPS'i dener, başarısız olursa HTTP'ye geçer.

### TakeScreenshotBatch(urls, config, concurrency)
Çoklu URL'lerin screenshot'ını paralel olarak çeker.

### GetScreenshotInfo(url)
URL hakkında bilgi döndürür (screenshot çekmeden).

## Test Etme

```bash
go run screenshot_test.go
```

Bu komut çeşitli test senaryolarını çalıştırır ve örnek kullanımları gösterir.

## Asset Management Entegrasyonu

Mevcut port scanner'ınızla entegre etmek için:

```go
// Port scan sonuçlarından HTTP servisleri için screenshot çek
for _, host := range discoveredHosts {
    for _, port := range host.OpenPorts {
        if port.Service == "http" || port.Service == "https" {
            result := ScreenshotHTTPService(host.IP, port.Number, "/")
            if result.Success {
                host.Screenshots = append(host.Screenshots, result)
            }
        }
    }
}
```

## Performans Notları

- Chrome/Chromium headless browser kullanır
- Varsayılan timeout: 30 saniye
- Varsayılan görüntü boyutu: 1920x1080
- Batch işlemlerde varsayılan concurrency: 5
- SSL sertifika hatalarını görmezden gelir

## Hata Yönetimi

- Geçersiz URL'ler için hata döndürür
- Timeout durumlarında hata döndürür
- Network hatalarında hata döndürür
- Tüm hatalar ScreenshotResult.Error alanında döndürülür
