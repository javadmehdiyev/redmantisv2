# 📸 Screenshot Integration - RedMantis v2

## ✅ Entegrasyon Tamamlandı!

Screenshot özelliği başarıyla RedMantis v2 network scanner'a entegre edildi. Artık tüm HTTP/HTTPS servislerinin otomatik olarak screenshot'ı çekiliyor ve base64 formatında kaydediliyor.

## 🔧 Yapılan Değişiklikler

### 1. Asset Struct Güncellendi
- `Asset` struct'ında zaten `Screenshot` field'ı mevcuttu ✅
- Base64 encoded screenshot verileri bu field'da saklanıyor

### 2. Screenshot Capture Fonksiyonu Eklendi
```go
func performScreenshotCapture(assets []Asset) []Asset
```
- HTTP/HTTPS servislerini otomatik tespit eder
- Her asset için ilk HTTP servisi screenshot'ını çeker
- Paralel işlem desteği (3 concurrent)
- HTTPS/HTTP fallback desteği

### 3. HTTP Servis Tespiti
```go
func isHTTPService(service string, port int) bool
```
- Servis adına göre tespit: http, https, web, www, etc.
- Port numarasına göre tespit: 80, 443, 8080, 8443, etc.
- Yaygın HTTP portlarını destekler

### 4. Scanning Pipeline'a Entegrasyon
```
Phase 0: Passive Network Discovery
Phase 1: ARP Scanning  
Phase 2: ICMP Ping Scanning
Phase 3: TCP Port Scanning
Phase 4: SYN Scanning (Advanced)
Phase 5: Advanced Port Scanning
Phase 6: HTTP Screenshot Capture ← YENİ!
```

## 🚀 Özellikler

### ✅ Otomatik HTTP Tespit
- Port scan sonuçlarından HTTP servisleri tespit edilir
- Yaygın HTTP portları ve servis adları tanınır
- HTTPS önceliği ile smart fallback

### ✅ Optimized Screenshot Settings
- **Timeout**: 15 saniye (network scanning için optimize)
- **Resolution**: 1280x720 (dosya boyutu vs kalite dengesı)
- **Concurrency**: 3 (network'ü yormamak için konservatif)
- **SSL**: Sertifika hatalarını bypass

### ✅ Base64 Storage
- Screenshot'lar base64 formatında `Asset.Screenshot` field'ında
- JSON export'unda otomatik dahil
- API consumption için hazır format

## 📊 Kullanım

### Normal Scan
```bash
./redmantis
```
Artık normal scan sırasında otomatik olarak HTTP servislerin screenshot'ı çekilecek.

### Test Modunu
```bash
go run screenshot_test.go
```
Screenshot entegrasyonunu test etmek için.

## 🎯 Sonuçlar

### results.json Format
```json
[
  {
    "address": "192.168.1.100",
    "Hostname": "router",
    "Ports": [
      {
        "number": 80,
        "service": "http"
      }
    ],
    "screenshot": "iVBORw0KGgoAAAANSUhEUgAAA..." // Base64 encoded
  }
]
```

### Console Output
```
=== Phase 6: HTTP Screenshot Capture ===
Starting screenshot capture for HTTP services...
Found 3 assets with HTTP services
Taking screenshot: 192.168.1.1:80 (http)
✓ Screenshot captured for 192.168.1.1:80 (45231 bytes)
Taking screenshot: 192.168.1.100:443 (https)
✓ Screenshot captured for 192.168.1.100:443 (67891 bytes)

Screenshot capture completed: 2/3 successful
```

## 🔧 Konfigürasyon

Screenshot ayarları `performScreenshotCapture` fonksiyonunda:
- `config.Timeout`: Screenshot timeout süresi
- `config.Width/Height`: Görüntü boyutu
- `maxConcurrency`: Paralel screenshot sayısı

## 📈 Performans

- **Memory**: Base64 encoding nedeniyle hafıza kullanımı artabilir
- **Network**: HTTP istekleri network trafiği yaratır  
- **Time**: Screenshot'lar scan süresini uzatabilir
- **Concurrency**: 3 paralel işlem ile optimize edildi

## 🚨 Notlar

1. **Chromium Dependency**: Sistem'de Chrome/Chromium gerekli
2. **Network Access**: Target hosts'lara HTTP erişimi gerekli
3. **Timeout**: Yanıt vermeyen servisler 15s sonra timeout
4. **SSL**: Sertifika hataları görmezden gelinir
5. **Storage**: Base64 veriler büyük JSON dosyaları yaratabilir

## 🎉 Özet

Screenshot entegrasyonu başarıyla tamamlandı! Artık RedMantis v2:

✅ HTTP/HTTPS servislerini otomatik tespit ediyor
✅ Screenshot'ları paralel olarak çekiyor  
✅ Base64 formatında kaydediyor
✅ JSON export'una dahil ediyor
✅ Asset management için hazır

Network asset discovery artık görsel olarak da destekleniyor! 📸🎯
