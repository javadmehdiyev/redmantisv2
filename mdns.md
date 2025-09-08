y modülü hazırladım. İşte nasıl kullanacağınız:
🎯 Asset Management Entegrasyonu
1. Temel Kullanım:
go// Discovery instance oluştur
discovery := NewMDNSDiscovery()

// Discovery yap
result, err := discovery.Discover()
if err != nil {
    log.Fatal(err)
}

// Structured data'ya erişim
for _, host := range result.Hosts {
    fmt.Printf("Host: %s, IPs: %v, Services: %v\n", 
        host.Hostname, host.IPv4, host.Services)
}
2. Konfigürasyon:
godiscovery := NewMDNSDiscovery()
discovery.SetTimeout(15 * time.Second)
discovery.SetMaxConcurrency(10)
discovery.AddServiceType("_custom-service._tcp")
3. JSON Output:
goresult, _ := discovery.Discover()
jsonData, _ := result.GetJSON()
// Bu JSON'u asset management DB'nize yazabilirsiniz
📊 Output Yapısı
DiscoveryResult objesi şunları içerir:

Services []ServiceInfo - Tüm bulunan servisler
Hosts []HostInfo - Host bilgileri (IP, hostname, servisler)
ServiceTypes map[string]int - Servis türü sayıları
Summary DiscoverySummary - İstatistik özeti
Timestamp ve Duration - Zaman bilgileri

HostInfo objesi:

Hostname - Host adı
IPv4[] ve IPv6[] - IP adresleri
Services[] - Bu hosttaki servisler

🔗 Asset Management Entegrasyonu
Bu modülü asset management tool'unuzda şöyle kullanabilirsiniz:
go// Discovery yap
result, _ := discovery.Discover()

// Her host için asset kayıt et
for _, host := range result.Hosts {
    asset := Asset{
        Hostname: host.Hostname,
        IPv4Addresses: host.IPv4,
        IPv6Addresses: host.IPv6,
        DetectedServices: host.Services,
        LastSeen: result.Timestamp,
        DiscoveryMethod: "mDNS",
    }
    
    // Asset DB'nize kaydedin
    assetDB.CreateOrUpdate(asset)
}
Bu modül tamamen thread-safe, performanslı ve asset management sisteminize kolayca entegre edilebilir! 🚀