# RedMantis v2 - Network Scanner with mDNS Discovery

RedMantis is a comprehensive network scanner that combines multiple techniques for host discovery, including:
1. Passive network discovery
2. ARP scanning
3. ICMP ping scanning
4. TCP port scanning
5. SYN scanning
6. mDNS service discovery

## Setup Instructions

### Go Dependencies
```bash
go get github.com/google/gopacket
```

### Python Dependencies
```bash
cd protocols
pip install -r requirements.txt
```

## Using the mDNS Module

The mDNS module in RedMantis v2 can:
1. Discover mDNS services on the network
2. Query specific hosts for mDNS services
3. Provide detailed information about discovered services

### Integration with Go
The mDNS Python module is integrated with the Go codebase through a command-line interface. The Go code will:
1. Collect active hosts through network scanning
2. Save the IP addresses to a temporary file
3. Call the Python script to perform mDNS queries
4. Parse and display the results

### Standalone Usage
You can also use the mDNS module separately:

```bash
# Scan the entire network
python protocols/mdns.py --scan-network

# Query a specific host
python protocols/mdns.py --query-host 192.168.1.100

# Query multiple hosts from a file
python protocols/mdns.py --query-hosts-file active_hosts.txt

# Output results to JSON file for further processing
python protocols/mdns.py --query-hosts-file active_hosts.txt --output-json results.json
```

## Running RedMantis v2

```bash
go run main.go
```

This will:
1. Perform comprehensive network scanning using multiple techniques
2. Identify active hosts on the network
3. Perform mDNS discovery on all active hosts to gather device information
4. Display the results
# redmantisv2
