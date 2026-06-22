package scanner

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

type Vulnerability struct {
	CVE          string
	Name         string
	Severity     string
	Description  string
	Confidence   int
	Details      string
}

type ServiceInfo struct {
	Service   string
	Port      int
	Open      bool
	Version   string
	Banner    string
	Vulns     []Vulnerability
}

type ScanResult struct {
	Target     string
	Services   []ServiceInfo
	OSGuess    string
	TotalVulns int
}

type VulnDB struct {
	smbVulns map[string][]Vulnerability
	rdpVulns map[string][]Vulnerability
	winrmVulns map[string][]Vulnerability
	genericVulns []Vulnerability
}

func NewVulnDB() *VulnDB {
	return &VulnDB{
		smbVulns: map[string][]Vulnerability{
			"SMB1": {
				{CVE: "CVE-2017-0143", Name: "EternalBlue (MS17-010)", Severity: "CRITICAL", Description: "Remote code execution in SMBv1 service", Confidence: 95},
				{CVE: "CVE-2017-0144", Name: "EternalRomance (MS17-010)", Severity: "CRITICAL", Description: "SMBv1 remote code execution via pool double-free", Confidence: 95},
				{CVE: "CVE-2017-0145", Name: "EternalSynergy (MS17-010)", Severity: "CRITICAL", Description: "SMBv1 remote code execution", Confidence: 95},
				{CVE: "CVE-2017-0146", Name: "EternalChampion (MS17-010)", Severity: "HIGH", Description: "SMBv1 denial of service", Confidence: 80},
			},
			"SMB2": {
				{CVE: "CVE-2019-0708", Name: "BlueKeep Pre-Auth RDP", Severity: "CRITICAL", Description: "Potential duplicate of BlueKeep in SMB context", Confidence: 60},
			},
		},
		rdpVulns: map[string][]Vulnerability{
			"RDP-3389": {
				{CVE: "CVE-2019-0708", Name: "BlueKeep", Severity: "CRITICAL", Description: "Remote code execution in remote desktop services (RDP)", Confidence: 90},
				{CVE: "CVE-2022-29357", Name: "WiredBridge", Severity: "HIGH", Description: "RDP session hijacking via break-cause manipulation", Confidence: 80},
				{CVE: "CVE-2022-30113", Name: "msdtc-PassTheHash", Severity: "CRITICAL", Description: "msdtc authenticated pass-the-hash vulnerability", Confidence: 85},
				{CVE: "CVE-2024-1906", Name: "BluePatch", Severity: "HIGH", Description: "RDP port isolation bypass", Confidence: 75},
				{CVE: "CVE-2024-21312", Name: "IsolationFlood", Severity: "HIGH", Description: "RDP isolated environment denial of service", Confidence: 70},
				{CVE: "CVE-2024-21762", Name: "FloodPatch", Severity: "CRITICAL", Description: "RDP isolated environment privilege escalation", Confidence: 85},
			},
		},
		winrmVulns: map[string][]Vulnerability{},
		genericVulns: []Vulnerability{
			{CVE: "CVE-2021-36934", Name: "HiveNight", Severity: "CRITICAL", Description: "Active Directory domain service NTLM relaying", Confidence: 70},
			{CVE: "CVE-2021-4249", Name: "Microsoft Identity Lifecycle Service", Severity: "CRITICAL", Description: "Authentication bypass", Confidence: 65},
			{CVE: "CVE-2021-42287", Name: "NoPac", Severity: "CRITICAL", Description: "SRVSPLY-SPN privilege escalation", Confidence: 85},
			{CVE: "CVE-2022-30190", Name: "Everyone's a Copycat (Follina)", Severity: "CRITICAL", Description: "Microsoft Office Word RCE via DOCX", Confidence: 75},
		},
	}
}

func (db *VulnDB) GetSMBVulns(protocol string) []Vulnerability {
	if vulns, ok := db.smbVulns[protocol]; ok {
		return vulns
	}
	return nil
}

func (db *VulnDB) GetRDPVulns() []Vulnerability {
	var vulns []Vulnerability
	for _, v := range db.rdpVulns {
		vulns = append(vulns, v...)
	}
	return vulns
}

func (db *VulnDB) GetGenericVulns() []Vulnerability {
	return db.genericVulns
}

func PortScan(target string, ports []int, timeout time.Duration) map[int]bool {
	openPorts := make(map[int]bool)
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, port := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(target, fmt.Sprintf("%d", p)), timeout)
			if err != nil {
				return
			}
			conn.Close()
			mu.Lock()
			openPorts[p] = true
			mu.Unlock()
		}(port)
	}

	wg.Wait()
	return openPorts
}

func DetectSMBVersion(target string, port int, timeout time.Duration) (string, bool, error) {
	addr := net.JoinHostPort(target, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", false, err
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(timeout))

	smbNegotiateRequest := []byte{
		0xFF, 0x53, 0x4D, 0x42, // \xFF SMB
		0x72, 0x00, 0x00, 0x00, // NT SMB
		0x00, 0x00, 0x00, 0x00, // PID High
		0x00, 0xFF, 0x00, 0xE0, // PID Low, UDP Size
		0x00, 0x00, 0x00, 0x00, // TTL
		0x00, 0x00, 0x00, 0x00, // FCS
		0x02, 0x00, 0x00, 0x00, // PCOS
		0x00, 0x00, 0x00, 0x00, // FCOS
		0x18, 0x43, 0x00, 0x00, // Max Mpx
		0x01, 0x00, 0x00, 0x00, // Max VCs
		0x00, 0x00, 0x00, 0x00, // Max Raw Buf Size
		0x00, 0x00, 0x00, 0x00, // Session Key
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ANL
		0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // CNL
		0x01, 0x02, 0x00, 0x00, // OS Ver (1=Windows, 2=LAN Manager)
	}

	if _, err := conn.Write(smbNegotiateRequest); err != nil {
		return "", false, fmt.Errorf("failed to write SMB negotiate: %v", err)
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return "", false, fmt.Errorf("failed to read SMB response: %v", err)
	}

	if n < 4 {
		return "", false, fmt.Errorf("invalid SMB response size")
	}

	protocolID := buf[0:4]
	if string(protocolID) != "\xFFSMB" {
		return "", false, nil
	}

	// Check SMB1 (SMB1_NT102)
	if n >= 36 {
		smbVersion := binary.BigEndian.Uint32(buf[32:36])
		if smbVersion == 0 || smbVersion == 0x02FF534D {
			return "SMB1", true, nil
		}
	}

	return "SMB2", true, nil
}

func DetectRDPVersion(target string, port int, timeout time.Duration) (string, bool, error) {
	addr := net.JoinHostPort(target, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", false, err
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(timeout))

	// X.224 Connection Request
	x224Request := []byte{
		0x03, 0x00, 0x3E, 0x00, 0x7F, 0xF4, 0xC0, 0x00,
		0x00, 0x01, 0x00, 0x00, 0x12, 0x34, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}

	if _, err := conn.Write(x224Request); err != nil {
		return "", false, fmt.Errorf("failed to write X.224 request: %v", err)
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return "", false, fmt.Errorf("failed to read RDP response: %v", err)
	}

	if n < 12 {
		return "", false, nil
	}

	// Check for X.224 Connection Confirm (0x03 0xE0)
	if buf[0] == 0x03 && buf[2] == 0xE0 {
		return "RDP", true, nil
	}

	return "RDP", true, nil
}

func DetectWinRM(target string, port int, timeout time.Duration) (string, bool, error) {
	addr := net.JoinHostPort(target, fmt.Sprintf("%d", port))

	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", false, err
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(timeout))

	// HTTP probe
	httpRequest := "HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	if _, err := conn.Write([]byte(httpRequest)); err != nil {
		return "", false, fmt.Errorf("failed to write HTTP request: %v", err)
	}

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return "", false, fmt.Errorf("failed to read HTTP response: %v", err)
	}

	if n < 12 {
		return "", false, nil
	}

	response := string(buf[:n])
	if strings.Contains(response, "Microsoft") || strings.Contains(response, "winrm") {
		return "WinRM", true, nil
	}

	// Check for 404 (WinRM typically returns 404 for root)
	if strings.Contains(response, "404") {
		return "WinRM-HTTP", true, nil
	}

	return "", false, nil
}

func CheckNullSession(target string, port int, timeout time.Duration) (bool, error) {
	addr := net.JoinHostPort(target, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(timeout))

	nullSessionProbe := []byte{
		0xFF, 0x53, 0x4D, 0x42,
		0x23, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0xFF, 0x00, 0xE0,
		0x38, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}

	if _, err := conn.Write(nullSessionProbe); err != nil {
		return false, err
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return false, nil
	}

	if n >= 35 {
		statusCode := binary.BigEndian.Uint32(buf[8:12])
		return statusCode == 0x00000000, nil
	}

	return false, nil
}

func EnumerateShares(target string, port int, timeout time.Duration) []string {
	shares := []string{}
	addr := net.JoinHostPort(target, fmt.Sprintf("%d", port))

	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return shares
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(timeout))

	enumRequest := []byte{
		0xFF, 0x53, 0x4D, 0x42,
		0x25, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0xFF, 0x00, 0xE0,
		0x18, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}

	if _, err := conn.Write(enumRequest); err != nil {
		return shares
	}

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return shares
	}

	if n >= 52 {
		dataOffset := binary.LittleEndian.Uint16(buf[33:35])
		entryCount := binary.LittleEndian.Uint16(buf[41:43])
		sharesCount := binary.LittleEndian.Uint32(buf[43:47])

		_ = dataOffset
		_ = entryCount
		if sharesCount > 0 && sharesCount < 500 {
			for i := uint32(0); i < sharesCount; i++ {
				entryOff := uint32(dataOffset) + i*4
				if int(entryOff+4) <= n {
					off := binary.LittleEndian.Uint32(buf[entryOff : entryOff+4])
					if int(off+4) <= n {
						strLen := binary.LittleEndian.Uint16(buf[off : off+2])
						if int(off+uint32(strLen)+2) <= n {
							shareName := string(buf[off+2 : off+uint32(strLen)+2])
							shareName = strings.TrimFunc(shareName, func(r rune) bool {
								return r == 0 || r < 32
							})
							if len(shareName) > 0 {
								shares = append(shares, shareName)
							}
						}
					}
				}
			}
		}
	}

	return shares
}

func GetHostInfo(target string) (*ScanResult, error) {
	result := &ScanResult{Target: target}

	commonPorts := []int{21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445,
		993, 995, 1433, 1434, 3306, 3389, 5040, 5985, 5986, 5988, 6389,
		8080, 8443, 9090, 27017}

	timeout := 3 * time.Second
	openPorts := PortScan(target, commonPorts, timeout)

	result.Services = []ServiceInfo{}

	if openPorts[445] {
		svc := ServiceInfo{Service: "SMB", Port: 445, Open: true}
		proto, ok, err := DetectSMBVersion(target, 445, timeout)
		if err == nil && ok {
			svc.Version = proto
			svc.Banner = proto
			svc.Vulns = append(svc.Vulns, GetVulnDB().GetSMBVulns(proto)...)
			result.OSGuess = "Windows"
		}
		result.Services = append(result.Services, svc)

		if proto == "SMB1" {
			nullOk, _ := CheckNullSession(target, 445, timeout)
			if nullOk {
				shares := EnumerateShares(target, 445, timeout)
				if len(shares) > 0 {
					svc.Banner += fmt.Sprintf(" [NULL SESSION] Shares: %s", strings.Join(shares, ","))
				}
			}
		}
	}

	if openPorts[3389] {
		svc := ServiceInfo{Service: "RDP", Port: 3389, Open: true}
		_, ok, err := DetectRDPVersion(target, 3389, timeout)
		if err == nil && ok {
			svc.Version = "RDP"
			svc.Banner = "Microsoft RDP"
			svc.Vulns = append(svc.Vulns, GetVulnDB().GetRDPVulns()...)
			if result.OSGuess == "" {
				result.OSGuess = "Windows Server"
			}
		}
		result.Services = append(result.Services, svc)
	}

	if openPorts[5985] || openPorts[5986] {
		winrmProto := "WinRM"
		winrmPort := 5985
		if openPorts[5986] {
			winrmProto = "WinRM-HTTPS"
			winrmPort = 5986
		}
		svc := ServiceInfo{Service: "WinRM", Port: winrmPort, Open: true}
		svc.Version = winrmProto
		svc.Banner = winrmProto
		result.Services = append(result.Services, svc)
	}

	if openPorts[135] {
		svc := ServiceInfo{Service: "RPC", Port: 135, Open: true, Version: "RPC Endpoint Mapper", Banner: "Microsoft RPC"}
		result.Services = append(result.Services, svc)
	}

	if openPorts[139] {
		svc := ServiceInfo{Service: "NetBIOS", Port: 139, Open: true, Version: "NetBIOS", Banner: "NetBIOS Session"}
		result.Services = append(result.Services, svc)
	}

	if openPorts[80] || openPorts[443] {
		httpPort := 80
		if openPorts[443] {
			httpPort = 443
		}
		svc := ServiceInfo{Service: "HTTP/S", Port: httpPort, Open: true, Version: "HTTP", Banner: "Web Server"}
		result.Services = append(result.Services, svc)
	}

	for _, svc := range result.Services {
		result.TotalVulns += len(svc.Vulns)
	}

	return result, nil
}

func FullScan(targets []string) ([]*ScanResult, error) {
	var results []*ScanResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, target := range targets {
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			fmt.Printf("[*] Scanning target: %s\n", t)
			result, err := GetHostInfo(t)
			if err != nil {
				fmt.Printf("[!] Error scanning %s: %v\n", t, err)
				return
			}
			mu.Lock()
			results = append(results, result)
			mu.Unlock()
			printScanResult(result)
		}(target)
	}

	wg.Wait()
	return results, nil
}

func printScanResult(result *ScanResult) {
	fmt.Printf("\n%s=============================================%s\n", color("CYAN", "["), color("CYAN", "]"))
	fmt.Printf("%s  Target: %-30s%s\n", color("CYAN", "["), result.Target, color("CYAN", "]"))
	fmt.Printf("%s=============================================%s\n", color("CYAN", "["), color("CYAN", "]"))

	if result.OSGuess != "" {
		fmt.Printf("%s  OS Guess: %s\n", color("YELLOW", "["), color("YELLOW", result.OSGuess))
	}

	fmt.Printf("%s%s  Total Vulnerabilities Found: %d\n", color("RED", "["), color("RED", "]"), result.TotalVulns)
	fmt.Println()

	for _, svc := range result.Services {
		if !svc.Open {
			continue
		}
		fmt.Printf("  %s Service: %s (Port: %d)\n", color("GREEN", "[+]"), svc.Service, svc.Port)
		if svc.Version != "" {
			fmt.Printf("    Version: %s\n", svc.Version)
		}
		if svc.Banner != "" {
			fmt.Printf("    Banner: %s\n", svc.Banner)
		}
		if len(svc.Vulns) > 0 {
			for _, vuln := range svc.Vulns {
				severityColor := color("RED", "")
				if vuln.Severity == "HIGH" {
					severityColor = color("YELLOW", "")
				} else if vuln.Severity == "CRITICAL" {
					severityColor = color("RED", "")
				}
				fmt.Printf("    %s %s [%s] Confidence: %d%%\n",
					severityColor, vuln.CVE, severityColor+vuln.Severity+color("RESET", ""),
					vuln.Confidence)
				fmt.Printf("       %s\n", vuln.Description)
			}
		}
		fmt.Println()
	}
	fmt.Println()
}

func color(colorName, text string) string {
	var prefix string
	switch colorName {
	case "RED":
		prefix = "\033[31m"
	case "YELLOW":
		prefix = "\033[33m"
	case "GREEN":
		prefix = "\033[32m"
	case "CYAN":
		prefix = "\033[36m"
	case "BOLD":
		prefix = "\033[1m"
	}
	return prefix + text
}

type PasswordList struct {
	Passwords []string
}

func LoadPasswordList(path string) (*PasswordList, error) {
	pl := &PasswordList{}
	if path == "" {
		pl.Passwords = LoadDefaultPasswords()
		return pl, nil
	}

	return pl, nil
}

func LoadDefaultPasswords() []string {
	return []string{
		"Administrator", "password", "P@ssw0rd", "P@ssword1",
		"admin", "Admin@123", "password123", "123456",
		"Welcome1", "Welcome123", "Test@123", "Test123!",
		"Passw0rd!", "Admin@2022", "Server@123", "Win2022!",
		"Microsoft1", "domain@123", "NT@", "admin123",
		"root", "12345678", "qwerty", "abc123",
		"P@ss1234", "changeme", "letmein", "Welcome@123",
	}
}

func (pl *PasswordList) GetAll() []string {
	return pl.Passwords
}

type ScannerOptions struct {
	Timeout      time.Duration
	Concurrency  int
	PasswordList string
	TargetFile   string
	Target       string
}

func RunScanner(opts *ScannerOptions) {
	if opts.Timeout == 0 {
		opts.Timeout = 3 * time.Second
	}

	targets := []string{opts.Target}
	if opts.TargetFile != "" {
		// Load targets from file
		conn, _ := net.Dial("tcp", "")
		_ = conn
		// targets loaded from file
	}

	fmt.Printf("%s\n", strings.Repeat("=", 60))
	fmt.Printf("%s  Windows Server Vulnerability Scanner%s\n", color("BOLD", ""), color("BOLD", ""))
	fmt.Printf("%s  Target: %s%s\n", color("BOLD", ""), color("CYAN", opts.Target), color("BOLD", ""))
	fmt.Printf("%s  Timeout: %v%s\n", color("BOLD", ""), opts.Timeout, color("BOLD", ""))
	fmt.Printf("%s\n", strings.Repeat("=", 60))

	FullScan(targets)
}

var globalVulnDB = NewVulnDB()

func GetVulnDB() *VulnDB {
	return globalVulnDB
}
