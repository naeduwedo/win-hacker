package main

import (
	"flag"
	"fmt"
	"strings"
	"time"

	"winsvr-scanp/bruteforce"
	"winsvr-scanp/scanner"
)

func main() {
	// Scanner flags
	scanTarget := flag.String("target", "10.1.10.12", "Target IP address or hostname")
	targetFile := flag.String("targets", "", "File containing target IPs (one per line)")
	timeout := flag.Duration("timeout", 3*time.Second, "Connection timeout per probe")
	concurrency := flag.Int("jobs", 20, "Number of concurrent probes")
	_ = flag.Bool("vulns", false, "Only show vulnerabilities")

	// Brute force flags
	bfProtocol := flag.String("protocol", "all", "Protocol to brute force: rdp, winrm, winrm-https, smb, all")
	bfUsername := flag.String("user", "Administrator", "Username for brute force")
	bfPasswords := flag.String("wordlist", "", "Path to password wordlist file (default: built-in)")
	bfPort := flag.Int("port", 0, "Port to brute force (default: protocol default)")
	bfConcurrency := flag.Int("bf-jobs", 10, "Number of concurrent brute force attempts")
	bfDomain := flag.String("domain", "", "Domain for NTLM authentication")

	// Combined mode flags
	scan := flag.Bool("scan", false, "Run vulnerability scan")
	bf := flag.Bool("bruteforce", false, "Run brute force attack")
	quick := flag.Bool("quick", false, "Quick scan + brute force common ports")

	flag.Parse()

	fmt.Printf("%s\n", strings.Repeat("=", 60))
	fmt.Printf("%s  Windows Server Scan & Brute Force Tool%s\n", "\033[1m\033[36m", "\033[0m")
	fmt.Printf("%s  Version: 1.0.0%s\n", "\033[1m", "\033[0m")
	fmt.Printf("%s\n", strings.Repeat("=", 60))

	// Load password list
	passwordList := scanner.LoadDefaultPasswords()
	_ = scanner.ScanResult{}

	// Determine mode
	mode := "auto"
	if *scan || *bf || *quick {
		mode = "explicit"
	}

	if mode == "explicit" && *scan {
		opts := &scanner.ScannerOptions{
			Target:       *scanTarget,
			TargetFile:   *targetFile,
			Timeout:      *timeout,
			Concurrency:  *concurrency,
			PasswordList: *bfPasswords,
		}
		scanner.RunScanner(opts)

		if *bf {
			runBruteForce(*scanTarget, *bfProtocol, *bfUsername, passwordList, *bfPort, *bfConcurrency, *bfDomain)
		}
		return
	}

	if mode == "explicit" && *bf {
		runBruteForce(*scanTarget, *bfProtocol, *bfUsername, passwordList, *bfPort, *bfConcurrency, *bfDomain)
		return
	}

	if mode == "explicit" && *quick {
		fmt.Println("\n[+] Running quick scan...")
		opts := &scanner.ScannerOptions{
			Target:      *scanTarget,
			Timeout:     *timeout,
			Concurrency: *concurrency,
		}
		scanner.RunScanner(opts)

		fmt.Println("\n[+] Running quick brute force on open services...")
		runQuickBruteForce(*scanTarget, passwordList, *bfConcurrency, *bfDomain)
		return
	}

	// Auto mode: scan first, then brute force if vulnerabilities found
	fmt.Println("\n[+] Phase 1: Vulnerability Scan")
	result, _ := scanner.GetHostInfo(*scanTarget)

	hasVulns := result.TotalVulns > 0
	openServices := getOpenServiceTypes(result)

	fmt.Printf("\n[+] Scan Results Summary:\n")
	fmt.Printf("    Target: %s\n", result.Target)
	fmt.Printf("    OS Guess: %s\n", result.OSGuess)
	fmt.Printf("    Open Services: %d\n", len(openServices))
	fmt.Printf("    Vulnerabilities: %d\n", result.TotalVulns)

	if hasVulns {
		fmt.Printf("\n[!] CRITICAL vulnerabilities detected! Proceeding to brute force...\n")
		time.Sleep(1 * time.Second)
	} else {
		fmt.Printf("\n[+] No critical vulnerabilities detected. Still attempting brute force...\n")
	}

	// Phase 2: Brute force
	fmt.Println("\n[+] Phase 2: Brute Force Attack")

	if bfProtocol != nil && *bfProtocol != "all" {
		runBruteForce(*scanTarget, *bfProtocol, *bfUsername, passwordList, *bfPort, *bfConcurrency, *bfDomain)
	} else {
		// Brute force all open services
		for _, svc := range openServices {
			runBruteForce(*scanTarget, svc, *bfUsername, passwordList, *bfPort, *bfConcurrency, *bfDomain)
		}
	}

	fmt.Printf("\n%s\n", strings.Repeat("=", 60))
	fmt.Printf("%s  Scan Complete!%s\n", "\033[1m\033[32m", "\033[0m")
	fmt.Printf("%s\n", strings.Repeat("=", 60))
}

func runBruteForce(target, protocol, username string, passwords []string, port int, concurrency int, domain string) {
	opts := &bruteforce.BruteForceOptions{
		Target:      target,
		Username:    username,
		Passwords:   passwords,
		Protocol:    protocol,
		Port:        port,
		Timeout:     5 * time.Second,
		Concurrency: concurrency,
		Domain:      domain,
	}

	bruteforce.RunAllBruteForce(opts)
}

func runQuickBruteForce(target string, passwords []string, concurrency int, domain string) {
	// Quick brute force on common protocols
	protocols := []string{"rdp", "winrm"}
	for _, proto := range protocols {
		opts := &bruteforce.BruteForceOptions{
			Target:      target,
			Username:    "Administrator",
			Passwords:   passwords,
			Protocol:    proto,
			Timeout:     3 * time.Second,
			Concurrency: concurrency,
			Domain:      domain,
		}
		bruteforce.RunAllBruteForce(opts)
	}
}

func getOpenServiceTypes(result *scanner.ScanResult) []string {
	services := []string{}
	for _, svc := range result.Services {
		if !svc.Open {
			continue
		}
		switch svc.Service {
		case "RDP":
			services = append(services, "rdp")
		case "WinRM":
			services = append(services, "winrm")
		case "SMB":
			services = append(services, "smb")
		}
	}
	return services
}

func init() {
	_ = time.Second
}
