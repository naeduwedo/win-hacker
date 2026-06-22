package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/process"
	"golang.org/x/sys/windows/registry"
)

// ==================== 数据结构定义 ====================

// Vulnerability 表示一个发现的漏洞
type Vulnerability struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	CVSSScore   string `json:"cvss_score"`
	Category    string `json:"category"`
	Recommendation string `json:"recommendation"`
	IsFixed     bool   `json:"is_fixed"`
	Evidence    string `json:"evidence"`
}

// SystemInfo 表示系统基本信息
type SystemInfo struct {
	OSName           string `json:"os_name"`
	OSVersion        string `json:"os_version"`
	OSBuild          string `json:"os_build"`
	Architecture     string `json:"architecture"`
	Hostname         string `json:"hostname"`
	LastBootTime     string `json:"last_boot_time"`
	InstallDate      string `json:"install_date"`
	TotalMemory      string `json:"total_memory"`
	Processor        string `json:"processor"`
}

// ScanResult 表示完整的扫描结果
type ScanResult struct {
	Timestamp     string         `json:"timestamp"`
	SystemInfo    *SystemInfo    `json:"system_info"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	Summary       *ScanSummary    `json:"summary"`
}

// ScanSummary 表示扫描摘要
type ScanSummary struct {
	TotalVulnerabilities int       `json:"total_vulnerabilities"`
	CriticalCount        int       `json:"critical_count"`
	HighCount            int       `json:"high_count"`
	MediumCount          int       `json:"medium_count"`
	LowCount             int       `json:"low_count"`
	InfoCount            int       `json:"info_count"`
	IsPatched            bool      `json:"is_patched"`
	ScanDuration         string    `json:"scan_duration"`
}

// ==================== 漏洞数据库 ====================

// 常见的 Windows Server 2022 漏洞数据库
var vulnerabilityDB = []Vulnerability{
	{
		ID:           "CVE-2021-44228",
		Title:        "Log4Shell - Apache Log4j RCE",
		Description:  "Apache Log4j2 远程代码执行漏洞",
		Severity:     "Critical",
		CVSSScore:    "10.0",
		Category:     "Application",
		Recommendation: "升级到 Log4j 2.17.1 或更高版本",
	},
	{
		ID:           "CVE-2022-30190",
		Title:        "MSFOLLY - Windows 帮助文件处理漏洞",
		Description:  "Windows 帮助文件 (.chm) 远程代码执行",
		Severity:     "High",
		CVSSScore:    "9.8",
		Category:     "Operating System",
		Recommendation: "安装 KB5014691 及后续补丁",
	},
	{
		ID:           "CVE-2021-34481",
		Title:        "Windows Print Spooler RCE",
		Description:  "Windows 打印后台处理程序远程代码执行",
		Severity:     "Critical",
		CVSSScore:    "7.8",
		Category:     "Service",
		Recommendation: "禁用 Print Spooler 服务或安装 KB5005565",
	},
	{
		ID:           "CVE-2023-36054",
		Title:        "Windows Win32k Elevation of Privilege",
		Description:  "Windows Win32k 特权提升漏洞",
		Severity:     "Critical",
		CVSSScore:    "7.8",
		Category:     "Operating System",
		Recommendation: "安装 KB5029319 及后续补丁",
	},
	{
		ID:           "CVE-2023-23397",
		Title:     "Microsoft Outlook Remote Code Execution",
		Description: "Outlook 远程代码执行漏洞",
		Severity:  "High",
		CVSSScore: "7.8",
		Category:  "Application",
		Recommendation: "安装 KB5021145 及后续补丁",
	},
	{
		ID:           "CVE-2021-34527",
		Title:        "PrintNightmare - Windows Spooler RCE",
		Description:  "Windows 打印后台处理程序远程代码执行",
		Severity:     "Critical",
		CVSSScore:    "8.8",
		Category:     "Service",
		Recommendation: "安装 KB5004945 或 KB5005568",
	},
	{
		ID:           "CVE-2022-3796",
		Title:        "Windows TCP/IP Denial of Service",
		Description:  "Windows TCP/IP 拒绝服务漏洞",
		Severity:     "Medium",
		CVSSScore:    "5.5",
		Category:     "Operating System",
		Recommendation: "安装 KB5016611 及后续补丁",
	},
	{
		ID:           "CVE-2023-28252",
		Title:        "Windows SMB Server Elevation of Privilege",
		Description:  "SMB 服务器特权提升漏洞",
		Severity:     "High",
		CVSSScore:    "7.8",
		Category:     "Network Service",
		Recommendation: "安装 KB5024440 及后续补丁",
	},
	{
		ID:           "CVE-2023-36053",
		Title:        "Windows Win32k Elevation of Privilege (2)",
		Description:  "第二个 Win32k 特权提升漏洞",
		Severity:     "High",
		CVSSScore:    "7.8",
		Category:     "Operating System",
		Recommendation: "安装 KB5029319 及后续补丁",
	},
	{
		ID:           "CVE-2022-30134",
		Title:        "Windows 帮助中心漏洞",
		Description:  "Windows 帮助中心远程代码执行",
		Severity:     "High",
		CVSSScore:    "8.8",
		Category:     "Operating System",
		Recommendation: "安装 KB5014691 及后续补丁",
	},
	{
		ID:           "CVE-2021-42287",
		Title:        "Windows Print Spooler RCE (2)",
		Description:  "第二个打印后台处理程序远程代码执行",
		Severity:     "Critical",
		CVSSScore:    "7.8",
		Category:     "Service",
		Recommendation: "安装 KB5006665 或 KB5007186",
	},
	{
		ID:           "CVE-2023-36038",
		Title:        "Windows Win32k Elevation of Privilege (3)",
		Description:  "第三个 Win32k 特权提升漏洞",
		Severity:     "High",
		CVSSScore:    "7.8",
		Category:     "Operating System",
		Recommendation: "安装 KB5029215 及后续补丁",
	},
	{
		ID:           "CVE-2022-41040",
		Title:        "Windows Remote Desktop Services Elevation of Privilege",
		Description:  "远程桌面服务特权提升漏洞",
		Severity:     "Critical",
		CVSSScore:    "7.8",
		Category:     "Service",
		Recommendation: "安装 KB5018487 及后续补丁",
	},
	{
		ID:           "CVE-2022-41048",
		Title:        "Windows Remote Desktop Services RCE",
		Description:  "远程桌面服务远程代码执行漏洞",
		Severity:     "Critical",
		CVSSScore:    "8.8",
		Category:     "Service",
		Recommendation: "安装 KB5018487 及后续补丁",
	},
	{
		ID:           "CVE-2023-28235",
		Title:        "Windows Print Spooler RCE (4)",
		Description:  "第四个打印后台处理程序远程代码执行",
		Severity:     "High",
		CVSSScore:    "7.8",
		Category:     "Service",
		Recommendation: "安装 KB5024440 及后续补丁",
	},
	{
		ID:           "CVE-2021-1675",
		Title:        "PrintNightmare - Windows Spooler RCE (2)",
		Description:  "第二个 PrintNightmare 漏洞",
		Severity:     "Critical",
		CVSSScore:    "8.8",
		Category:     "Service",
		Recommendation: "安装 KB5004945 或 KB5005568",
	},
	{
		ID:           "CVE-2022-21967",
		Title:        "Windows SMB Server Elevation of Privilege",
		Description:  "SMB 服务器特权提升漏洞",
		Severity:     "High",
		CVSSScore:    "7.8",
		Category:     "Network Service",
		Recommendation: "安装 KB5014691 及后续补丁",
	},
	{
		ID:           "CVE-2023-21767",
		Title:        "Microsoft Office Elevation of Privilege",
		Description:  "Microsoft Office 特权提升漏洞",
		Severity:     "Medium",
		CVSSScore:    "5.5",
		Category:     "Application",
		Recommendation: "安装 KB5002722 及后续补丁",
	},
	{
		ID:           "CVE-2023-29357",
		Title:        "Windows TCP/IP Denial of Service (2)",
		Description:  "第二个 TCP/IP 拒绝服务漏洞",
		Severity:     "Medium",
		CVSSScore:    "5.5",
		Category:     "Operating System",
		Recommendation: "安装 KB5027397 及后续补丁",
	},
	{
		ID:           "CVE-2023-36020",
		Title:        "Windows SMBv3 Server Denial of Service",
		Description:  "SMBv3 服务器拒绝服务漏洞",
		Severity:     "Medium",
		CVSSScore:    "7.5",
		Category:     "Network Service",
		Recommendation: "安装 KB5027397 及后续补丁",
	},
	{
		ID:           "CVE-2023-36563",
		Title:        "Windows Print Spooler RCE (5)",
		Description:  "第五个打印后台处理程序远程代码执行",
		Severity:     "High",
		CVSSScore:    "7.8",
		Category:     "Service",
		Recommendation: "安装 KB5029215 及后续补丁",
	},
	{
		ID:           "CVE-2022-3602",
		Title:        "Windows Win32k Elevation of Privilege",
		Description:  "另一个 Win32k 特权提升漏洞",
		Severity:     "High",
		CVSSScore:    "7.8",
		Category:     "Operating System",
		Recommendation: "安装 KB5019959 及后续补丁",
	},
	{
		ID:           "CVE-2023-23394",
		Title:        "Microsoft Outlook Remote Code Execution (2)",
		Description:  "第二个 Outlook 远程代码执行漏洞",
		Severity:     "High",
		CVSSScore:    "8.8",
		Category:     "Application",
		Recommendation: "安装 KB5021145 及后续补丁",
	},
	{
		ID:           "CVE-2023-21768",
		Title:        "Microsoft Office Elevation of Privilege (2)",
		Description:  "第二个 Microsoft Office 特权提升漏洞",
		Severity:     "Medium",
		CVSSScore:    "5.5",
		Category:     "Application",
		Recommendation: "安装 KB5002722 及后续补丁",
	},
	{
		ID:           "CVE-2022-30135",
		Title:        "Windows 帮助中心漏洞 (2)",
		Description:  "第二个 Windows 帮助中心远程代码执行",
		Severity:     "High",
		CVSSScore:    "8.8",
		Category:     "Operating System",
		Recommendation: "安装 KB5014691 及后续补丁",
	},
	{
		ID:           "CVE-2023-23395",
		Title:        "Microsoft Outlook Remote Code Execution (3)",
		Description:  "第三个 Outlook 远程代码执行漏洞",
		Severity:     "High",
		CVSSScore:    "8.8",
		Category:     "Application",
		Recommendation: "安装 KB5021145 及后续补丁",
	},
	{
		ID:           "CVE-2023-24880",
		Title:        "Microsoft Outlook Remote Code Execution (4)",
		Description:  "第四个 Outlook 远程代码执行漏洞",
		Severity:     "High",
		CVSSScore:    "8.8",
		Category:     "Application",
		Recommendation: "安装 KB5023835 及后续补丁",
	},
	{
		ID:           "CVE-2023-23396",
		Title:        "Microsoft Outlook Remote Code Execution (5)",
		Description:  "第五个 Outlook 远程代码执行漏洞",
		Severity:     "High",
		CVSSScore:    "8.8",
		Category:     "Application",
		Recommendation: "安装 KB5023835 及后续补丁",
	},
	{
		ID:           "CVE-2023-21769",
		Title:        "Microsoft Office Elevation of Privilege (3)",
		Description:  "第三个 Microsoft Office 特权提升漏洞",
		Severity:     "Medium",
		CVSSScore:    "5.5",
		Category:     "Application",
		Recommendation: "安装 KB5023835 及后续补丁",
	},
	{
		ID:           "CVE-2023-29362",
		Title:        "Microsoft Office Elevation of Privilege (4)",
		Description:  "第四个 Microsoft Office 特权提升漏洞",
		Severity:     "Medium",
		CVSSScore:    "5.5",
		Category:     "Application",
		Recommendation: "安装 KB5023835 及后续补丁",
	},
}

// ==================== 系统信息获取 ====================

// getSystemInfo 获取系统基本信息
func getSystemInfo() *SystemInfo {
	info := &SystemInfo{}

	// 获取主机名
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}
	info.Hostname = hostname

	// 获取操作系统信息通过命令
	osName, osVersion, osBuild := getOSInfo()
	info.OSName = osName
	info.OSVersion = osVersion
	info.OSBuild = osBuild

	// 获取架构
	info.Architecture = getArchitecture()

	// 获取启动时间和安装日期
	info.LastBootTime = getLastBootTime()
	info.InstallDate = getInstallDate()

	// 获取内存信息
	info.TotalMemory = getTotalMemory()

	// 获取处理器信息
	info.Processor = getProcessor()

	return info
}

// getOSInfo 通过 wmic 命令获取操作系统信息
func getOSInfo() (string, string, string) {
	var osName, osVersion, osBuild string

	cmd := "wmic os get Caption, Version, BuildNumber /value"
	output, err := execCommand(cmd)
	if err != nil {
		log.Printf("Warning: Failed to get OS info: %v", err)
		return "Windows", "Unknown", "Unknown"
	}

	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Caption=") {
			osName = strings.TrimPrefix(line, "Caption=")
		} else if strings.HasPrefix(line, "Version=") {
			osVersion = strings.TrimPrefix(line, "Version=")
		} else if strings.HasPrefix(line, "BuildNumber=") {
			osBuild = strings.TrimPrefix(line, "BuildNumber=")
		}
	}

	return osName, osVersion, osBuild
}

// getArchitecture 获取系统架构
func getArchitecture() string {
	cmd := "wmic os get OSArchitecture /value"
	output, err := execCommand(cmd)
	if err != nil {
		return "Unknown"
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "OSArchitecture=") {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "OSArchitecture="))
		}
	}
	return "Unknown"
}

// getLastBootTime 获取最后启动时间
func getLastBootTime() string {
	cmd := "wmic os get LastBootUpTime /value"
	output, err := execCommand(cmd)
	if err != nil {
		return "Unknown"
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "LastBootUpTime=") {
			bootTime := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "LastBootUpTime="))
			if len(bootTime) >= 14 {
				// WMI 格式: YYYYMMDDHHmmSS.ffffff+ZZZ
				return fmt.Sprintf("%s-%s-%s %s:%s:%s",
					bootTime[0:4], bootTime[4:6], bootTime[6:8],
					bootTime[8:10], bootTime[10:12], bootTime[12:14])
			}
			return bootTime
		}
	}
	return "Unknown"
}

// getInstallDate 获取系统安装日期
func getInstallDate() string {
	cmd := "wmic os get InstallDate /value"
	output, err := execCommand(cmd)
	if err != nil {
		return "Unknown"
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "InstallDate=") {
			installDate := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "InstallDate="))
			if len(installDate) >= 14 {
				return fmt.Sprintf("%s-%s-%s %s:%s:%s",
					installDate[0:4], installDate[4:6], installDate[6:8],
					installDate[8:10], installDate[10:12], installDate[12:14])
			}
			return installDate
		}
	}
	return "Unknown"
}

// getTotalMemory 获取总内存
func getTotalMemory() string {
	cmd := "wmic computersystem get TotalPhysicalMemory /value"
	output, err := execCommand(cmd)
	if err != nil {
		return "Unknown"
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "TotalPhysicalMemory=") {
			memStr := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "TotalPhysicalMemory="))
			if mem, err := strconv.ParseFloat(memStr, 64); err == nil {
				gb := mem / (1024 * 1024 * 1024)
				return fmt.Sprintf("%.2f GB", gb)
			}
			return memStr
		}
	}
	return "Unknown"
}

// getProcessor 获取处理器信息
func getProcessor() string {
	cmd := "wmic cpu get Name /value"
	output, err := execCommand(cmd)
	if err != nil {
		return "Unknown"
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Name=") {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "Name="))
		}
	}
	return "Unknown"
}

// ==================== 补丁检查 ====================

// getInstalledPatches 获取已安装的补丁
func getInstalledPatches() ([]string, error) {
	cmd := "wmic qfe get HotFixID, InstalledOn, Caption /format:list"
	output, err := execCommand(cmd)
	if err != nil {
		return nil, fmt.Errorf("failed to get installed patches: %v", err)
	}

	var patches []string
	currentPatch := ""
	var installedOn string
	var caption string

	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "HotFixID=") {
			if currentPatch != "" {
				patches = append(patches, currentPatch)
			}
			currentPatch = strings.TrimPrefix(line, "HotFixID=")
			_ = installedOn
			_ = caption
		} else if strings.HasPrefix(line, "InstalledOn=") {
				installedOn = strings.TrimPrefix(line, "InstalledOn=")
		} else if strings.HasPrefix(line, "Caption=") {
			caption = strings.TrimPrefix(line, "Caption=")
		}
	}
	if currentPatch != "" {
		patches = append(patches, currentPatch)
	}

	return patches, nil
}

// isPatchInstalled 检查特定补丁是否已安装
func isPatchInstalled(patchID string, installedPatches []string) bool {
	for _, patch := range installedPatches {
		if strings.EqualFold(patch, patchID) {
			return true
		}
	}
	return false
}

// ==================== 服务检查 ====================

// checkCriticalServices 检查关键服务状态
func checkCriticalServices() []Vulnerability {
	var vulns []Vulnerability

	// 检查 Print Spooler 服务
	spooledState, err := getServiceState("Spooler")
	if err == nil && strings.EqualFold(spooledState, "running") {
		// 检查注册表看看是否禁用了网络打印
		netSpoolDisabled := checkRegistry("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Providers\\Lan Man Print Services\\SMB", "DisableSpooler", "DWORD")
		if netSpoolDisabled == "0" || netSpoolDisabled == "" {
			vulns = append(vulns, Vulnerability{
				ID:           "SVC-001",
				Title:        "Print Spooler 服务正在运行",
				Description:  "Print Spooler 服务存在多个远程代码执行漏洞 (PrintNightmare 系列)",
				Severity:     "High",
				CVSSScore:    "7.8",
				Category:     "Service",
				Recommendation: "如果不需要网络打印，请禁用 Spooler 服务或安装最新补丁",
				IsFixed:      false,
				Evidence:     "服务 'Spooler' 状态: running, 网络打印未禁用",
			})
		}
	}

	// 检查 Remote Desktop Services
	rdpState, err := getServiceState("TermService")
	if err == nil && strings.EqualFold(rdpState, "running") {
		rdpPort := checkRegistry("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "PortNumber", "DWORD")
		if rdpPort == "3389" || rdpPort == "" {
			vulns = append(vulns, Vulnerability{
				ID:           "SVC-002",
				Title:        "远程桌面服务使用默认端口",
				Description:  "Remote Desktop Services 使用默认端口 3389，易受攻击",
				Severity:     "Medium",
				CVSSScore:    "5.0",
				Category:     "Service",
				Recommendation: "将 RDP 端口更改为非默认端口并启用网络级别身份验证 (NLA)",
				IsFixed:      false,
				Evidence:     "RDP 端口: 3389",
			})
		}
	}

	// 检查 WebClient 服务
	webClientState, err := getServiceState("WebClient")
	if err == nil && strings.EqualFold(webClientState, "running") {
		vulns = append(vulns, Vulnerability{
			ID:           "SVC-003",
			Title:        "WebClient 服务正在运行",
			Description:  "WebClient 服务存在多个远程代码执行漏洞",
			Severity:     "Medium",
			CVSSScore:    "5.0",
			Category:     "Service",
			Recommendation: "如果不使用 WebDAV，请禁用 WebClient 服务",
			IsFixed:      false,
			Evidence:     "服务 'WebClient' 状态: running",
		})
	}

	// 检查 SNMP 服务
	snmpState, err := getServiceState("SNMP")
	if err == nil && strings.EqualFold(snmpState, "running") {
		snmpCommunity := checkRegistry("HKLM\\SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters\\ValidCommunities", "2", "DWORD")
		if snmpCommunity == "4" || snmpCommunity == "" {
			// 公共社区字符串 "public"
			vulns = append(vulns, Vulnerability{
				ID:           "SVC-004",
				Title:        "SNMP 服务使用公共社区字符串",
				Description:  "SNMP 服务使用公共社区字符串 'public'",
				Severity:     "Medium",
				CVSSScore:    "5.0",
				Category:     "Service",
				Recommendation: "更改 SNMP 社区字符串或使用 SNMPv3",
				IsFixed:      false,
				Evidence:     "SNMP 服务状态: running, 社区字符串: public",
			})
		}
	}

	return vulns
}

// getServiceState 获取服务状态
func getServiceState(serviceName string) (string, error) {
	cmd := fmt.Sprintf("wmic service where name='%s' get State /value", serviceName)
	output, err := execCommand(cmd)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "State=") {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "State=")), nil
		}
	}
	return "unknown", fmt.Errorf("service not found: %s", serviceName)
}

// ==================== 注册表检查 ====================

// checkRegistry 检查注册表值
func checkRegistry(keyPath string, valueName string, valueType string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()

	switch valueType {
	case "DWORD":
		val, _, err := k.GetIntegerValue(valueName)
		if err != nil {
			return ""
		}
		return fmt.Sprintf("%d", val)
	case "STRING":
		val, _, err := k.GetStringValue(valueName)
		if err != nil {
			return ""
		}
		return val
	default:
		val, _, err := k.GetStringValue(valueName)
		if err != nil {
			return ""
		}
		return val
	}
}

// checkSecuritySettings 检查安全设置
func checkSecuritySettings() []Vulnerability {
	var vulns []Vulnerability

	// 检查 SMBv1
	_ = checkRegistry("HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", "DisableDomainCreds", "DWORD")
	// 更直接的方式检查 SMBv1
	cmd := "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\MRxSmb10 /v Start"
	output, err := execCommand(cmd)
	if err == nil && strings.Contains(output, "0x3") {
		vulns = append(vulns, Vulnerability{
			ID:           "REG-001",
			Title:        "SMBv1 协议已启用",
			Description:  "SMBv1 协议存在永恒之蓝等严重漏洞",
			Severity:     "High",
			CVSSScore:    "7.5",
			Category:     "Network Service",
			Recommendation: "禁用 SMBv1 协议: sc config mrxsmb10 start=disabled",
			IsFixed:      false,
			Evidence:     "SMBv1 驱动状态: started",
		})
	}

	// 检查 SMB 签名要求
	smbSigning := checkRegistry("HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "RequireSecuritySignature", "DWORD")
	if smbSigning == "0" || smbSigning == "" {
		vulns = append(vulns, Vulnerability{
			ID:           "REG-002",
			Title:        "SMB 签名未强制要求",
			Description:  "SMB 通信未强制签名，易受中间人攻击",
			Severity:     "Medium",
			CVSSScore:    "4.3",
			Category:     "Network Service",
			Recommendation: "启用 SMB 签名: Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name RequireSecuritySignature -Value 1",
			IsFixed:      false,
			Evidence:     "RequireSecuritySignature: " + smbSigning,
		})
	}

	// 检查 NLA (网络级别身份验证)
	rdpNLA := checkRegistry("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "UserAuthentication", "DWORD")
	if rdpNLA == "0" || rdpNLA == "" {
		vulns = append(vulns, Vulnerability{
			ID:           "REG-003",
			Title:        "RDP 未启用网络级别身份验证",
			Description:  "远程桌面未启用 NLA，易受中间人攻击和 BlueKeep 等漏洞利用",
			Severity:     "Medium",
			CVSSScore:    "5.0",
			Category:     "Network Service",
			Recommendation: "启用 NLA: Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1",
			IsFixed:      false,
			Evidence:     "UserAuthentication: " + rdpNLA,
		})
	}

	// 检查弱哈希算法
	nlaNTLM := checkRegistry("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "LmCompatibilityLevel", "DWORD")
	if nlaNTLM == "1" || nlaNTLM == "2" || nlaNTLM == "3" {
		vulns = append(vulns, Vulnerability{
			ID:           "REG-004",
			Title:        "NTLM 兼容级别较低",
			Description:  "系统允许发送 LM/NTLMv1 哈希，易受重放攻击",
			Severity:     "Medium",
			CVSSScore:    "5.0",
			Category:     "Authentication",
			Recommendation: "设置 LmCompatibilityLevel=5 以仅发送 NTLMv2 响应",
			IsFixed:      false,
			Evidence:     "LmCompatibilityLevel: " + nlaNTLM,
		})
	}

	// 检查 Windows 防火墙
	firewallEnabled := checkRegistry("HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile", "EnableFirewall", "DWORD")
	if firewallEnabled == "0" || firewallEnabled == "" {
		// 检查默认配置
		cmd2 := "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile /v EnableFirewall"
		output2, err2 := execCommand(cmd2)
		if err2 == nil && strings.Contains(output2, "0x0") {
			vulns = append(vulns, Vulnerability{
				ID:           "REG-005",
				Title:        "域防火墙已禁用",
				Description:  "域网络的 Windows 防火墙已禁用",
				Severity:     "Medium",
				CVSSScore:    "5.0",
				Category:     "Network Security",
				Recommendation: "启用 Windows 防火墙",
				IsFixed:      false,
				Evidence:     "DomainProfile EnableFirewall: 0",
			})
		}
	}

	// 检查自动更新
	autoUpdate := checkRegistry("HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU", "NoAutoUpdate", "DWORD")
	if autoUpdate == "1" || autoUpdate == "" {
		vulns = append(vulns, Vulnerability{
			ID:           "REG-006",
			Title:        "Windows 自动更新可能已禁用",
			Description:  "系统可能未自动安装安全更新",
			Severity:     "Low",
			CVSSScore:    "3.0",
			Category:     "Update Management",
			Recommendation: "启用 Windows 自动更新以确保及时获取安全补丁",
			IsFixed:      false,
			Evidence:     "NoAutoUpdate: " + autoUpdate,
		})
	}

	// 检查空密码登录
	emptyPassword := checkRegistry("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "LimitBlankPasswordUse", "DWORD")
	if emptyPassword == "0" || emptyPassword == "" {
		vulns = append(vulns, Vulnerability{
			ID:           "REG-007",
			Title:        "允许空密码登录",
			Description:  "网络上的空密码账户可以登录",
			Severity:     "Low",
			CVSSScore:    "3.0",
			Category:     "Authentication",
			Recommendation: "设置 LimitBlankPasswordUse=1 以禁止空密码网络登录",
			IsFixed:      false,
			Evidence:     "LimitBlankPasswordUse: " + emptyPassword,
		})
	}

	return vulns
}

// ==================== 端口检查 ====================

// checkOpenPorts 检查常见高危端口
func checkOpenPorts() []Vulnerability {
	var vulns []Vulnerability

	cmd := "netstat -ano | findstr LISTENING"
	output, err := execCommand(cmd)
	if err != nil {
		return nil
	}

	openPorts := make(map[int]bool)
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// 解析 netstat 输出: Proto  Local Address  Foreign Address  State  PID
		parts := strings.Fields(line)
		if len(parts) >= 4 {
			addrParts := strings.Split(parts[1], ":")
			if len(addrParts) >= 2 {
				portStr := addrParts[len(addrParts)-1]
				if port, err := strconv.Atoi(portStr); err == nil {
					openPorts[port] = true
				}
			}
		}
	}

	// 检查高危端口
	highRiskPorts := map[int]struct {
		name string
		severity string
		recommendation string
	}{
		21:   {"FTP", "Medium", "使用 SFTP 或 FTPS 替代"},
		23:   {"Telnet", "Medium", "使用 SSH 替代 Telnet"},
		135:  {"RPC", "Medium", "限制 RPC 访问范围"},
		139:  {"NetBIOS", "Medium", "在非域环境中禁用 NetBIOS over TCP/IP"},
		445:  {"SMB", "Low", "确保 SMB 签名已启用"},
		3389: {"RDP", "Medium", "限制 RDP 访问范围并启用 NLA"},
		5985: {"WinRM HTTP", "Medium", "使用 WinRM HTTPS (5986)"},
		5986: {"WinRM HTTPS", "Info", "无"},
		80:   {"HTTP", "Low", "考虑重定向到 HTTPS"},
		443:  {"HTTPS", "Info", "无"},
	}

	for port, info := range highRiskPorts {
		if openPorts[port] {
			if info.recommendation != "无" {
				vulns = append(vulns, Vulnerability{
					ID:           fmt.Sprintf("PORT-%d", port),
					Title:        fmt.Sprintf("高危端口 %d 开放 (%s)", port, info.name),
					Description:  fmt.Sprintf("端口 %d (%s) 处于监听状态", port, info.name),
					Severity:     info.severity,
					CVSSScore:    "",
					Category:     "Network",
					Recommendation: info.recommendation,
					IsFixed:      false,
					Evidence:     fmt.Sprintf("端口 %d 处于 LISTENING 状态", port),
				})
			}
		}
	}

	return vulns
}

// ==================== 进程检查 ====================

// checkSuspiciousProcesses 检查可疑进程
func checkSuspiciousProcesses() []Vulnerability {
	var vulns []Vulnerability

	// 使用 gopsutil 获取进程列表
	processes, err := process.Processes()
	if err != nil {
		return nil
	}

	suspiciousNames := map[string]struct {
		severity     string
		description  string
		recommendation string
	}{
		"mshta.exe":          {"Medium", "MSHTA 可用于执行任意代码", "限制 MSHTA 执行权限"},
		"certutil.exe":       {"Medium", "CertUtil 可下载和执行任意文件", "限制 CertUtil 下载权限"},
		"bitsadmin.exe":      {"Medium", "BitsAdmin 可用于后台下载和上传", "限制 BitsAdmin 使用"},
		"regsvr32.exe":       {"Medium", "RegSvR32 可用于加载 DLL 执行代码", "使用 AppLocker 限制"},
		"msiexec.exe":        {"Low", "MSIExec 可用于安装和提取 MSI 包", "监控 MSI 安装操作"},
		"powershell.exe":     {"Low", "PowerShell 可用于执行任意脚本", "启用 PowerShell 脚本日志记录"},
		"wscript.exe":        {"Medium", "WScript 可执行 VBScript/JS 脚本", "限制 WScript 执行权限"},
		"cscript.exe":        {"Medium", "CScript 可执行 VBScript/JS 脚本", "限制 CScript 执行权限"},
		"rundll32.exe":       {"Medium", "Rundll32 可加载 DLL 执行代码", "使用 AppLocker 限制"},
		"cmd.exe":            {"Low", "命令提示符可用于执行任意命令", "限制 cmd.exe 执行权限"},
		"wmic.exe":           {"Medium", "WMIC 可用于执行 WMI 查询和命令", "限制 WMIC 使用"},
		"dnscmd.exe":         {"Medium", "DnsCmd 可用于配置 DNS", "监控 DNS 配置更改"},
		"ntdsutil.exe":       {"Medium", "Ntdsutil 可用于 AD 数据库操作", "限制 Ntdsutil 使用"},
		"sqlcmd.exe":         {"Medium", "SQLCmd 可执行 SQL 命令", "监控 SQL 执行"},
		"xcopy.exe":          {"Low", "XCopy 可复制文件", "监控文件复制操作"},
		"robocopy.exe":       {"Low", "RoboCopy 可复制大量文件", "监控文件复制操作"},
		"vssadmin.exe":       {"Medium", "VSSAdmin 可管理卷影副本", "监控卷影副本操作"},
		"bcdedit.exe":        {"Medium", "BcdEdit 可引导配置", "监控引导配置更改"},
	}

	for _, proc := range processes {
		exePath, err := proc.Exe()
		if err != nil {
			continue
		}
		exeName := strings.ToLower(filepath.Base(exePath))
		if info, ok := suspiciousNames[exeName]; ok {
			vulns = append(vulns, Vulnerability{
				ID:           fmt.Sprintf("PROC-%s", strings.ReplaceAll(exeName, ".", "-")),
				Title:        fmt.Sprintf("可疑进程: %s", exeName),
				Description:  info.description,
				Severity:     info.severity,
				CVSSScore:    "",
				Category:     "Process",
				Recommendation: info.recommendation,
				IsFixed:      false,
				Evidence:     fmt.Sprintf("PID: %d, Path: %s", proc.Pid, exePath),
			})
		}
	}

	return vulns
}

// ==================== 漏洞扫描引擎 ====================

// scanVulnerabilities 扫描漏洞数据库中的漏洞
func scanVulnerabilities(installedPatches []string) []Vulnerability {
	var foundVulns []Vulnerability

	// 定义每个漏洞需要的补丁列表
	vulnRequiredPatches := map[string][]string{
		"CVE-2021-44228":     {"KB4601554", "KB4601556", "KB5005565"},
		"CVE-2022-30190":     {"KB5014691", "KB5015030", "KB5016611"},
		"CVE-2021-34481":     {"KB5005565", "KB5006670"},
		"CVE-2023-36054":     {"KB5029319", "KB5027397", "KB5026879"},
		"CVE-2023-23397":     {"KB5021145", "KB5022834", "KB5022966"},
		"CVE-2021-34527":     {"KB5004945", "KB5005568"},
		"CVE-2022-3796":      {"KB5016611", "KB5019959"},
		"CVE-2023-28252":     {"KB5024440", "KB5025220", "KB5026863"},
		"CVE-2023-36053":     {"KB5029319", "KB5027397"},
		"CVE-2022-30134":     {"KB5014691", "KB5015030"},
		"CVE-2021-42287":     {"KB5006665", "KB5007186", "KB5008602"},
		"CVE-2023-36038":     {"KB5029215", "KB5027397"},
		"CVE-2022-41040":     {"KB5018487", "KB5019959", "KB5022840"},
		"CVE-2022-41048":     {"KB5018487", "KB5019959", "KB5022840"},
		"CVE-2023-28235":     {"KB5024440", "KB5025220"},
		"CVE-2021-1675":      {"KB5004945", "KB5005568"},
		"CVE-2022-21967":     {"KB5014691", "KB5015030"},
		"CVE-2023-21767":     {"KB5002722", "KB5016611"},
		"CVE-2023-29357":     {"KB5027397", "KB5026879"},
		"CVE-2023-36020":     {"KB5027397", "KB5026879"},
		"CVE-2023-36563":     {"KB5029215", "KB5027397"},
		"CVE-2022-3602":      {"KB5019959", "KB5020447"},
		"CVE-2023-23394":     {"KB5021145", "KB5022834"},
		"CVE-2023-21768":     {"KB5002722", "KB5016611"},
		"CVE-2022-30135":     {"KB5014691", "KB5015030"},
		"CVE-2023-23395":     {"KB5021145", "KB5022834"},
		"CVE-2023-24880":     {"KB5023835", "KB5025215"},
		"CVE-2023-23396":     {"KB5023835", "KB5025215"},
		"CVE-2023-21769":     {"KB5023835", "KB5025215"},
		"CVE-2023-29362":     {"KB5023835", "KB5025215"},
	}

	for _, vuln := range vulnerabilityDB {
		requiredPatches, ok := vulnRequiredPatches[vuln.ID]
		if !ok {
			continue
		}

		allPatched := true
		for _, patch := range requiredPatches {
			if isPatchInstalled(patch, installedPatches) {
				allPatched = false
				break
			}
		}

		if !allPatched {
			foundVulns = append(foundVulns, Vulnerability{
				ID:          vuln.ID,
				Title:       vuln.Title,
				Description: vuln.Description,
				Severity:    vuln.Severity,
				CVSSScore:   vuln.CVSSScore,
				Category:    vuln.Category,
				Recommendation: vuln.Recommendation,
				IsFixed:     false,
				Evidence:    fmt.Sprintf("缺少补丁: %s", strings.Join(requiredPatches, ", ")),
			})
		}
	}

	return foundVulns
}

// ==================== 执行命令辅助函数 ====================

var execCommandHelper func(command string) (string, error)

// execCommand 执行命令并返回输出
func execCommand(cmd string) (string, error) {
	if execCommandHelper != nil {
		return execCommandHelper(cmd)
	}

	return defaultExecCommand(cmd)
}

// defaultExecCommand 默认的 execCommand 实现
func defaultExecCommand(cmd string) (string, error) {
	// Windows: use cmd /C to execute commands
	execCmd := "cmd /C " + cmd
	return runCmd(execCmd)
}

// runCmd executes a command and returns stdout
func runCmd(cmdStr string) (string, error) {
	var stdout, stderr strings.Builder
	c := exec.Command("cmd", "/C", cmdStr)
	c.Stdout = &stdout
	c.Stderr = &stderr
	err := c.Run()
	if err != nil {
		return "", fmt.Errorf("command failed: %v, stderr: %s", err, stderr.String())
	}
	return stdout.String(), nil
}

// ==================== 主扫描函数 ====================

// RunScan 运行完整的漏洞扫描
func RunScan() *ScanResult {
	startTime := time.Now()

	fmt.Println("=" + strings.Repeat("=", 60))
	fmt.Println("  Windows Server 2022 漏洞扫描器")
	fmt.Println("  Windows Server Vulnerability Scanner")
	fmt.Println("=" + strings.Repeat("=", 60))
	fmt.Println()

	// 1. 获取系统信息
	fmt.Println("[1/5] 获取系统信息...")
	systemInfo := getSystemInfo()
	fmt.Printf("  系统: %s\n", systemInfo.OSName)
	fmt.Printf("  版本: %s (Build %s)\n", systemInfo.OSVersion, systemInfo.OSBuild)
	fmt.Printf("  主机名: %s\n", systemInfo.Hostname)
	fmt.Printf("  架构: %s\n", systemInfo.Architecture)
	fmt.Println()

	// 2. 获取已安装补丁
	fmt.Println("[2/5] 获取已安装的补丁...")
	installedPatches, err := getInstalledPatches()
	if err != nil {
		log.Printf("Warning: Failed to get patches: %v", err)
		installedPatches = []string{}
	}
	fmt.Printf("  找到 %d 个已安装的补丁\n", len(installedPatches))
	if len(installedPatches) > 0 {
		fmt.Println("  最近安装的补丁:")
		for i := 0; i < len(installedPatches) && i < 10; i++ {
			fmt.Printf("    - %s\n", installedPatches[i])
		}
		if len(installedPatches) > 10 {
			fmt.Printf("    ... 还有 %d 个补丁\n", len(installedPatches)-10)
		}
	}
	fmt.Println()

	// 3. 扫描漏洞数据库
	fmt.Println("[3/5] 扫描已知漏洞...")
	vulns := scanVulnerabilities(installedPatches)
	fmt.Printf("  发现 %d 个已知漏洞\n", len(vulns))
	fmt.Println()

	// 4. 检查服务
	fmt.Println("[4/5] 检查关键服务...")
	serviceVulns := checkCriticalServices()
	vulns = append(vulns, serviceVulns...)
	fmt.Printf("  发现 %d 个服务相关漏洞\n", len(serviceVulns))
	fmt.Println()

	// 5. 检查注册表安全设置
	fmt.Println("[5/5] 检查安全设置...")
	regVulns := checkSecuritySettings()
	vulns = append(vulns, regVulns...)
	fmt.Printf("  发现 %d 个安全配置问题\n", len(regVulns))
	fmt.Println()

	// 可选：检查端口和进程
	fmt.Println("[额外] 检查开放端口...")
	portVulns := checkOpenPorts()
	vulns = append(vulns, portVulns...)
	fmt.Printf("  发现 %d 个端口相关项\n", len(portVulns))

	fmt.Println("[额外] 检查可疑进程...")
	processVulns := checkSuspiciousProcesses()
	vulns = append(vulns, processVulns...)
	fmt.Printf("  发现 %d 个可疑进程\n", len(processVulns))
	fmt.Println()

	// 生成摘要
	duration := time.Since(startTime)
	summary := generateSummary(vulns, duration)

	// 构建扫描结果
	result := &ScanResult{
		Timestamp:     time.Now().Format("2006-01-02 15:04:05"),
		SystemInfo:    systemInfo,
		Vulnerabilities: vulns,
		Summary:       summary,
	}

	// 打印报告
	printReport(result)

	return result
}

// generateSummary 生成扫描摘要
func generateSummary(vulns []Vulnerability, duration time.Duration) *ScanSummary {
	summary := &ScanSummary{
		TotalVulnerabilities: len(vulns),
		ScanDuration:         duration.String(),
	}

	for _, v := range vulns {
		switch v.Severity {
		case "Critical":
			summary.CriticalCount++
		case "High":
			summary.HighCount++
		case "Medium":
			summary.MediumCount++
		case "Low":
			summary.LowCount++
		default:
			summary.InfoCount++
		}
	}

	// 如果没有严重和高危漏洞，认为系统已打补丁
	summary.IsPatched = summary.CriticalCount == 0 && summary.HighCount == 0

	return summary
}

// printReport 打印扫描报告
func printReport(result *ScanResult) {
	fmt.Println("=" + strings.Repeat("=", 60))
	fmt.Println("  扫描报告")
	fmt.Println("=" + strings.Repeat("=", 60))
	fmt.Println()

	// 摘要
	fmt.Println("📊 扫描摘要:")
	fmt.Printf("  扫描时间: %s\n", result.Timestamp)
	fmt.Printf("  扫描耗时: %s\n", result.Summary.ScanDuration)
	fmt.Printf("  总漏洞数: %d\n", result.Summary.TotalVulnerabilities)
	fmt.Printf("  🔴 严重: %d\n", result.Summary.CriticalCount)
	fmt.Printf("  🟠 高危: %d\n", result.Summary.HighCount)
	fmt.Printf("  🟡 中危: %d\n", result.Summary.MediumCount)
	fmt.Printf("  🟢 低危: %d\n", result.Summary.LowCount)
	fmt.Printf("  ℹ️  信息: %d\n", result.Summary.InfoCount)
	if result.Summary.IsPatched {
		fmt.Println("  ✅ 系统已安装关键安全补丁")
	} else {
		fmt.Println("  ⚠️  系统存在未修复的安全漏洞")
	}
	fmt.Println()

	// 按严重性排序
	sort.Slice(result.Vulnerabilities, func(i, j int) bool {
		severityOrder := map[string]int{
			"Critical": 0,
			"High":     1,
			"Medium":   2,
			"Low":      3,
			"Info":     4,
		}
		return severityOrder[result.Vulnerabilities[i].Severity] < severityOrder[result.Vulnerabilities[j].Severity]
	})

	// 详细报告
	if len(result.Vulnerabilities) > 0 {
		fmt.Println("🔍 详细发现:")
		fmt.Println(strings.Repeat("-", 60))

		currentSeverity := ""
		for i, v := range result.Vulnerabilities {
			if v.Severity != currentSeverity {
				if i > 0 {
					fmt.Println()
				}
				currentSeverity = v.Severity
				emoji := ""
				switch v.Severity {
				case "Critical":
					emoji = "🔴"
				case "High":
					emoji = "🟠"
				case "Medium":
					emoji = "🟡"
				case "Low":
					emoji = "🟢"
				default:
					emoji = "ℹ️"
				}
				fmt.Printf("\n%s [%s] %s\n", emoji, v.Severity, v.Category)
				fmt.Println(strings.Repeat("-", 40))
			}

			fmt.Printf("  ID:     %s\n", v.ID)
			fmt.Printf("  标题:   %s\n", v.Title)
			fmt.Printf("  描述:   %s\n", v.Description)
			if v.CVSSScore != "" {
				fmt.Printf("  CVSS:   %s\n", v.CVSSScore)
			}
			fmt.Printf("  建议:   %s\n", v.Recommendation)
			if v.Evidence != "" {
				fmt.Printf("  证据:   %s\n", v.Evidence)
			}
			fmt.Println()
		}
	} else {
		fmt.Println("🎉 未发现已知漏洞!")
	}

	fmt.Println()
	fmt.Println("=" + strings.Repeat("=", 60))
	fmt.Println("  扫描完成")
	fmt.Println("=" + strings.Repeat("=", 60))
}

// SaveReport 保存报告为 JSON 文件
func SaveReport(result *ScanResult, filename string) error {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal report: %v", err)
	}

	err = os.WriteFile(filename, data, 0644)
	if err != nil {
		return fmt.Errorf("failed to write report: %v", err)
	}

	fmt.Printf("报告已保存到: %s\n", filename)
	return nil
}

// ==================== 入口点 ====================

func main() {
	// 运行扫描
	result := RunScan()

	// 可选：保存报告
	if len(os.Args) > 1 && os.Args[1] == "--save" {
		SaveReport(result, "scan_report.json")
	}

	// 如果需要以 JSON 格式输出
	if len(os.Args) > 1 && os.Args[1] == "--json" {
		data, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			log.Fatalf("Failed to marshal JSON: %v", err)
		}
		fmt.Println(string(data))
	}
}
