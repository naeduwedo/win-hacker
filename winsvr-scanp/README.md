# Windows Server 远程漏洞扫描与破解工具

一个使用 Go 语言编写的 Windows Server 远程漏洞扫描器和暴力破解工具，无需登录服务器即可通过网络探测漏洞并进行密码尝试。

## 功能特性

### 远程漏洞扫描器
- **端口扫描**：探测 21 个常见端口的开放状态
- **SMB 指纹识别**：检测 SMB1/SMB2 版本，识别 EternalBlue (MS17-010) 等漏洞
- **RDP 指纹识别**：检测 RDP 服务，识别 BlueKeep 等高危漏洞
- **WinRM 探测**：检测 5985 (HTTP) / 5986 (HTTPS) 端口
- **Null Session 检测**：检查空会话访问能力
- **共享目录枚举**：枚举 SMB 共享目录

### 暴力破解器
- **RDP 暴力破解**：通过 NTLM 协议破解远程桌面登录
- **WinRM 暴力破解**：破解 Windows 远程管理 (HTTP/HTTPS)
- **SMB 暴力破解**：破解 SMB 认证
- **并发攻击**：支持多线程并发密码尝试

## 项目结构

```
winsvr-scanp/
├── main.go              # 主入口程序
├── go.mod / go.sum      # Go 模块依赖
├── scanner/
│   └── scanner.go       # 漏洞扫描模块
└── bruteforce/
    └── bruteforce.go    # 暴力破解模块
```

## 编译与安装

### 环境要求
- Go 1.21 或更高版本
- Windows / Linux / macOS

### 编译

```bash
git clone <repository-url>
cd winsvr-scanp
go mod tidy
go build -o winsvr-scanp.exe .
```

## 使用方法

### 基本用法

```powershell
# 扫描指定目标（默认目标: 10.1.10.12）
.\winsvr-scanp.exe -target 10.1.10.12

# 仅运行漏洞扫描
.\winsvr-scanp.exe -target 10.1.10.12 -scan

# 仅运行暴力破解
.\winsvr-scanp.exe -target 10.1.10.12 -bruteforce
```

### 暴力破解参数

```powershell
# 破解 RDP（默认端口 3389）
.\winsvr-scanp.exe -target 10.1.10.12 -bruteforce -protocol rdp -user Administrator

# 破解 WinRM（默认端口 5985）
.\winsvr-scanp.exe -target 10.1.10.12 -bruteforce -protocol winrm -user Administrator

# 破解 WinRM HTTPS（默认端口 5986）
.\winsvr-scanp.exe -target 10.1.10.12 -bruteforce -protocol winrm-https -user Administrator

# 破解所有开放服务
.\winsvr-scanp.exe -target 10.1.10.12 -bruteforce -protocol all -user Administrator

# 使用自定义端口
.\winsvr-scanp.exe -target 10.1.10.12 -bruteforce -protocol rdp -port 3390
```

### 高级参数

```powershell
# 设置并发数（扫描）
.\winsvr-scanp.exe -target 10.1.10.12 -scan -jobs 50

# 设置并发数（破解）
.\winsvr-scanp.exe -target 10.1.10.12 -bruteforce -bf-jobs 20

# 设置连接超时
.\winsvr-scanp.exe -target 10.1.10.12 -scan -timeout 5s

# 指定域名（NTLM 认证）
.\winsvr-scanp.exe -target 10.1.10.12 -bruteforce -domain WORKGROUP
```

## 参数说明

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `-target` | 目标 IP 地址或主机名 | `10.1.10.12` |
| `-scan` | 仅运行漏洞扫描 | `false` |
| `-bruteforce` | 仅运行暴力破解 | `false` |
| `-quick` | 快速扫描 + 暴力破解 | `false` |
| `-protocol` | 破解协议 (rdp/winrm/winrm-https/smb/all) | `all` |
| `-user` | 破解用户名 | `Administrator` |
| `-port` | 自定义端口 | 协议默认端口 |
| `-jobs` | 扫描并发数 | `20` |
| `-bf-jobs` | 破解并发数 | `10` |
| `-timeout` | 连接超时时间 | `3s` |
| `-domain` | NTLM 域名 | 空 |

## 已知漏洞数据库

### SMB 漏洞

| 漏洞名称 | CVE | 端口 | 严重等级 |
|----------|-----|------|----------|
| EternalBlue (MS17-010) | CVE-2017-0143 | 445 | CRITICAL |
| EternalRomance (MS17-010) | CVE-2017-0144 | 445 | CRITICAL |
| EternalSynergy (MS17-010) | CVE-2017-0145 | 445 | CRITICAL |
| EternalChampion (MS17-010) | CVE-2017-0146 | 445 | HIGH |

### RDP 漏洞

| 漏洞名称 | CVE | 端口 | 严重等级 |
|----------|-----|------|----------|
| BlueKeep | CVE-2019-0708 | 3389 | CRITICAL |
| WiredBridge | CVE-2022-29357 | 3389 | HIGH |
| msdtc-PassTheHash | CVE-2022-30113 | 3389 | CRITICAL |
| BluePatch | CVE-2024-1906 | 3389 | HIGH |
| IsolationFlood | CVE-2024-21312 | 3389 | HIGH |
| FloodPatch | CVE-2024-21762 | 3389 | CRITICAL |

## 内置密码字典

工具内置 28 个常用密码，包括：

```
Administrator, password, P@ssw0rd, P@ssword1,
admin, Admin@123, password123, 123456,
Welcome1, Welcome123, Test@123, Test123!,
Passw0rd!, Admin@2022, Server@123, Win2022!,
Microsoft1, domain@123, NT@, admin123,
root, 12345678, qwerty, abc123,
P@ss1234, changeme, letmein, Welcome@123
```

## 工作流程

### 1. 自动模式（默认）

工具按以下流程执行：

```
Phase 1: 漏洞扫描
  ├─ 端口扫描
  ├─ 服务指纹识别 (SMB/RDP/WinRM)
  ├─ 漏洞匹配
  └─ 输出扫描报告

Phase 2: 暴力破解
  ├─ 对开放 RDP 端口进行破解
  ├─ 对开放 WinRM 端口进行破解
  ├─ 对开放 SMB 端口进行破解
  └─ 输出破解结果
```

### 2. 独立模式

可以单独运行扫描或破解：

```powershell
# 先扫描
.\winsvr-scanp.exe -target 10.1.10.12 -scan

# 再针对特定服务破解
.\winsvr-scanp.exe -target 10.1.10.12 -bruteforce -protocol rdp
```

## 输出示例

### 扫描结果

```
============================================================
  Windows Server Vulnerability Scanner
  Target: 10.1.10.12
  Timeout: 3s
============================================================

[=============================================]
[  Target: 10.1.10.12                    ]
[=============================================]
[+]  Total Vulnerabilities Found: 5

[+] Service: SMB (Port: 445)
    Version: SMB1
    Banner: SMB1
    [+] CVE-2017-0143 [CRITICAL] Confidence: 95%
       Remote code execution in SMBv1 service
    [+] CVE-2017-0144 [CRITICAL] Confidence: 95%
       SMBv1 remote code execution via pool double-free

[+] Service: RDP (Port: 3389)
    Version: RDP
    Banner: Microsoft RDP
    [+] CVE-2019-0708 [CRITICAL] Confidence: 90%
       Remote code execution in remote desktop services (RDP)
```

### 破解结果

```
[+] SUCCESS: 10.1.10.12:3389 | Administrator:P@ssw0rd (1.234s)
[+] SUCCESS: 10.1.10.12:5985 | Administrator:Welcome1 (892ms)
```

## 注意事项

1. **网络连通性**：确保可以从扫描主机访问目标 Windows Server
2. **防火墙规则**：目标主机需开放相应端口（3389/RDP, 5985/WinRM, 445/SMB）
3. **Windows Server 2022**：
   - 默认开放 RDP 3389 端口
   - WinRM 可能未启用，需手动配置
   - SMB1 默认启用
4. **破解成功率**：取决于服务器是否使用弱密码
5. **并发数**：高并发可能触发账户锁定策略

## 依赖

- `github.com/masterzen/winrm` - WinRM 客户端库
- `github.com/Azure/go-ntlmssp` - NTLM 认证库
- `golang.org/x/crypto` - 加密工具包
