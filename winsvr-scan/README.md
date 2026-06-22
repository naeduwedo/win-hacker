# Windows Server 漏洞扫描器

> Windows Server 2022 安全配置与漏洞自动化扫描工具

## 功能概述

对 Windows Server 进行全面的漏洞扫描，涵盖以下 5 个维度：

1. **系统信息收集** — OS 版本、架构、主机名、启动时间、内存、CPU
2. **补丁检查** — 已安装补丁列表，检测关键安全补丁是否缺失
3. **已知漏洞扫描** — SMBv1、SMB 签名、RDP NLA、弱哈希算法、防火墙配置等
4. **服务扫描** — 关键服务的运行状态（RemoteRegistry、DPS、Dnscache、WinRM 等）
5. **共享与权限** — 默认共享、可写共享、弱权限账户、空会话等

## 安装

### 前置条件

- Go 1.20 或更高版本
- Windows Server 2022（推荐）/ Windows Server 2019/2016
- 管理员权限运行

### 构建

```powershell
cd winsvr-scan
go build -o winscan.exe .
```

## 使用方法

### 基础扫描

以管理员身份运行：

```powershell
.\winscan.exe
```

### 输出格式

扫描结果默认输出到 `scan_result.json`，格式如下：

```json
{
  "timestamp": "2024-01-01T00:00:00Z",
  "system_info": {
    "os_name": "Microsoft Windows Server",
    "os_version": "2022",
    "os_build": "20348",
    "architecture": "x64",
    "hostname": "WIN-SERVER"
  },
  "vulnerabilities": [...],
  "services": [...],
  "shares": [...],
  "accounts": [...],
  "summary": {
    "critical": 0,
    "high": 1,
    "medium": 3,
    "low": 1,
    "info": 2,
    "total": 7
  },
  "scan_duration": "12.34s"
}
```

### 命令行选项

| 选项 | 说明 |
|------|------|
| `-output <file>` | 指定输出文件路径（默认: scan_result.json）|
| `-json` | 仅输出 JSON 格式结果 |

## 扫描详情

### 漏洞检查项

| ID | 名称 | 严重性 | 说明 |
|----|------|--------|------|
| REG-001 | SMBv1 协议已启用 | High | SMBv1 存在永恒之蓝漏洞 |
| REG-002 | SMB 签名未强制要求 | Medium | SMB 通信易受中间人攻击 |
| REG-003 | RDP 未启用 NLA | Medium | 易受 BlueKeep 等漏洞利用 |
| REG-004 | NTLM 兼容级别较低 | Medium | 允许发送 LM/NTLMv1 哈希 |
| REG-005 | 默认管理员共享 | Medium | C$、D$ 等共享暴露 |
| REG-006 | 空会话启用 | Low | 允许空会话枚举用户 |
| REG-007 | WinRM 未配置 HTTPS | Medium | WinRM 通信未加密 |
| REG-008 | 弱密码策略 | Medium | 密码最小长度 < 8 |

### 服务检查

- RemoteRegistry
- DPS (Diagnosis Service)
- Dnscache
- WinRM
- Wuauserv (Windows Update)

### 共享检查

- 默认共享 (ADMIN$, C$, D$)
- 可写共享
- 空会话可访问的共享

## 依赖

- `github.com/shirou/gopsutil/v3` — 系统信息获取
- `golang.org/x/sys/windows/registry` — Windows 注册表操作

## 许可证

MIT
