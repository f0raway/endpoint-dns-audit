# Windows 进程 DNS 审计

这是一套用于 Windows 终端的轻量审计脚本。它使用 Microsoft Sysmon 将 DNS 查询与发起解析的进程、命令行、父进程及文件哈希关联，便于在事后排查疑似 DGA 域名或异常网络行为。

> 仅限在自己拥有或已获得明确授权的 Windows 设备上使用。

## 文件

| 文件 | 用途 |
| --- | --- |
| `Install-EndpointDnsAudit.ps1` | 下载并配置 Sysmon，开始持续采集。 |
| `Export-EndpointDnsAudit.ps1` | 导出 DNS 查询，并将其与进程信息关联。 |

## 原理

网络侧的 DNS 抓包经常只能显示 `svchost.exe`（Windows DNS Client 服务）。本方案记录的是终端上**请求 DNS 解析的进程**：

- Sysmon 事件 1：进程创建，包括命令行、父进程和哈希；
- Sysmon 事件 22：进程发起的 DNS 查询；
- Sysmon 事件 3：直连 UDP/TCP 53 端口的网络连接，作为辅助证据。

导出时，脚本通过 Sysmon 的 `ProcessGuid` 关联事件 22 与事件 1。相比 PID，`ProcessGuid` 不会因 Windows 重用 PID 而产生混淆。

## 使用方法

### 1. 开始采集

将两个脚本放在同一个目录。以**管理员身份**打开 PowerShell，进入该目录后运行：

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Install-EndpointDnsAudit.ps1
```

该执行策略仅对当前 PowerShell 窗口有效。脚本会从 Microsoft Sysinternals 下载 Sysmon，并在 `%ProgramData%\EndpointDnsAudit` 保存配置和安装文件。它只记录日志，不拦截或修改网络流量。

### 2. 保持采集

正常使用电脑至少 24 小时。Sysmon 是持续服务，电脑重启后仍会继续记录。

### 3. 导出结果

之后再次以管理员身份打开 PowerShell，运行：

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Export-EndpointDnsAudit.ps1 -Hours 26
```

结果保存在桌面 `EndpointDnsAudit` 文件夹：

- `summary-*.txt`：记录数量与输出路径。
- `dns-process-dga-candidates-*.csv`：DGA 启发式候选，适合优先复核。
- `dns-process-all-*.csv`：完整 DNS-进程关联记录。

## DGA 候选评分

脚本会为域名计算一个排查分数：标签过长、字符熵较高、数字过多、元音过少都会提高分数。分数达到 4 的记录会单独导出。

这只是排查线索，并不代表域名或程序已经被证明恶意；CDN、更新服务、遥测服务等也可能被命中。应结合进程路径、签名、哈希、父进程、域名信誉和后续网络行为判断。

## 已知限制

- 浏览器或程序绕开系统解析、使用 DoH/DoT 或自实现 DNS 时，事件 22 可能没有完整域名。
- 如果恶意代码注入合法进程，日志会首先归因到被注入的进程；需结合进程访问、模块加载等其他终端证据继续分析。
- 直连 IP 的通信不会产生 DNS 记录。
- 完整 CSV 可能包含访问域名、用户名或命令行参数。共享前请先审阅并脱敏。

## 停止采集（可选）

管理员 PowerShell 中执行：

```powershell
& "$env:ProgramData\EndpointDnsAudit\Sysmon\Sysmon64.exe" -u force
```

32 位 Windows 请把 `Sysmon64.exe` 改为 `Sysmon.exe`。
