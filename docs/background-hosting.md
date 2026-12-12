# 后台托管与零唤醒待机

`idis` 专为笔记本电脑长期后台使用设计，支持两级低功耗待机模式：

1. **进程内零唤醒待机**：无活跃观看端与扩展屏时，主循环与监听线程均阻塞在内核事件（`poll(2)` / 条件变量）上，零周期性轮询唤醒，不持有系统防休眠锁（`IOPMAssertion`），完全不阻止系统深睡眠。
2. **Socket Activation 按需拉起（0 进程 / 0 内存）**：交由 macOS `launchd` 或 Linux `systemd --user` 托管监听端口，平时完全不运行 `idis` 进程；访问管理后台时秒级拉起，空闲超过 `--idle-exit-secs` 后自动退出归还端口。

---

## 1. macOS `launchd` 托管与升级免重授权限

推荐直接使用内置命令一键注册与管理后台服务（支持按需拉起与 `--keep-alive` 常驻）：

```bash
# 1. 注册并加载 LaunchAgent（默认按需拉起；如使用 --tls-tailscale 或 --wifi 建议加 --keep-alive）
idis daemon install --keep-alive -- --web --web-bind 127.0.0.1:8787 --wifi

# 2. 查看状态 / 重启 / 升级后迁移配置 / 卸载
idis daemon status
idis daemon reload
idis daemon migrate
idis daemon uninstall
```

### 升级免重授 macOS「屏幕录制 / 辅助功能」权限（一次性配置）

裸命令行二进制每次通过 `mise` 或原地替换升级时，文件路径与临时签名哈希（`cdhash`）都会改变，导致 macOS TCC 判定为新程序并要求重新勾选「屏幕录制」与「辅助功能」。运行一次持久签名配置即可永久解决：

```bash
# 本地桌面终端（会弹一次 Touch ID / 密码框信任本地代码签名证书）
idis daemon codesign-setup

# 若通过 SSH 远程连接 Mac，可加 --sudo-trust 走终端 sudo 写入信任
idis daemon codesign-setup --sudo-trust

# 如有自有 Apple Developer ID 证书，也可显式指定签名身份
idis daemon codesign-setup --identity "Developer ID Application: Your Name (TEAMID)"

# 随时查看当前签名与 TCC 稳定性状态
idis daemon codesign-status
```

执行后，`idis` 会：
1. 创建独立无弹窗签名钥匙串 `~/Library/Keychains/idis-codesign.keychain-db`（10 年期本地代码签名证书，不触碰用户 `login.keychain-db` 密码）；
2. 将当前二进制原子封装进固定 Bundle ID（`com.mrlyc.idis`）的 `~/Library/Application Support/idis/idis.app` 并校验签名锚点不含 `cdhash`；
3. 自动迁移已注册的 LaunchAgent 指向 `idis.app/Contents/MacOS/idis` 并重启服务。

完成上述配置并在 **系统设置 → 隐私与安全性** 中最后一次勾选 `idis` 后，后续通过 Web 管理端「系统状态」一键升级（实时 SSE 推送状态 + GitHub Releases RSS 精确版本解析）或执行 `idis update --migrate --reload-daemon`（含 `mise` 托管），都会自动把新版本同步进 `idis.app` 并复用同一签名身份无感重签，无需再次授权。

> 若偏好手动管理 plist，仓库也保留了模板：[docs/hosting/com.idis.agent.plist](hosting/com.idis.agent.plist)，可复制至 `~/Library/LaunchAgents/` 后用 `launchctl bootstrap` / `bootout` 加载与卸载。

---

## 2. Linux `systemd --user` 托管

仓库已提供用户级单元模板：[docs/hosting/idis.socket](hosting/idis.socket) 与 [docs/hosting/idis.service](hosting/idis.service)。

```bash
# 1. 复制单元文件
mkdir -p ~/.config/systemd/user
cp docs/hosting/idis.socket docs/hosting/idis.service ~/.config/systemd/user/

# 2. 按需编辑 idis.service 中的 ExecStart 路径及 DISPLAY / XAUTHORITY

# 3. 重载并启用按需唤醒
systemctl --user daemon-reload
systemctl --user enable --now idis.socket

# 查看状态
systemctl --user status idis.socket idis.service
```

---

## 3. Windows `LocalSystem` 系统服务托管（支持锁屏与 UAC 远程解锁）

在 Windows 上，普通绿色运行的 `idis.exe` 受系统会话隔离限制，必须在本地已登录的交互式桌面（`Session >= 1` / `WinSta0`）中运行，且系统锁屏后无法采集安全桌面。若在 SSH / Session 0 非交互会话中直接启动，`idis` 会在终端与管理后台自动发出醒目告警。

如需**通过 SSH 远程部署、开机自启、并在 Windows 锁屏界面（Winlogon）与 UAC 弹窗下继续观看和输入密码解锁**，请在管理员 PowerShell 中安装系统服务：

```powershell
# 1. 安装（或更新）并立即启动 LocalSystem 系统服务（本地或管理员 SSH 均可执行）
idis.exe --install-service --web --web-bind 0.0.0.0:8787 --web-admin-token "your-admin-token"

# 2. 查看服务运行状态、活跃控制台会话与 Ctrl+Alt+Del (SAS) 策略状态
idis.exe --service-status

# 3. 停止并卸载系统服务
idis.exe --uninstall-service
```

系统服务模式的工作机制与自动配置：
- **双进程会话桥接**：SCM 在 Session 0 运行轻量守护进程，自动追踪活跃控制台会话（`WTSGetActiveConsoleSessionId`）并以 `NT AUTHORITY\SYSTEM` 权限将工作进程注入对应交互会话（如 Session 1），随用户切换自动迁移并由 Win32 Job Object 防止孤儿进程。
- **自动保留配置与 FFmpeg 路径**：`--install-service` 会自动固化当前用户的 `--config`（共享 `~/.config/idis.yaml` 中的信任设备与配置）及已解析的 `--ffmpeg-path` 绝对路径，默认注入 `--idle-exit-secs 0`（服务常驻）与 `--on-lock-web keep`（锁屏保持推流），并启用注册表 `SoftwareSASGeneration` 使网页端主控工具栏可一键发送 **`Ctrl+Alt+Del`**。
- **桌面无缝热切换**：锁屏或弹出 UAC 时不断开浏览器 WebSocket，自动热切至 `WinSta0\Winlogon` 采集并支持直接点击/键入密码或 Windows Hello PIN；解锁后自动切回 `WinSta0\Default` 并升级回 DXGI `ddagrab` 硬件采集。

---

## 4. 休眠唤醒恢复

当主机从深度睡眠中唤醒时，`idis` 会自动检测时钟跳变并授予宽限窗口：
- 不会因休眠期间的时间跨度误触发空闲退出或立即关闭已打开的外部端口。
- 自动同步系统锁屏状态并按配置的锁屏策略恢复或清理会话。
