# 故障排查

## 控制端检查顺序

```bash
sudo /opt/vps-proxy-manager/venv/bin/vps-proxy-manager doctor
sudo systemctl is-active vps-proxy-manager.service vps-proxy-codex-worker.service
sudo journalctl -u vps-proxy-manager.service -u vps-proxy-codex-worker.service -n 200 --no-pager
```

日志不得贴出环境文件、私钥、节点链接或订阅 URL。

## Bot 不响应

- `doctor` 报 Token 未配置：编辑 `/etc/vps-proxy-manager/vps-proxy-manager.env`。
- `Unauthorized`：Telegram 数字用户 ID 不在 `VPSPM_ADMIN_USER_IDS`。
- 默认只允许私聊；群组需要关闭 private-only 并配置允许 chat ID。
- `Conflict: terminated by other getUpdates`：同一 Token 有第二个 polling 实例，停止旧实例。
- Telegram API 超时：检查控制端 DNS、IPv4/IPv6 和到 `api.telegram.org` 的访问。

## Codex 初始化或自动诊断不运行

```bash
sudo codex login status
sudo systemctl status vps-proxy-codex-worker.service --no-pager
ls -ld /root/.codex/skills/vps-proxy-target-bootstrap
ls -ld /root/.codex/skills/vps-proxy-task-diagnosis
```

- `codex_unavailable`：`VPSPM_CODEX_CLI` 路径错误。
- `Codex CLI is not logged in`：以 root 完成 Codex 登录；systemd 使用 `/root/.codex`。
- `codex_no_result`：Codex 未调用固定准入命令，检查准入 Skill 是否完整。
- `codex_invalid_result`：诊断没有返回符合 JSON Schema 的结构化结果。
- Worker 重启会把 running 任务标记失败；在 Telegram 待初始化列表手工重试。

## VPS 订阅测速出现 database is locked

0.3.0 已在保存订阅条目后提交事务，再并发测速和更新进度，并启用 SQLite WAL、60 秒 busy timeout。升级后重新执行该 VPS 的订阅测速。旧失败任务不会自动重放，但会保留在任务中心。

## SSH

- `ssh_auth_failed`：用户、密码或私钥错误。
- `ssh_host_key_unverified`：无法获取或验证主机公钥。
- 主机指纹变化：可能是重装，也可能是 MITM；先从云控制台核对，再走“编辑连接”向导，禁止自动接受。
- `sudo` 失败：非 root 用户需要免交互 sudo。当前远端 Agent 不支持交互式 sudo 密码提示。
- 连接超时：确认安全组、端口、控制端出口 IP 和 fail2ban。

## 候选 VPS 无法准入

- `unsupported_system`：当前只自动支持 Debian/Ubuntu。
- `unsupported_arch`：只支持 x86_64/amd64/aarch64/arm64。
- `tun_unavailable`：VPS 套餐未暴露 `/dev/net/tun` 或 `CAP_NET_ADMIN`。
- `singbox_download_failed`：目标无法访问官方 HTTPS 安装源。
- `local_exit_verification_failed`：初始化后本地公网访问失败，先修目标 DNS/路由，不要强行入库。

## 订阅

- 只接受 HTTPS，拒绝 URL 内嵌用户名/密码。
- 私网、localhost、链路本地、保留地址和元数据 IP 默认阻止。
- 重定向目标也必须通过同样检查。
- 空响应、超时、超过大小限制会直接失败。
- Clash/sing-box 中不受当前生成器支持的协议条目会被忽略；完全没有可用条目时导入失败。
- 目标 VPS 订阅测速失败而控制端成功，检查目标到订阅域名的 DNS/HTTPS，不代表控制端缓存可代替目标拉取。

## 测速

- `DNS OK, TCP failed`：节点端口不可达或受目标网络阻断。
- `TCP OK, proxy failed`：凭据、Reality 参数、SNI、时间同步或协议参数错误。
- `proxy OK, access latency high`：节点链路可用但真实 HTTPS 慢。
- 大批超时：降低 `VPSPM_SPEEDTEST_CONCURRENCY`，默认 3。
- 取消不是立即 kill 所有 SSH；当前子测试结束后停止后续项。

## sing-box / TUN

目标控制台：

```bash
sudo sing-box check -c /etc/sing-box/config.json
sudo journalctl -u sing-box.service -n 100 --no-pager
ip rule
ip route show table all
sudo nft list ruleset
```

不要把完整 config 发到公共日志。Reality `pbk`、UUID、密码缺失会在生成或 `sing-box check` 阶段失败。

若代理启动后 SSH 或公网验证失败，保持等待自动回滚，或从控制台执行 `/etc/vps-proxy-manager/rollback-last.sh`。

### sing-box 1.13 报 `detour to an empty direct outbound`

0.3.1 已移除本地 DNS 到空 `direct` 出站的显式 detour。升级控制端后，下一次应用或恢复代理会先自动更新目标 Agent，再生成兼容配置。旧失败任务保留为审计记录；同参数复测成功后会明确显示“已由任务 #X 验证解决”。

### 应用代理等待 360 秒后超时

0.3.1 起不再让启动 TUN 的动作占用原 SSH 命令通道。Agent 先返回，再由公开的 `vpspm-activate.timer/service` 延迟启动；控制端使用全新 SSH 连接验证。管理来源 IP、代理服务器 IP 和私网地址同时加入 sing-box 路由规则与 TUN `route_exclude_address`。失败时 activation 状态、脱敏 FATAL/ERROR 和 systemd 结果会进入自动诊断上下文。

## 配置显示已切换但出口仍是旧节点

0.3.1 的延迟激活使用 `systemctl start`。当 sing-box 已运行时，systemd 不会重新读取刚写入的配置，可能出现数据库和磁盘已是新节点、运行进程仍使用旧出站。0.3.2 改为受回滚保护的 `restart`，并要求活动配置 SHA-256 与资源指纹完全匹配后才报告成功。

升级后重新应用目标节点。VPS 页面中的“配置一致性”应为“已核对”，任务结果应显示实际出口。后台巡检连续发现不一致时会自动创建 `consistency_check` 失败任务并唤醒 Codex 诊断。

### 状态巡检反复报告 `proxy_state_mismatch`

0.3.2 的状态探针在目标机出口完全不可用时，外层进程超时可能抛出未捕获异常。控制端无法取得实时状态后会误归类为配置漂移，并按告警冷却周期重复创建诊断任务。0.3.3 将探针超时作为结构化连通性失败返回，分别记录状态采集失败、代理连通性失败和真实配置漂移；同一未恢复故障只保留一条任务并累计巡检次数，恢复后才允许再次告警。

如果 sing-box 运行且配置一致，但 `connectivity_ok=false`，通常是当前节点失效、代理 DNS 上游不可达或节点服务器重置连接。先在目标 VPS 的订阅页面重新测速，选择已验证可用的节点；没有可用节点时应切回 VPS 本地出口，避免处于“服务运行但无法联网”的状态。

0.3.4 起，单纯公网连通性波动需连续 5 次失败才会建立告警，SSH/Agent/配置异常仍为连续 2 次。故障恢复也需要连续 2 次健康巡检确认，确认后 Telegram 会主动通知“已自动恢复”，历史任务显示为“已解决”。这些阈值可通过 `VPSPM_MONITOR_CONNECTIVITY_FAILURE_THRESHOLD` 和 `VPSPM_MONITOR_RECOVERY_THRESHOLD` 调整。

## 本地出口仍显示代理 IP

1. Telegram 执行 `切回本地出口`。
2. 目标检查 `systemctl is-enabled/is-active sing-box.service`，两者应 disabled/inactive。
3. 检查系统是否另有 Clash、Xray、环境变量代理、Docker gateway 或云厂商 NAT；本系统不会删除未声明的第三方代理。
4. 使用 `curl --noproxy '*' -4 https://ifconfig.co/json`。

## 恢复代理按钮不出现

只有状态为 local 且数据库保留上次当前节点时才显示。首次初始化、从未选节点或已卸载时没有可恢复配置；重新导入/测速并应用节点。

## 数据库迁移

```bash
sudo systemctl stop vps-proxy-manager.service vps-proxy-codex-worker.service
sudo cp -a /opt/vps-proxy-manager/data/app.db /opt/vps-proxy-manager/data/app.db.manual-backup
sudo /opt/vps-proxy-manager/venv/bin/vps-proxy-manager init-db
sudo systemctl start vps-proxy-manager.service vps-proxy-codex-worker.service
```

迁移失败时不要删除数据库。保留错误日志和备份，确认 `VPSPM_DATABASE_URL` 指向预期文件。
