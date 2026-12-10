# 全仓架构合理性、可靠性与安全性审查报告

- **审查日期**：2026-12-10
- **代码基线**：Git `HEAD` `040a931`（2026-12-10 16:34:08 +0800；自上次审查 `36e5dcd` 以来演进 34 次提交）
- **修复状态**：本报告所列问题及后续全仓二次审计（`ponytail-audit`）发现的 16 项问题已在 `1048f3f` 及后续 Linux `pytest` 回归修复提交中处理并完成静态校验（`ruff`、`compileall`、`bash -n`、`go test`）；针对与既有安全不变量冲突的 7 处行为已按既有契约对齐（详见第七节），待 Linux 目标主机复跑完整测试验证。
- **审查范围**：全仓（`dotfiles` 根脚本与配置 + `lhm/` 子项目全部文档、71 个 Python 源码模块共 35,170 LOC、20 个模板、27 个 Shell 脚本共 3,085 LOC、Go `waf-strict` 与集成场景）
- **静态检查**：`uv run --locked ruff check` 在 `lhm/` 下通过（`All checks passed!`）；Linux 专属测试套件（`pytest`、`test_dot_sync.sh`、`test_term_info.sh`、容器集成场景）未在当前 Windows 宿主环境中运行（详见第六节）

---

## 执行摘要与总体结论

自上次评审（[2026-11-23-architecture-security-review.md](../../lhm/docs/reviews/2026-11-23-architecture-security-review.md)）以来，项目在安全工程深度上取得了显著进步：SSH 事务型 Watchdog、`/proc` 会话祖先与启动时间证明、权限降级下的 `O_PATH` dirfd 密钥/权限操作、隔离 APT 视图与 `DPkg::Pre-Install-Pkgs` 锁内准入检查、以及 `swap`/`sing-box`/`app-service` 的 fd 钉死机制，均达到了远超一般运维脚本的防御水准。

然而，在功能快速扩张至 ~35k LOC 的过程中，仓库出现了**两类系统性失衡**：

1. **高强度局部防御掩盖了关键集成缺陷**：部分基础模块（如 `sandbox`、`alert`、`dotfiles/vimrc`）与新子系统（`sing-box`、`app-service`、`exposure`、`waf`）在端到端真实路径上存在严重缺陷——其中最紧急的是 **`lhm apply sandbox`（且被 `lhm apply all` 默认调用）会对 `ssh.service` 施加不可逆的 `NoNewPrivileges=yes` 与 `ProtectSystem=strict`，导致所有远程 SSH 会话永久失去 `sudo` 并无法写入 `/home` 和 `/etc`，直接引发远程管理失权**。
2. **防御代码重复与巨型模块导致复杂度反噬可靠性**：多个核心文件膨胀至 1,200–2,600 LOC，重复实现了 4 套以上互不兼容的 POSIX 路径信任遍历原语，并在多处绕过 `Runner` 抽象层；同时，过于严苛的运行时断言（如 `sing-box` 的 201 行日志上限、`app_unit` 字节级比对 `/proc/1/mountinfo`、`exposure` 要求 `docker.socket` 非活跃）在真实 Linux 宿主机上频繁触发误报或不可恢复锁死。

### 问题分级汇总

| 维度 | Critical | High | Medium | Low | 合计 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **架构合理性（Architecture）** | 0 | 2 | 4 | 1 | **7** |
| **可靠性（Reliability）** | 1 | 11 | 4 | 1 | **17** |
| **安全性（Security）** | 1* | 5 | 3 | 1 | **10** |

> \* `sandbox.py` 对 `ssh.service` 的沙箱策略同时造成**远程运维失权**（Critical 可靠性 + 可用性安全风险），在两节中交叉引用以避免重复计数；按独立编号条目统计共 **1 项 Critical、18 项 High、11 项 Medium、3 项 Low**（部分 Medium/Low 条目聚合了同模块多项已核实子缺陷）。

---

## 一、架构合理性评审

### [A1 · High] 单体巨型模块膨胀与跨模块私有接口深度耦合

- **位置**：
  - 源码规模前 7 名：`lhm/src/lhm/modules/ssh.py`（2,611 LOC）、`lhm/src/lhm/core/singbox_service.py`（2,087 LOC）、`lhm/src/lhm/modules/singbox.py`（2,084 LOC）、`lhm/src/lhm/cli.py`（1,769 LOC）、`lhm/src/lhm/core/app_unit.py`（1,678 LOC）、`lhm/src/lhm/modules/fail2ban.py`（1,318 LOC）、`lhm/src/lhm/modules/caddy.py`（1,236 LOC）。
  - 跨模块私有耦合：`lhm/src/lhm/modules/singbox_caddy.py` 直接导入并调用约 20 个 `caddy._*` 私有符号；`lhm/src/lhm/modules/firewall.py` 与 `lhm/src/lhm/modules/firewall_ssh.py:10-15` 直接导入 `ssh._local_recovery_console`、`ssh._sudo_invoker`、`ssh_session._PROC`/`_boot_id`/`_ancestry`/`_Process`/`_uid`/`_SSHD` 及 `network._interfaces`。
- **问题分析**：
  - `ssh.py` 将公钥解析、用户创建、SSH 加固、socket 转 service、双套恢复状态机、watchdog 序列化、CLI 子动作和只读巡检全部塞入同一文件；`singbox.py` 和 `singbox_service.py` 同理混合了 CLI 计划、锁管理、NSS 校验、systemd 事务、配置渲染与状态机。
  - 依赖 `_private` 内部函数意味着模块边界已失效：重构 `caddy.py` 或 `ssh_session.py` 很容易静默破坏下游安全不变量。
- **建议**：将跨模块复用的会话证明、Caddy 发布事务、网络接口探测提炼为显式公开的 `core/` 协定接口，并按“规划/校验/执行/恢复/巡检”拆分 `ssh.py`、`singbox.py`、`singbox_service.py`、`app_unit.py`。

---

### [A2 · High] WAF 生产配置与 `waf-strict` 实验实现割裂，且存在未接线死代码

- **位置**：`lhm/src/lhm/modules/waf.py:25-39,124-145,337-344`、`lhm/src/lhm/modules/waf_activation.py`、`lhm/src/lhm/core/waf_policy.py`、`lhm/integration/waf-strict/`、`lhm/src/lhm/modules/docker_policy.py`
- **问题分析**：
  - `waf.py` 钉死未打补丁的上游 `caddy-crowdsec-bouncer@v0.15.0`、禁止 `go.mod` `replace`、生成 `appsec` + `rate_limit` 指令；而 `integration/waf-strict/` 为解决上游缺陷对 `v0.15.0` 打了补丁并将指令重命名为 `lhm_appsec_strict`。两套路径架构互不兼容，导致生产化演进失去单一事实来源。
  - `waf_activation.py` 整个模块及 `waf_policy.py` 中的 `WafEvidence` 无任何生产路径引用，属于死代码。
  - 类似地，`docker_policy.py` 维护了一套独立于 `exposure.py` 的 Docker 暴露采集与数据结构（CLI 入口仅走单一路径，另一条采集路径成为维护负担且 schema 不一致）。
- **建议**：明确收敛 WAF 目标架构（先完成 `waf-strict` 验证再统一模板与构建器），清理或标记未接线的死代码，并让 `docker_policy.py` 直接消费 `exposure.py` 的标准化输出模型。

---

### [A3 · Medium] 多处绕过 `Runner` 抽象层，破坏统一审计与变更闸门

- **位置**：`lhm/DESIGN.md:15`（设计约束：“All system calls go through `Runner`”）；实际绕过点包括：
  - 直接调用 `subprocess.run`/`Popen`：`lhm/src/lhm/modules/waf.py:154`、`lhm/src/lhm/core/singbox_unit_manager.py:266`、`lhm/src/lhm/core/singbox_artifact.py:123`、`lhm/src/lhm/core/singbox_release.py:125`、`lhm/src/lhm/core/singbox_reality.py:91`、`lhm/src/lhm/modules/firewall_install_guard.py:167,219`、`lhm/src/lhm/core/caddy_guard.py:50`。
  - 直接调用 `runner.exec_fn`：`lhm/src/lhm/modules/swap.py:199`。
- **问题分析**：绕过 `Runner` 会跳过 `mutations_allowed()` 干跑/变更闸门、统一超时进程组清理（`_kill_tree`）以及结构化审计日志，也让单元测试难以通过统一的 `Runner` mock 覆盖边界行为。
- **建议**：为只读探测与流式子进程在 `Runner` 上提供显式受控接口（例如 `Runner.probe()` / `Runner.stream()`），禁止业务模块直接调用 `subprocess` 或 `runner.exec_fn`。

---

### [A4 · Medium] POSIX 路径信任与防符号链接遍历重复实现 4 套以上

- **位置**：`lhm/src/lhm/core/app_unit.py`、`lhm/src/lhm/core/app_identity.py`、`lhm/src/lhm/core/app_health.py`、`lhm/src/lhm/core/singbox_service.py`、`lhm/src/lhm/core/apt_timer.py`、`lhm/src/lhm/core/apt_source_migration.py`、`lhm/src/lhm/core/maintenance.py`、`lhm/src/lhm/modules/docker_policy.py`
- **问题分析**：各子系统各自重写了“从 `/` 开始 `O_NOFOLLOW` 逐级验证 `uid == 0` 与非 group/world 可写”的逻辑，但细节参差不齐：有的使用 `os.open(..., dir_fd=...)` 真正防 TOCTOU（如 `maintenance.py:180-212`），有的退化为 `Path.lstat()` 后再 `open()`（如 `app_unit.py` 部分路径、`apt_timer.py:42`、`apt_runtime.py:70`），还有的对硬链接数 `st_nlink == 1` 和权限掩码（`0o022` vs `0o7022`）判定不一致。
- **建议**：沉淀一个经过充分审计与单元测试的 `lhm/core/fs_trust.py`（全链路 `dir_fd` + `O_NOFOLLOW` + `fstat` 校验），替换全仓重复实现。

---

### [A5 · Medium] 文档与代码契约存在多处实质性漂移

- **位置**：
  1. 根目录 `README.md` 承诺 “Vim starts without downloading anything” 且 “保留宿主 `TERM`/`LC_ALL`”，但提交 `f154d8b` 修改后的 `dotfiles/vimrc:25-56` 和 `dotfiles/bashrc:38-45` 直接违背这两项承诺（详见 S2、R13）。
  2. `lhm/README.md:1510` 声明支持 `Debian 12 / Ubuntu 22.04+`，但 `singbox_nss_sources.py:30,156-172` 硬编码 Debian 12/13 的 systemd/glibc 版本正则，在 Ubuntu 22.04/24.04 上直接拒绝 `sing-box` 服务管理（详见 R9）。
  3. `lhm/DESIGN.md:537,561` 承诺 alert webhook “never passed as argv” 且用 Python `urllib` 发送，但 `lhm/templates/lhm-alert.sh.tmpl:17` 实际用 Shell 将 `"$WEBHOOK_URL"` 作为 `curl` 命令行参数传入（详见 S5）。
  4. `lhm/README.md:48` 记录了一次尚未定位根因的 guest `ambiguous mount table` 失败，本次审查已在 `app_unit.py:913-951,989-1018` 定位到精确代码原因（详见 R6）。
- **建议**：在 CI/预提交检查中补充文档与契约断言（如校验 `vimrc` 不含联网下载、重新运行 `test_term_info.sh`），并在修复代码后同步更新 `DESIGN.md` 与 `README.md`。

---

### [A6 · Medium] APT 安全 Worker 指纹与全仓强耦合，且残留已废弃的 `51-lhm` 与死代码

- **位置**：`lhm/src/lhm/core/apt_runtime.py:35-57`、`lhm/scripts/install-apt-security.sh:129,218-226`、`lhm/src/lhm/core/apt_timer.py:79-87`、`lhm/src/lhm/core/apt_view.py:340-353`、`lhm/src/lhm/core/restart_policy.py:211-278`
- **问题分析**：
  - `runtime_identity()` 对整个 `src/lhm/**/*.py` 和 `templates/**/*.tmpl` 计算 SHA-256。任何与 APT 完全无关的改动（例如修改 `singbox.py`、`waf.py` 或 `caddy` 模板）都会使已安装的隔离 APT worker 指纹失效，阻断 `apply updates`、`query updates`、`check` 与 `apply all`，迫使运维手工删除 `/usr/local/libexec/lhm-apt-security` 与隐藏目录后重跑仅支持首次安装的脚本。
  - 历史遗留的 `/etc/apt/apt.conf.d/51-lhm` 与 `view.conf` 中的 `Unattended-Upgrade::*` 已不再被 `apt-get` 使用，但仍残留在 `updates.py`/`apt_runtime.py` 检查链中；`restart_policy.py` 中 `apply_restart_policy` / `_inspect_candidate` 及 `maintenance.allows_restart` 无生产调用。
- **建议**：将 `runtime_identity()` 收缩至 APT worker 的显式依赖闭包（并提供受支持的原子升级脚本），清理已废弃的 `51-lhm` 与未调用死代码。

---

### [A7 · Low] 仓库职责混合与 `precheck.sh` 破坏 dotfiles 管理边界

- **位置**：根目录 `precheck.sh`、`dot_setup.sh`、`dot_collect.sh`、`lhm/`
- **问题分析**：仓库同时承载个人交互式环境配置（`dotfiles/`，数百行）与重型生产主机安全加固引擎（`lhm/`，35k LOC 源码 + 44k LOC 测试），两者生命周期、发布节奏与风险等级截然不同。更直接的冲突是 `precheck.sh` 直接向 `~/.bashrc` 追加 `export PATH="$(dirname "$default_py"):$PATH"`：不仅把 `uv` Python 置顶在 `/usr/bin` 前，在运行 `dot_setup.sh -r` 时会被覆盖丢失，运行 `dot_collect.sh -r` 时又会把宿主机私有路径污染进 Git。
- **建议**：`precheck.sh` 应将宿主特定环境写入 `~/.bashrc.local`（由 `dotfiles/bashrc` 按需 source），避免修改受托管的 `~/.bashrc`；中长期可考虑将 `lhm/` 拆为独立仓库。

---

## 二、可靠性评审

### [R1 · Critical] `sandbox` 对 `ssh.service` 施加 `NoNewPrivileges` 与只读挂载，且被 `apply all` 默认执行（远程锁死）

- **位置**：`lhm/src/lhm/modules/sandbox.py:18-29,174,210-228`、`lhm/src/lhm/modules/__init__.py:64-66`
- **问题与故障场景**：
  1. `WHITELIST["ssh"]` 向 `/etc/systemd/system/ssh.service.d/99-lhm-sandbox.conf` 写入 `NoNewPrivileges=yes`、`RestrictSUIDSGID=yes`、`ProtectSystem=strict`、`ProtectHome=read-only`、`PrivateTmp=yes`、`ReadWritePaths=/etc/ssh`，随后执行 `systemctl restart ssh.service`。
  2. `sshd` 自身能正常绑定监听端口并启动，因此 `systemctl restart` 返回 `0`，自动回滚不会触发。
  3. Linux 内核的 `PR_SET_NO_NEW_PRIVS` 标志**不可逆且被所有子进程继承**；`pam_systemd` 无法清除该标志，也不会撤消 `ssh.service` 的 mount namespace。结果是所有新建立的 SSH 登录会话中：
     - `sudo`、`su` 等一切 setuid/setgid 程序全部失效；
     - `/home`、`/var`、`/etc`（`/etc/ssh` 以外）全部变为只读；
     - 叠加 `ssh-hardening` 的 `PermitRootLogin no`，远程管理员**彻底丧失提权与回滚能力**（连 `sudo lhm rollback ...` 或 SSH watchdog 确认命令都无法执行），只能依赖云厂商 VNC/串口救援。
  4. `APPLY_ALL_ORDER` 默认包含 `"sandbox"`，执行 `lhm apply all` 即会触发此锁死。`integration/scenarios/07_sandbox_logging_alert_backup.sh` 仅检查 `systemctl is-active ssh` 和 `systemd-analyze security`，未测试真实 SSH 登录 + `sudo`，导致该缺陷漏网。
  5. **次生缺陷**：`sandbox.py:174`（`if not missing and not pending:`）导致在未安装 `nginx` 的宿主机上，每次重跑 `apply sandbox` 都会重复要求确认并重启所有已安装服务；`sandbox.py:211` 重启 `ssh.service` 时未持有 `locked_target(SSHD_DROPIN)`、未检查未完成的 `ssh_watchdog` 事务，也未兼容 `ssh.socket` 激活模式。
- **修复建议**：立即将 `"ssh"` 从 `sandbox.py:WHITELIST` 移除（OpenSSH 自带特权分离沙箱，systemd unit 级 `NoNewPrivileges`/`ProtectSystem` 与登录守护进程语义根本冲突）；在 `sandbox.py:174` 仅对实际存在的 unit 判断是否需变更。

---

### [R2 · High] `singbox_service._startup_journal` 会在长运行的 `sing-box.service` 上确定性失败

- **位置**：`lhm/src/lhm/core/singbox_service.py:1945-2004`、`lhm/src/lhm/modules/singbox.py:1056,1431,1973,1990`
- **问题与故障场景**：
  - `_startup_journal` 执行 `journalctl --lines=201 _SYSTEMD_INVOCATION_ID=<id>`，只要当前 invocation 的日志达到 `>= 201` 行、总字节 `> 64 KiB` 或历史中出现过任意 `ERROR` 行即判定失败。
  - 该函数不仅用于重启后的启动验收，还被 `ensure_running` 在**已长期运行的进程**上调用（例如 `configure --add-reality` 之前或幂等复检时）。在默认 `log.level="info"` 下，有真实流量的代理实例很快就会超过 201 行日志，导致此后所有配置变更与状态核验确定性失败，直到人工重启服务。
- **修复建议**：区分“刚刚触发重启后的启动验收”（使用重启前记录的 journal cursor 或 `--since` 限定启动窗口）与“运行态就绪检查”（检查 systemd Active/SubState、MainPID 与监听套接字，而非扫描整个历史 invocation 日志）。

---

### [R3 · High] `singbox` 升级/配置回滚非对称，故障后留下坏候选与卡死的 `.pending` 锁

- **位置**：`lhm/src/lhm/modules/singbox.py:1355-1394,1520-1540,1663-1686,1777-1793`
- **问题与故障场景**：
  - `_restore_version()` 与配置 `restore()` 仅在捕获 `_CandidateFailed` 时触发，而 `_CandidateFailed` 仅在错误消息精确匹配 `"sing-box emitted an error during startup"` 时抛出。若 `systemctl try-restart` 失败、进程静默崩溃或超时未就绪，代码跳过回滚并将新版本/坏配置留在运行状态，同时 `.pending` 锁文件残留在磁盘上。
  - 模块缺少类似 `ssh-hardening recover` 的恢复子命令，此后 `_guard()` 会永久阻断所有 `sing-box` 生命周期操作，直到人工手工清理状态文件。
  - 此外，提交阶段按两文件非原子写入（先写 `receipt` 再写 `versions`，或先写 `profile` 再写 `receipt`），中途掉电或崩溃会产生跨文件分裂状态。
- **修复建议**：将所有启动后失败（restart 报错、崩溃、超时、端口未就绪）统一纳入回滚分支；提供显式 `lhm apply sing-box recover` 清理并核验状态；使用单一事务清单或明确的提交标记顺序保证崩溃可恢复。

---

### [R4 · High] `app-service --enroll` 在 `Type=exec` 启动后未等待 TCP 监听即快照，慢启动服务必然失败并卡死

- **位置**：`lhm/src/lhm/core/app_health.py:543-546`、`lhm/src/lhm/modules/app_enroll.py:270-288`
- **问题与故障场景**：
  - `_enrollment_base()` 生成的 unit 使用 `Type=exec`（systemd 在 `execve()` 返回时即认为启动完成，早于应用调用 `bind()`/`listen()`）。
  - 但 `app_enroll.py` 紧接着调用 `probe(..., previous=None)`；在 `app_health.py:543-546` 中，`previous is None` 分支**只调用一次 `_tcp_snapshot()` 而不进入 `_wait_for_listener()` 轮询**。
  - 任何启动耗时超过 ~100ms（如 JVM/Node/Python/Go 初始化配置）的应用都会在此步骤失败，且在 5 处磁盘状态位置留下未清理的 pending/lock 锁死后续重试（同时缺少前置 `trusted.*` xattr 文件系统探测与恢复子命令）。
- **修复建议**：首次注册应传入显式等待模式（调用 `_wait_for_listener()` 直到监听出现或超时），并在注册前预检目标文件系统是否支持 `trusted.*` xattr，提供失败恢复路径。

---

### [R5 · High] `exposure.py` 的 `_docker_ready()` 在默认 Debian/Ubuntu Docker 安装下必然返回 `unknown`

- **位置**：`lhm/src/lhm/modules/exposure.py:244-272`
- **问题与故障场景**：
  - `_docker_ready()` 要求 `docker.socket` 的 `ActiveState in {"inactive", "failed"}` 才认为 Docker 状态可信。
  - 在标准 Debian/Ubuntu 安装中，`docker.service` 默认配置 `Requires=docker.socket`，因此正常运行的 Docker 主机上 `docker.socket` 必然为 `ActiveState=active`（`SubState=running`）。该条件直接导致 `lhm query exposure` 在所有常规 Docker 宿主上将 Docker 暴露状态误报为 `unknown`。
  - 此外，`exposure.py` 合并 `2>&1` 解析 `ss`/Docker 输出，且对双栈/特定绑定地址的暴露分类存在边界缺口。
- **修复建议**：当 `docker.service` 为 `active/running` 时，允许 `docker.socket` 为 `active/running`（或 `active/listening`）；将 `stdout` 与 `stderr` 分离解析。

---

### [R6 · High] `app_unit.py` 丢弃 `parent_id` 且按字节比对 `/proc/1/mountinfo`，导致堆叠挂载与常规宿主挂载抖动误报

- **位置**：`lhm/src/lhm/core/app_unit.py:913-951,989-1018,1096-1149`
- **问题与故障场景**：
  1. `_mount_rows()` 解析 `/proc/1/mountinfo` 时丢弃了 `parent_id`，后续仅以 `other.mount_id != mount.mount_id` 判定冲突，遇到任何存在子挂载或堆叠 bind mount 的合法布局即拒绝——**这正是 `lhm/README.md:48` 记录的“guest ambiguous mount table 根因未明”问题的直接代码原因**。
  2. 代码在两次 `busctl` 调用之间要求整份 `/proc/1/mountinfo` 字节级完全一致。在生产主机上，任何并发 SSH 登录创建 `/run/user/<uid>`、容器启停或 systemd `PrivateTmp` 都会改变不相关路径的挂载表，造成随机失败。
  3. 同步发现 `app_unit.py` 对 `dpkg` 的 `remove-on-upgrade` 与 0 字节 `.list` 文件过于严格地报错，且存在 `_read` 与 `_input_stamps` 之间的小竞态窗口。
- **修复建议**：保留 `parent_id` 按目标路径挂载子树验证覆盖关系，仅对比目标路径相关的解析挂载点而非整份 `/proc/1/mountinfo` 字节流。

---

### [R7 · High] `lhm check` 与 `lhm query` 存在硬编码漂移、过期基线和 `UNKNOWN` 三态塌缩

- **位置**：`lhm/src/lhm/cli.py:440-448,632-641,951-999,1021-1064,1113-1146`、`lhm/src/lhm/modules/fail2ban.py:56,1265-1278`、`lhm/src/lhm/modules/sandbox.py:275-284`、`lhm/src/lhm/modules/updates.py:193-228`
- **问题分析**：
  1. **过期基线**：`cli.py:633` 中 `query fail2ban` 仍校验 `("bantime", "14400")`（4h），而 `fail2ban.py:56` 默认 `SSHD_BANTIME = "8h"`（`28800`），导致所有默认安装被标红。
  2. **自定义参数永久误报漂移**：`cli.py:441,992` 硬编码端口 `22345`，`fail2ban.inspect()` 用写死的默认值渲染 `desired_conf()` 对比磁盘，任何非默认 SSH 端口或 Fail2ban 阈值都会永久报错。
  3. **`UNKNOWN` 塌缩为 `needs-change`（退出码 `0`）**：`_check_ssh`、`_check_fail2ban`、`_check_sysctl`、`_check_audit`、`_check_alert`、`_check_backup` 返回 `tuple[bool, str]` 而非 `tuple[bool | None, str]`。非 root 运行 `lhm check` 无法执行 `sshd -T` 或读取 fail2ban 数据库时，本应按契约返回 `UNKNOWN`（exit 1），却被归为 `needs-change` 并退出 `0`。
  4. **漏检与误报**：`sandbox.inspect()` 不跳过未安装的 `nginx`，Caddy 主机永久失败；`_check_fail2ban` 在 `caddy_enabled=True` 时未检查 `caddy_jail_live`；`_check_updates`（`cli.py:951-970`）在维护窗口主机上仍要求安装 `unattended-upgrades`（`_configure_window` 从不安装它），且完全忽略 `security_index_verified` 与 `security_source_error`（索引验签失败仍报 `OK`）。
- **修复建议**：所有 `_check_*` 统一返回 `bool | None` 保持三态契约；从已托管配置文件解析当前端口/阈值；同步 `bantime` 目标为 `28800`；在 `_check_fail2ban` 中检查 `caddy_jail_live`，在 `sandbox.inspect()` 中过滤未安装服务；在 `_check_updates` 中适配窗口模式并暴露 `security_index_verified` 失败。

---

### [R8 · High] `lhm-alert.service` 首次运行因缺少目录触发 `226/NAMESPACE`，脚本 JSON 构造非法且空值崩溃

- **位置**：`lhm/templates/lhm-alert.service.tmpl:11`、`lhm/templates/lhm-alert.sh.tmpl:12-19`、`lhm/src/lhm/modules/alert.py:140-176`
- **问题与故障场景**：
  1. `lhm-alert.service.tmpl:11` 声明 `ReadWritePaths=/var/lib/lhm`（未加 `-` 前缀也未使用 `StateDirectory=lhm`），而 `apply_alert` 从不创建 `/var/lib/lhm`。在未运行过 `ssh-hardening` 的机器上，systemd 启动该服务时直接在挂载命名空间阶段以 `226/NAMESPACE` 失败；由于 `_verify()` 只检查 `lhm-alert.timer`，`apply alert` 仍报告 `OK`。
  2. `lhm-alert.sh.tmpl:15-16` 仅对 `"` 做 `sed` 转义即用 `printf` 拼 JSON，未转义 `journalctl` 输出中的换行符、反斜杠与控制字符，导致产出非法 JSON 被 Webhook 服务端拒收；随后 `curl ... || true` 静默吞错且将 `$STATE_FILE` 推进至 `$NOW`，**永久丢失告警**。
  3. `lhm-alert.sh.tmpl:12` 在未开启 `pipefail` 时，若 `fail2ban-client` 输出不含 `Currently banned:`，管道以 `rc=0` 输出空字符串 `""`，触发第 14 行 `[ "$BANS" -gt 0 ]` 在 `set -e` 下直接崩溃。
- **修复建议**：改用 `StateDirectory=lhm` 并在 `apply_alert` 预建目录；改为 Python `json.dumps` + `urllib`（或经 `curl -K` stdin，见 S5）发送，且仅在发送成功后推进 `$STATE_FILE`；对空/非数字 `BANS` 兜底归零。

---

### [R9 · High] `singbox` 的 NSS 源码版本校验与 PID 1 inode 校验在 Ubuntu 及 `apt upgrade systemd` 后阻断运维

- **位置**：`lhm/src/lhm/core/singbox_nss_sources.py:30,156-172,297-304`、`lhm/src/lhm/core/singbox_unit_manager.py`
- **问题与故障场景**：
  - `singbox_nss_sources.py` 硬编码 Debian 12/13 的 systemd/glibc 版本正则，直接拒绝文档声明支持的 Ubuntu 22.04/24.04（以及 Debian binNMU/backports 版本）。
  - `singbox_unit_manager.py` 要求 `/proc/1/exe` 的 inode 与磁盘 `/usr/lib/systemd/systemd` 完全一致。在任何执行了 `systemd` 安全升级但尚未重启/reexec 的主机上，`/proc/1/exe` 指向已删除的旧 inode，导致所有 `sing-box` 服务操作全部失败。
- **修复建议**：按发行版家族放宽合法版本格式校验（基于已验签的 dpkg/ELF 事实而非僵硬的 Debian 版本号正则），并在 `systemd` 升级场景下区分“可信包管理器已更新、待 reexec/reboot”与“不可信篡改”。

---

### [R10 · High] `install-apt-security.sh` 在默认 Debian `/usr/local`（`2755 setgid`）宿主上必然安装失败

- **位置**：`lhm/scripts/install-apt-security.sh:113-134,179,202-205`、`lhm/src/lhm/core/apt_runtime.py:77`
- **问题与故障场景**：
  - 默认 Debian 系统的 `/usr/local` 权限为 `2755`（`rwxr-sr-x`，`root:staff`）。`trusted_dir`（第 115 行）仅校验 `! -perm /022`，放行 `/usr/local`。
  - 在 Linux 下，在带 `setgid` 位的父目录中执行 `mkdir -m 0755 /usr/local/libexec`、`mktemp -d "$libexec/.lhm-apt-security.XXXXXXXX"` 以及后续解压子目录会**自动继承 `S_ISGID`（`02000`）位**。
  - 随后第 202 行的 `find -P "$stage" ... -perm /7022` 以及 `apt_runtime.py:77` 的 `info.st_mode & 0o7022` 立即因检测到 `02000` 位报错 `staged worker tree contains an untrusted path`，导致标准 Debian 主机上首次安装必然失败。
- **修复建议**：创建 `$libexec` 与 `$stage` 后立即执行 `chown 0:0` 并用 `chmod 00755` / `chmod 00700` 显式清除继承的 `S_ISGID` 位，再解压子目录。

---

### [R11 · High] `apt_timer.py` 脆弱的 `systemctl show` 文本解析在真实 systemd 主机上阻断定时窗口配置

- **位置**：`lhm/src/lhm/core/apt_timer.py:241-257,309-378,605-616`（与 `lhm/README.md:45` “no real timer run in a VM” 互证）
- **问题与故障场景**：
  - `_observe_unit`（第 251–252 行）强断言 `len(entries) == len(properties)`，`_confirm_quiesced`（第 612–615 行）强断言 `len(lines) == 3` 且必含 `Job=` 行。但在真实 systemd 上，`Job` 是 D-Bus `(uo)` 结构，空闲无队列任务时 `systemctl show` 常省略该属性（单元测试用模拟输出掩盖了差异），导致实机配置/校验/静默确认无条件失败。
  - `_schedule`（第 340–366 行）直接比对人类可读时间字符串（`"1h"`、`"12h"`、`"1min"`、`"0"`、`"1s"`）与精确 `OnCalendar` 文本，跨 systemd 版本/发行版极易失配；`_verify_guard` 拒绝除 `ConditionACPower=true` 外的其他 `Condition*=` 指令（如容器常见的 `ConditionVirtualization=`）。
- **修复建议**：统一经 `busctl --system get-property` 读取类型化整数微秒（`RandomizedDelayUSec`、`AccuracyUSec`）和 `Job` 元组，并在真实 Debian 12/13 与 Ubuntu 22.04/24.04 systemd VM 上完成验证。

---

### [R12 · High] 无人值守维护窗口在安全升级前以 `missing_only=True` 安装 `needrestart`（含 Recommends）导致死锁

- **位置**：`lhm/src/lhm/modules/updates.py:377-389`、`lhm/src/lhm/core/apt_view.py:32-51,160-178`
- **问题与故障场景**：
  - 当宿主机未预装 `needrestart` 时，`_run_windowed` 在调用 `_security_upgrade` **之前**，打开 `include_base=True, missing_only=True` 视图执行 `view.install(["needrestart"])`（默认 `recommends=True`）。
  - 一旦 `needrestart` 或其依赖/推荐包要求升级任意已安装软件包（例如某个恰好存在待打安全补丁的依赖包），`MISSING_ONLY_HOOK` 立刻以 `"security-only bootstrap refuses to change existing package"` 中止，**永久阻塞每周自动安全更新**。同时该行为也违背文档关于“定时任务仅走 security 仓库”的描述。
- **修复建议**：在交互初始化阶段显式安装 `needrestart`，或在 `_security_upgrade` 之后以 `recommends=False` 安装；或者允许 `collect_restart_report` 优雅降级为 `unavailable` 而不中止安全补丁安装。

---

### [R13 · Medium] `dotfiles/bashrc`、`dotfiles/vimrc` 与 `precheck.sh` 存在回归与语法缺陷

- **位置**：`dotfiles/bashrc:38-45`、`dotfiles/vimrc:25-56`、`precheck.sh`
- **问题分析**：
  - `dotfiles/bashrc:38-45` 无条件覆写 `LC_ALL` 与 `TERM`（破坏 `test_term_info.sh` 的 `inherited`/`empty`/`missing_locale` 测试），且第 40 行 `[ $OS_NAME = "Darwin" ]` 在第 45 行 `export OS_NAME=$(uname -s)` **之前**引用未加引号的 `$OS_NAME`——若两条 terminfo 路径均不存在将直接触发 shell 语法错误。
  - `dotfiles/vimrc:25-56` 无条件执行 `call plug#begin(...)`，在离线主机首次打开 Vim 时直接报错。
  - `precheck.sh`：`dpkg -s` 会将 `deinstall ok config-files` 误判为已安装；用户拒绝初始 `apt update && upgrade` 后，后续 `apt install` 不执行 `apt update`；`set -u` 下未设置 `$SHELL` 会直接崩溃；多余位置参数被静默忽略。
- **修复建议**：恢复 `dotfiles/bashrc` 的保守 `TERM`/`LC_ALL` 回退逻辑并修正 `OS_NAME` 顺序与引号；恢复 `dotfiles/vimrc` 离线零下载行为；修复 `precheck.sh` 的 `dpkg-query` 状态检查、按需 `apt update` 和 `${SHELL:-}` 兜底。

---

### [R14 · Medium] `--json` 输出在 `apply all` 下格式损坏，核心 I/O 缺少编码容错与权限纠偏

- **位置**：`lhm/src/lhm/cli.py:1360-1378,1425-1456`、`lhm/src/lhm/core/runner.py:114`、`lhm/src/lhm/core/files.py:181-185,216-218`
- **问题分析**：
  - `_handle_apply_all` 在 `--json` 模式下仍向 stdout 打印 `dry-run: ...`、`== module ==` 分隔头以及多个独立 JSON 数组（非单个合法 JSON 文档）；`_run_module` 仅对 `ssh-hardening`/`app-service`/`swap` 将进度日志重定向到 stderr。
  - `runner.py:114` 使用严格 UTF-8 解码（无 `errors="replace"`），任何外部命令输出非 UTF-8 字节（如文件名、磁盘卷标、journald 原始日志）都会在 `check=False` 时仍抛出 `UnicodeDecodeError` 导致崩毁；`files.py:181-185` 的 `_read_text` 同理未捕获 `UnicodeDecodeError`。
  - `files.py:216-218` 的 `write_dropin` 在内容一致时直接返回 `"skipped"`，不强制对齐 `mode` 与 `owner`，导致权限漂移无法通过重跑 `apply` 修复。
- **修复建议**：`--json` 模式下所有人类进度信息一律走 stderr 且 `apply all` 输出单一聚合 JSON 对象；`runner.py` 文本解码增加 `errors="replace"`；`write_dropin` 在内容一致但权限/属主漂移时仍修正元数据。

---

### [R15 · Medium] 主机与边缘服务模块已核实的可靠性边界缺陷

集中记录 SSH、Firewall、Fail2ban、Sysctl、Swap、Logging、Backup、Caddy、Sing-box 中已逐行核实的中等可靠性缺陷：

1. **SSH 权限子进程误判异常**（`lhm/src/lhm/modules/ssh_permissions.py:200-250`）：`_fork_chmod` 在父进程未立即关闭 `write_fd` 即在 `status != 0` 检查之前调用非阻塞 `os.read(read_fd, ...)`；子进程异常终止时抛出 `BlockingIOError(EAGAIN)`，被误归入 `_TRANSIENT` 临时错误。
2. **SSH 写入跳过路径污染 Watchdog**（`lhm/src/lhm/modules/ssh.py:2441-2444`）：`permissions.apply` 已变更权限后，若 `write_dropin` 因并发写入返回 `"skipped"`，代码置 `write_attempted=False` 并直接返回，未关掉 `finally` 中的 `_recover_watchdog`，导致事务被误标记为 `phase="failed"`。
3. **Firewall 锁内沿用过期 `status` 及规则解析缺口**（`lhm/src/lhm/modules/firewall.py:436,613,764`、`firewall_ufw.py:306-310,480-508`）：加锁后 `_ordering_problem` 传入的是确认前读取的陈旧 `status`；`firewall_ufw._USER_RULE` 拒绝 UFW 的 `(log)`/`(log-all)` 日志跳转链，与 `firewall._rule_covers` 矛盾；`audit_runtime_rule` 仅识别单端口 `DROP`，遇到 `REJECT` 或端口范围拒放误报 `UNKNOWN`。
4. **Fail2ban 非首次/非文件模式跳过验证与回滚**（`lhm/src/lhm/modules/fail2ban.py:1100-1196`）：常规参数修改走 `transactional=False`，跳过 `fail2ban-client -t` 预检且激活失败时不回滚。
5. **`sysctl --system` 非容忍失败被报为 `CHANGED`**（`lhm/src/lhm/modules/sysctl.py:137-144`）：当 `not load.ok` 且非 `_tolerated(stderr)` 时仍记 `Status.CHANGED`，而 `_verify()` 仅抽查 3 个键，其余 ~25 个内核参数静默失效。
6. **`swap.py` 预激活失败泄漏 `/etc/fstab.bak`**（`lhm/src/lhm/modules/swap.py:563,602-615`）：在 `swapon` 之前即生成 `/etc/fstab.bak`，若激活前校验或 `swapon` 失败，虽然删除了 `/swapfile.lhm`，但遗留了未发生修改的 `/etc/fstab.bak`。
7. **`logging.py` 空值重置误判为 `UNKNOWN`**（`lhm/src/lhm/modules/logging.py:341-350`）：后续 drop-in 用 `SystemMaxUse=` 清空重置策略时，`_policy_value` 返回 `None`，被误报为不可读而非策略冲突。
8. **`lhm-backup.sh` 将 GNU `tar` 退出码 1 当作致命错误**（`lhm/templates/lhm-backup.sh.tmpl:15`）：繁忙宿主机打包 `/etc` 或 `/var` 时文件变动触发 `tar` rc=1（警告），在 `set -e` 下直接失败并删掉归档。
9. **Caddy / Sing-box 启动启用标记与 Fail2ban 撤销顺序问题**（`lhm/src/lhm/modules/caddy.py:994,1027-1031`、`singbox_caddy.py:339,375-379`）：`finally` 中调用 `boot_enable.mark_created()` 掩盖 `systemctl enable` 失败；在 Caddy 发布与回滚完成之前即撤销 Fail2ban direct jail，中间窗口暴露无防护。
10. **`singbox_service.check_reality_port` 未区分套接字状态**（`lhm/src/lhm/core/singbox_service.py:1848-1860`）：未过滤 `LISTEN` 状态，导致 `TIME_WAIT` 或临时端口 8443 误阻断 REALITY 部署；`singbox_reality_target.py` 静态钉死单个 IPv4 地址，目标 CDN 轮换 IP 时缺少受控刷新路径。

---

### [R16 · Medium] APT 更新与源迁移子系统的可靠性边界缺陷

1. **锁与执行顺序缺陷**（`lhm/src/lhm/modules/updates.py:454-475,540,570-580`）：`UpdatesModule.apply` 在等待交互式 `confirm_once` 期间全程持有非阻塞 `CONTROL_PATH` 锁，若定时任务同时触发将直接 `BlockingIOError` 错过本周维护窗口；`_configure_window` 在校验 worker/timer 之前就先改写了 APT 源。
2. **窗口模式无超时 vs 5 秒短锁超时**（`lhm/src/lhm/core/apt_view.py:21,187-197,338-339`）：`windowed=True` 时 `runner.run(..., timeout=None)` 且未设置 `Acquire::http(s)::Timeout`，卡死的镜像源会永久挂起 `apt-daily-upgrade.service` 并占死锁文件；反之 `DPkg::Lock::Timeout="5"` 遇到短暂锁竞争即直接丢弃整周更新窗口。
3. **多架构（Multi-Arch）安全补丁静默扣留**（`lhm/src/lhm/core/apt_view.py:185,277,349`）：`isolated_view` 仅配置原生架构，开启了外部架构（如 `amd64`+`i386`）的主机上 `Multi-Arch: same` 库的安全更新会被静默 hold back 而仍记录 `"completed"`。
4. **维护窗口在 `--dry-run` / 窗外 / 窗内行为矛盾**（`lhm/src/lhm/modules/updates.py:496-516`）：配置策略后，`--dry-run` 报 `PLANNED`（exit 0），窗外报 `SKIPPED`（exit 0），但窗内实跑 `apply updates --security-only`（含 `apply all`）反而报 `FAIL`（exit 1）。
5. **Debian 源迁移边界缺陷**（`lhm/src/lhm/core/apt_source_migration.py:72-77,491-497,536,679-739`、`cli.py:1211-1226`）：同级 `.sources` 已含 `non-free` 时误触发 sibling 冲突；`deb-src` 尾部斜杠差异误判 divergent；将官方 `https://deb.debian.org/debian-security/` 降级为明文 `http://`；写后校验失败不自动还原备份（且 `lhm rollback` 拒绝 `/etc/apt/sources.list`）。

---

### [R17 · Low] 轻微可靠性与运维体验缺陷

- `lhm/src/lhm/modules/backup.py:220`：自检直接执行脚本而非 `systemctl start lhm-backup.service`，未验证 systemd unit 沙箱（如 `target_dir` 含符号链接时的 `ReadWritePaths`）；`validate_target` 允许 `/var/tmp`、`/var/backups` 等系统目录并执行 `chmod 0700`。
- `lhm/src/lhm/modules/fail2ban.py:427`：`_verify()` 用子串 `"sshd" not in status.stdout` 校验，未像第 476 行那样精确匹配 `Status for the jail: sshd`。
- `lhm/src/lhm/modules/services.py:72-73`：`enabled_units()` 在 `systemctl list-unit-files` 失败时吞错返回 `[]`，导致 `apply cleanup-services` 误报 `SKIPPED` 而非 `FAIL`。
- `lhm/src/lhm/core/restart_policy.py:72,144` 与 `core/apt_security.py:26,398-399`：`needrestart` 任何一行 stderr 或非 ASCII 容器/会话名均导致整次扫描作废；Ubuntu 无 `Valid-Until` 源硬设 7 天 `Date` 上限在安静周期可能误报过期；`updates.py:394-396` 失败 outcome 不记录错误摘要。

---

## 三、安全性评审

### [S1 · Critical] `sandbox.py` 对 `ssh.service` 施加不可逆内核沙箱导致远程管理权限丧失

- 详见 **[R1]**（`lhm/src/lhm/modules/sandbox.py:18-29`、`modules/__init__.py:64-66`）。在安全加固语境下，丧失对生产主机的远程提权与紧急应急响应能力属于最高等级的可用性/管理面安全事故，必须作为 P0 优先阻断。

---

### [S2 · High] `dotfiles/vimrc` 首次启动静默执行未校验远程代码与供应链风险

- **位置**：`dotfiles/vimrc:25-56`（由提交 `f154d8b` 引入）
- **风险与攻击场景**：
  - 首次运行 `vim` 时，`vimrc` 自动执行 `silent !curl -fLo ~/.vim/autoload/plug.vim --create-dirs https://raw.githubusercontent.com/junegunn/vim-plug/master/plug.vim`（无 SHA-256 校验、无提交钉死，追踪 `master` 分支），随后自动运行 `PlugInstall --sync`，拉取并加载 16+ 个同样未钉死版本的第三方 GitHub Vim 插件仓库。
  - 若在生产服务器或跳板机上同步本仓库 dotfiles 后打开 `vim`（甚至 `sudo vim`），即等价于在无人工确认、无完整性校验的情况下执行远程任意 Vimscript/Shell 代码，且直接违背根目录 `README.md` 的安全承诺。
- **修复建议**：移除自动 `curl` 与 `PlugInstall` 逻辑；如需插件管理，改为显式手动安装命令，并固定 commit SHA 与校验和。

---

### [S3 · High] OpenSSH 累积 `Port` 指令与 `KbdInteractiveAuthentication` 可绕过 `sshd -T` 生效配置闸门

- **位置**：`lhm/src/lhm/core/checks.py:339-351`、`lhm/src/lhm/modules/ssh_auth.py:54-66,164-181`、`lhm/src/lhm/modules/ssh.py:1197-1215`、`lhm/src/lhm/cli.py:973-999`
- **风险与攻击场景**：
  1. **多端口暴露绕过**：OpenSSH 的 `Port` 属累积指令。若上游 `sshd_config` 或云镜像 `50-cloud-init.conf` 设置了 `Port 22`，而 `99-lhm.conf` 设置 `Port 22345`，`sshd -T` 会依次输出两行 `port 22` 和 `port 22345` 且监听两个端口。但 `parse_sshd_config` 与 `admin_effective_config` 均用后值覆盖前值，`config["port"]` 只看到 `"22345"`，导致 22 端口在“校验通过”的表象下继续暴露。
  2. **PAM 交互式密码登录绕过**：`ssh-hardening.conf.tmpl` 虽然写入了 `KbdInteractiveAuthentication no`，但 `_effective_problems`（apply 重载前闸门）与 `_check_ssh`（`lhm check`）**均未校验 `kbdinteractiveauthentication` 与 `permitemptypasswords`**。若更早的 drop-in 开启了 `KbdInteractiveAuthentication yes`（配合默认 `UsePAM yes`），`99-lhm.conf` 按 first-match-wins 失效，但 `apply ssh-hardening` 与 `lhm check` 均报告 key-only SSH 合规，攻击者仍可进行密码暴力破解。
- **修复建议**：在 `parse_sshd_config` / `admin_effective_config` 中将所有 `port` 行聚合为列表/集合，要求 `effective_ports == {str(port)}`；在 `_effective_problems` 与 `_check_ssh` 中强制校验 `kbdinteractiveauthentication == "no"` 与 `permitemptypasswords == "no"`。

---

### [S4 · High] Fail2ban `--caddy-direct` 禁用缓存且每条 401 派生 4 个进程（远程 CPU/封禁队列 DoS）

- **位置**：`lhm/src/lhm/modules/fail2ban.py:195-198,282-300`、`lhm/src/lhm/core/caddy_guard.py:52-115`
- **风险与攻击场景**：
  - `file` 模式（`--caddy-direct`）显式设置 `ignorecache =` 清空 fail2ban 缓存，并将 `ignorecommand` 设为 `/bin/sh -c '/usr/bin/python3 -I -c "import base64;exec(...)"'`。
  - 每次匹配到一条 401 访问日志，fail2ban 都会同步派生 `sh` + `python3` + **两次** `systemctl show caddy.service`（共 4 个进程）并请求 Caddy admin socket 的完整 `/config/` 做 SHA-256。
  - 未认证远程攻击者以较低速率（例如几十 QPS）发送 401 请求即可在服务端放大为每秒数百次进程创建与 systemd DBus 查询，迅速耗尽 CPU/PID，或阻塞 fail2ban 主队列使 `sshd` 暴力破解封禁失效。
- **修复建议**：不要禁用 `ignorecache`，或改用单次轻量级探测（例如通过常驻只读校验或短 TTL 缓存 + `/proc/<pid>/stat` 启动时间验证替代每条日志派生两次 `systemctl`）。

---

### [S5 · High] `alert` 模块经由 `curl` 命令行参数与不完整 URL 脱敏泄漏 Webhook 密钥

- **位置**：`lhm/templates/lhm-alert.sh.tmpl:17`、`lhm/src/lhm/modules/alert.py:33-64,97`
- **风险与攻击场景**：
  1. `lhm-alert.sh.tmpl:17` 执行 `curl -fsS --max-time 10 ... "$WEBHOOK_URL"`，直接将包含令牌的完整 Webhook URL 暴露在全局可读的 `/proc/<pid>/cmdline` 与 `auditd` 的 `execve` 审计日志中（直接违背 `DESIGN.md:537`）。
  2. `alert.py:33-35` 的 `_host(url)` 仅按 `/` 分割而不按 `?` 或 `#` 分割。当管理员传入无路径斜杠的 URL（如 `https://hooks.example.com?token=SECRET`）时，`_host()` 会将 `?token=SECRET` 原样输出到 dry-run 计划（`alert.py:97`）和 `_redacted()` 错误日志中；同时 `validate_webhook("https://?secret")` 也能绕过空 host 校验。
- **修复建议**：改用 Python `urllib.request`（或在 `curl` 中通过 stdin `--config -` 传入 `url = ...`）避免密钥进入 `argv`；用 `urllib.parse.urlsplit` 重写 `_host()` 与 `validate_webhook()`。

---

### [S6 · High] WAF 与 Caddy 访问过滤存在原始 URI 规范化绕过，且 `--environ` 面临 API Key 日志泄漏风险

- **位置**：`lhm/src/lhm/modules/waf.py:73-76,337-344`、`lhm/templates/caddy-access-filter.conf.tmpl:13`、`lhm/src/lhm/modules/caddy.py:386`
- **风险与攻击场景**：
  1. `waf.py:73-76` 与 `caddy-access-filter.conf.tmpl:13` 对未规范化的 `{http.request.uri}` 做字面匹配。攻击者发送 `/%6cogin`、`//login`、`/./login`、`/login/` 或大小写变体即可绕过路径过滤与 WAF 规则，而后端应用规范化后仍正常路由到 `/login`。
  2. `waf.py` 使用 `api_key {env.LHM_CROWDSEC_API_KEY}` 将 CrowdSec 密钥通过环境变量注入 Caddy，但 `caddy.py:386` 强制检查 Caddy 启动参数包含 `--environ`（Caddy 的 `--environ` 会在启动时把完整进程环境变量打印到 stdout/journald）。若未来将两套逻辑接入同一 Caddy 实例，API Key 将直接泄漏至系统日志。
- **修复建议**：路径匹配应使用规范化路径（如 Caddy `path` matcher 或显式规范化后匹配）；移除 `--environ` 要求或改用 `0600` 凭据文件（`LoadCredential`）传递敏感密钥。

---

### [S7 · Medium] `install-ssh-watchdog.sh` 与 `install-apt-security.sh` 安全基线不一致（以 root 遍历/拷贝非特权目录）

- **位置**：`lhm/scripts/install-ssh-watchdog.sh:23,135-137`（对比 `lhm/scripts/install-apt-security.sh`）
- **风险与攻击场景**：
  - `install-apt-security.sh` 严格校验自身来自干净的 `HEAD` 并通过 `git archive` 落地隔离运行时；但 `install-ssh-watchdog.sh` 缺少 `HEAD` 自检，从工作树 `.venv` 计算身份指纹，并以 **root 身份**直接对调用者的非特权 `$python_prefix` 执行 `find -L` 与 `cp -RL`（跟随符号链接）。若非特权账号或构建目录被污染，存在经典的 symlink 跟随与 TOCTOU 提权面。
- **修复建议**：将 `install-ssh-watchdog.sh` 的校验与安装流程对齐到 `install-apt-security.sh` 的标准（校验干净 `HEAD`、避免 root 跟随非特权目录符号链接）。

---

### [S8 · Medium] Caddy/Sing-box 配置与下载链路的凭据暴露和权限缺口

- **位置**：`lhm/src/lhm/modules/caddy.py:845`、`lhm/templates/Caddyfile.tmpl:5`、`lhm/integration/waf-strict/strict.go:25-28`、`lhm/src/lhm/core/singbox_release.py:260-275,325-364`
- **问题分析**：
  1. `caddy.py:845` 始终以 `0644` 写入 `/etc/caddy/Caddyfile`，即便写入了 `secret=True` 的 sing-box WebSocket UUID 路由路径，导致本机任意非特权用户可读该路由秘密。
  2. `Caddyfile.tmpl:5` 的 admin Unix socket 未显式钉死 `|0600` 权限，也未校验 `/var/lib/caddy` 目录权限，存在同机低权用户访问 Caddy admin API 的隐患。
  3. `strict.go` 作为反代转发 hop-by-hop `Connection` 头，且使用默认 `MaxIdleConnsPerHost=2` 易在高并发下产生连接风暴；同时 `Caddyfile` 代理头剥离清单不如 `strict.go:25-28` 完整。
  4. `singbox_release.py` 以 root 身份并透传环境 `GH_TOKEN` 运行 `curl`/`gh` 下载校验外部制品，未检查 `curl`/`gh` 是否被 setuid/capabilities 篡改，且仅依赖 GitHub release attestation 而非完整 SLSA 溯源。
- **修复建议**：当 Caddyfile 含 secret 路由时切换为 `0640 root:caddy`；在 `Caddyfile.tmpl` 显式钉死 admin socket 权限并校验父目录 `0700`；在 `strict.go` 剥离 hop-by-hop 头；下载阶段降权到无特权用户并清理无关环境变量。

---

### [S9 · Medium] `apt_security.py` 黑名单式源选项解析与 `files.restrict()` 符号链接改权风险

- **位置**：`lhm/src/lhm/core/apt_security.py:174-218`、`lhm/src/lhm/core/files.py:348-355`
- **问题分析**：
  1. `apt_security.py` 的 `_list_options` 使用后写覆盖的字典推导，`_source_is_scoped` 采用黑名单校验（与 `apt_source_migration.py` 的严格白名单不一致）：`signed-by+=` 等 `+/-` 修饰符会被忽略放行，重复键（如 `[allow-insecure=yes allow-insecure=no]`）后者静默覆盖前者，`_source_options` 还使用 `splitlines()` 且未对文件做 `O_NOFOLLOW`/属主校验（注：隔离安全更新本身仍受 `gpgv`/`sqv` 与新生成 `lhm.sources` 保护，影响面在于宿主源分类与非 `--security-only` 路径）。
  2. `files.py:348-355` 的 `restrict()` 直接对路径执行 `os.chmod` 跟随符号链接，若目标路径位于非 root 目录存在 symlink 改权风险。
- **修复建议**：将 `_source_is_scoped` 改为严格白名单并拒绝重复键、`+/-` 修饰符与符号链接，按 `\n` 拆行；`restrict()` 改用 `O_NOFOLLOW` 打开 fd 后执行 `os.fchmod`。

---

### [S10 · Low] 其余已核实的安全加固细节缺口

- **`audit-rules.tmpl:29,44-47`**：第 29 行 `-w /etc/systemd/system/.d/ -p wa -k systemd` 监控了不存在的字面 `.d` 目录；第 44–47 行 `execve` 审计仅覆盖 `arch=b64`，遗漏 `arch=b32` 兼容层系统调用。
- **`dot_sync.sh:94,99`**：`mkdir -p` 发生在 staging/backup 之前（失败时会残留空目录）；`create` 模式遵循调用者当前 `umask`，若宿主 `umask` 过宽可能写出 group/world 可写 dotfiles。
- **`firewall_install_guard.py:372-376`**：检查 `dpkg-divert` / `dpkg-statoverride` 时仅匹配 `"/ufw"`，遗漏了 `fresh_layout()` 列出的 `/etc/rsyslog.d/20-ufw.conf`。
- **`apt_security.py:27-43`**：`_HASH_COMPRESSED` 使用 `apt-helper cat-file` 流式解压并计算 SHA-256 时未设最大解压字节上限（虽受命令超时约束，但建议显式设定上限以防压缩炸弹耗尽 CPU/IO）。

---

## 四、值得肯定的工程实践

本次审查同样验证了仓库中多项达到生产高标准的防御设计，后续重构应坚决保留：

- **无死锁的跨模块锁层次（DAG）**：所有多锁路径均严格遵循 `SSHD_DROPIN -> CADDYFILE.parent -> {UFW, FAIL2BAN, CADDYFILE}` 与 `JOURNALD_DROPIN -> LOGROTATE_CONF` 顺序，杜绝交叉死锁。
- **高强度的 SSH 会话与权限证明**：`ssh_session.py` 与 `firewall_ssh.py` 通过 `/proc` dirfd、boot-id + starttime、网络命名空间与 socket inode 精确绑定当前远程会话，并兼容 Debian `sudo Defaults use_pty`；`core/userkeys.py`（`setpriv` + `O_NOFOLLOW`）与 `ssh_permissions.py`（`O_PATH` 遍历 + 降权子进程）彻底封堵了用户主目录符号链接提权。
- **事务型 SSH Watchdog**：`ssh_watchdog.py` 采用 `fsync` 预写日志、`busctl` 校验瞬态定时器、`flock` 串行化以及 `confirm`/`recover` 禁止绕过确认。
- **隔离 APT 视图与受控安装闸门**：`core/apt_view.py`、`firewall_install_guard.py` 与 `install-apt-security.sh` 在锁内通过 `DPkg::Pre-Install-Pkgs` 验证 `dpkg --audit`、归档 SHA-256、触发器白名单与维护窗口准入，且 `restart_policy.py` 坚持诚实的 report-only 策略（并在 `lhm/README.md:45` 明确记录）。
- **原子备份与 fd 钉死机制**：`core/backup.py`（`0700` 暂存目录 + 硬链接 + POSIX ACL）、`swap.py`（非稀疏 `SEEK_HOLE` 校验 + `findmnt --verify`）、`singbox_artifact.py`（严格归档安全解压）和 `dot_sync.sh`（备份优先、符号链接拒绝、校验写回）均体现出良好的安全意识。

---

## 五、按优先级排序的修复路线图

### P0 — 立即止血（阻断远程锁死与隐蔽 RCE）
1. **移除 `sandbox.py:WHITELIST["ssh"]`**（R1/S1），解除 `lhm apply sandbox` 与 `lhm apply all` 的远程 `sudo`/只读锁死风险，并在集成测试中补充真实 SSH 登录 + `sudo` 回归验证。
2. **修复 `dotfiles/vimrc` 与 `dotfiles/bashrc`**（S2/R13）：移除启动时自动 `curl` 下载与无条件 `PlugInstall`，恢复离线可用性；修复 `bashrc` 中 `$OS_NAME` 声明顺序与无条件覆写 `TERM`/`LC_ALL` 问题，重新跑通 `test_term_info.sh`。
3. **补齐 OpenSSH 生效配置闸门**（S3）：聚合校验所有 `Port` 指令，并在 `_effective_problems` 与 `_check_ssh` 中强制校验 `KbdInteractiveAuthentication no` 与 `PermitEmptyPasswords no`。

### P1 — 短期必改（修复高危可靠性和安全缺口）
4. **修复 `alert` 端到端链路**（R8/S5）：改用 `StateDirectory=lhm`，将 Webhook 调用迁至 Python `urllib`（或 stdin config）彻底消除 `argv` 密钥泄漏，使用 `json.dumps` 编码且仅在成功后推进游标，用 `urlsplit` 修复 `_host()` 脱敏。
5. **解除 Fail2ban `--caddy-direct` 进程放大 DoS**（S4）：恢复缓存或引入轻量校验机制，避免每条 401 派生 4 个进程。
6. **修复 APT Worker 安装与定时维护窗口阻塞项**（R10/R11/R12/R16/S9）：在 `install-apt-security.sh` 显式清除 `/usr/local` 继承的 `setgid` 位；将 `apt_timer.py` 迁至 `busctl` 类型化属性解析并在真实 Debian/Ubuntu VM 验证；调整 `needrestart` 安装时机避免与 `MISSING_ONLY_HOOK` 死锁；改用白名单校验 `.list` 源选项。
7. **修复 `sing-box` 运行态与回滚缺陷**（R2/R3/R9）：拆离长运行进程与重启窗口的 journal 检查；所有启动失败统一回滚并提供 `recover` 子命令；放宽 NSS 校验兼容 Ubuntu 并兼容 `apt upgrade systemd` 后的 PID 1 inode 变化。
8. **修复 `app-service` 与 `exposure` 核心阻塞项**（R4/R5/R6）：`app_enroll` 首次注册启用 `_wait_for_listener()`；修复 `_docker_ready()` 对 `docker.socket=active` 的误判；`app_unit.py` 保留 `parent_id` 并按目标路径子树对比挂载表。
9. **修复 `lhm check` / `lhm query` 与 `--json` 契约**（R7/R14）：恢复全部 `_check_*` 三态返回值、适配窗口主机并暴露 `security_index_verified`、对齐 `bantime=28800` 与动态配置解析、修复 `apply all --json` 输出格式、`runner.py` 增加 `errors="replace"`。
10. **修补 WAF 规范化绕过与安全细节**（S6/S7/S8/R15）：改用规范化路径匹配、消除 `--environ` 与 API Key 冲突、统一 `install-ssh-watchdog.sh` 安全基线、保护含 secret 的 Caddyfile 权限及 admin socket 权限，并修复 `ssh_permissions.py`、`firewall.py`、`fail2ban.py`、`sysctl.py`、`swap.py`、`logging.py`、`lhm-backup.sh.tmpl` 的已核实边界问题。

### P2 — 中期架构收敛
11. **沉淀统一底层原语**：抽取 `core/fs_trust.py` 替换 4+ 套重复的路径信任遍历；为只读探测与流式执行补齐 `Runner` API 消除直接 `subprocess` 调用（A3/A4）。
12. **拆分巨型模块与收敛实验/发布边界**：拆分 `ssh.py`、`singbox.py`、`singbox_service.py`、`app_unit.py`，消除跨模块 `_private` 导入；收缩 `apt_runtime.runtime_identity()` 依赖闭包；收敛 WAF 生产/实验双轨并清理 `waf_activation.py` 等死代码；将 `precheck.sh` 的 PATH 写入迁至 `~/.bashrc.local`（A1/A2/A6/A7）。

---

## 六、验证范围与局限性

- **已执行验证**：
  - `uv run --locked ruff check`（在 `lhm/` 下执行）：**通过（0 错误）**。
  - 全部 33 个独立编号条目（含多子项）均基于 `HEAD`（`040a931`）源码逐行直接核对（覆盖根脚本、`dotfiles/*`、`lhm/DESIGN.md`、`lhm/README.md`、`lhm/scripts/*`、`lhm/templates/*`、`lhm/src/lhm/**`、`lhm/integration/waf-strict/*` 及 `07_sandbox_logging_alert_backup.sh`）。
- **未执行项（环境受限）**：
  - 当前环境为 Windows，`lhm` 依赖 Linux 专属原语（`os.O_NOFOLLOW`、`pwd`、systemd、iptables、dpkg 等），`uv run --locked pytest -q` 在 collection 阶段报 71 个跨平台导入错误，故 **未运行单元/集成测试**。
  - 根仓 Bash 测试脚本（`test_dot_sync.sh`、`test_term_info.sh`）及 Docker/VM 集成场景未在 Linux 环境中执行。
  - 上述所有缺陷的修复均需在目标 Debian 12 / Ubuntu 22.04+ Linux 环境中通过完整 `pytest`、Bash 测试和真实 SSH/systemd 场景回归验证。

---

## 七、Linux `pytest` 回归修复与安全契约对齐记录

在 `1048f3f` 提交后，Linux 宿主实跑 `uv run --locked pytest` 暴露 57 项失败（其余 4,035 项通过、1 项跳过），经逐项排查归为 7 个根因并已全部修复，同时保留 `lhm` 既有的 fail-closed 安全契约：

1. **`app_unit.py`（`test_app_unit.py` 1 项）**：保留 `parent_id` 感知的堆叠挂载校验，同时恢复 `_check_mounts` 对整份 `/proc/1/mountinfo`（`host_mounts` 与 `host_data`）在最终 manager 校验前保持不变的严格稳定性检查，避免漏检并发宿主挂载变动。
2. **`test_cli.py`（1 项）**：在 Linux 默认 `umask 0002` 下测试创建的临时 `99-lhm.conf` 默认权限为 `0o664`，显式 `chmod(0o644)` 以满足可信 drop-in 校验。
3. **`fail2ban.py`（`test_fail2ban.py` 4 项）**：仅在 `transactional` 模式下传递 `backups` 与执行事务回滚；非事务模式下以 `check=False` 执行 `fail2ban-client -t`，配置语法错误仍 fail-closed 报错，客户端缺失时交由 `_verify` 优雅降级为 `SKIPPED`；恢复 `fail2ban-client -t` 之后、重载之前的 `_check_caddy_precedence` 复检。
4. **`firewall.py`（`test_firewall.py` 23 项）**：移除锁内重复的 `_ufw_status(runner)` 轮询，沿用既有锁内 `firewall_ufw.settings(runner)`、本地 IPv6 能力检测与 `_ordering_problem` 实时内核规则复检。
5. **`install-apt-security.sh`（`test_install_apt_security.py` 21 项）**：移除创建 `$libexec` 与 `$stage` 后的冗余 `chown 0:0`（真实以 `root` 运行时 `mkdir`/`mktemp -d` 默认归属 `0:0`），保留 `chmod 00755`/`chmod 00700` 清除 `/usr/local` 继承的 `setgid` 位，兼容非 root 测试夹具。
6. **`singbox.py`（`test_singbox_integration.py`、`test_singbox_reality_lifecycle.py` 共 2 项）**：遵循 `DESIGN.md` 的 fail-closed 约束，恢复 `_startup_rejected` 仅对明确捕获到的 invocation 级启动错误日志（`sing-box emitted an error during startup`）自动回滚；超时或监听消失等不确定状态保持 `unresolved` 事务交由人工排查。
7. **`updates.py`（`test_updates_window_integration.py` 5 项）**：`preflight_timer(runner)` 仅适用于非窗口化旧路径 `_apply_legacy`；维护窗口路径 `_configure_window` 自主配置维护定时器，不再额外调用 `systemctl is-enabled apt-daily-upgrade.timer`。
