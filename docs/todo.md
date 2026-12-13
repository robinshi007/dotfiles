# 待完成任务清单

- **盘点日期**：2026-12-11
- **代码基线**：`main` `4b364a6`（与 `origin/main` 同步）

---

## 1. 立即待办：Linux 目标机复跑完整测试验证

本轮（2026-12-14）`lhm/` 离线 Ruff 检查通过；离线环境缺少 Pyright，未执行类型检查。

历史验证：`4b364a6` 修复了 `1048f3f` 后在 Linux 上暴露的 57 项 `pytest` 回归（见 [2026-12-10 审查报告](reviews/2026-12-10-architecture-reliability-security-review.md) 第六/七节）。以下 Debian 13 结果不代表本轮复跑：

- [x] 在 Debian 13 x86_64（Python 3.13.18）的 `lhm/` 下运行 `uv run --locked pytest -q`：4092 通过，1 跳过，0 失败。
- [x] 修正测试夹具后，在 Debian 13 的仓库根目录复跑 Bash 测试，3/3 通过：[test_dot_sync.sh](../test_dot_sync.sh)、[test_term_info.sh](../test_term_info.sh)、[test_precheck.sh](../test_precheck.sh)。
- [x] 2026-12-13 在一次性 Debian 13 x86_64 VM（Docker 26.1.5、cgroup2、Ubuntu 24.04 镜像）上全量复跑 [Docker 集成测试](../lhm/integration/README.md)：`sudo ./run.sh` 退出码 0，8 PASS、1 SKIPPED、0 失败。移除 `ssh` 沙箱后，`07_sandbox_logging_alert_backup.sh` 的 25 项检查全部通过。`06` 通过 7 项检查后因 netlink 受限而跳过，未完整验证 `auditd` 的实时行为。
- [x] 2026-12-13 Debian 13 KVM 原生 `auditd` 补验通过，独立于跳过的容器测试 `06`。`lhm apply audit` 成功，`auditd` 为 active，27 条规则生效，`enabled 2`（不可变）、`lost 0`；`augenrules --check` 退出码 0。再次 apply 无变更，配置与生效规则的哈希、`auditd` PID 均未变。
- [ ] 完成平台适配验证：[README.md](../README.md#L40) 中 **Ubuntu 26.04** 仍缺可用 VM，Ubuntu 24.04 容器测试不能替代该版本的 VM 验收。

---

## 2. 核心五项任务的实机验收与功能推进

见 [lhm/README.md](../lhm/README.md#L38-L50)，以下 5 项当前处于暂停检查点，尚未完成生产/真实环境验收：

- [x] **APT 维护窗口**：实机定时器自然触发已验证；无符合条件的升级，未验证安全软件包实际版本变更。
  - [x] 2026-12-13 Debian 13 KVM 实际配置每周日 08:00–09:00 UTC 维护窗口，两个定时器均为 `enabled`、`active`，且 `Persistent=no`。窗口内于 08:24:31 UTC 手动启动真实的 `--windowed` 服务，退出码 0，`scan_status=ok`，仅生成报告（`report-only`），符合条件的安全升级为 0 项，未重启系统或执行 reexec。
  - [x] 2026-12-13 Debian 13 KVM 将窗口调至每周日 08:31–08:35 UTC（`Persistent=no`）。定时器于 08:31:00 UTC 自然触发，服务于 08:31:11 UTC 完成，退出码 0，结果为 `completed` / `report-only` / `ok`，符合条件的升级为 0 项。
- [ ] **Docker 暴露与策略**：只读盘点和 `--docker-policy` 离线预览不写规则。正式安装的 CLI 可显式运行 `docker-restrict FILE --confirm-temporary` 临时限制新连接；未部署到真实主机，不代表生产验收、持久化或互联网可达性验证。
  - 2026-12-13 安装版 CLI：离线 Debian 13 完整 QEMU 虚拟机（Docker 26.1.5+dfsg1、iptables-nft、未安装 UFW），通过官方安装脚本安装，在恢复控制台 TTY 实测。共享锁竞争时未写规则；正常运行 60.369 秒后验证回滚。允许来源 HTTP 200，拒绝来源新连接超时，已有连接及对照端口正常；跳转/RETURN/DROP 计数 12/4/8，filter/NAT 规范化哈希恢复，无残留。
  - 最终安装版 CLI（wheel `45d38651cf7c`、firewall `e4e3042f2caf`）：两台隔离的 Debian 13 无网卡客机均未安装 UFW。分别验证过滤生效（跳转/RETURN/DROP 计数 3/1/2）后，每次仅向一个进程发送 `SIGKILL`：仅终止调用进程（返回码 -9），0.322 秒后规则移除；仅终止监督进程（调用进程警告并返回 1），0.314 秒后规则移除。两次 nft/filter/NAT 均与基线完全一致，四组请求均返回 HTTP 200，无锁被占用，无相关进程或规则残留。
  - 待测：调用与监督进程同时失效、漂移及回滚失败。已安装 UFW 时的配置可信性检查仅有离线测试覆盖。
  - P1：实验性 `docker-policy` 仅限离线一次性 VM，[独立验收尚未执行](../lhm/integration/docker-policy/README.md#installed-docker-policy-checklist-not-run)，不用于生产。写入异常后核验实际结果，不自动重放。规则丢失至手动恢复期间可能暴露；仅 `active` 且目标一致时可用 `recover` 恢复缺失规则。确认 `remove` 只删除归属完全匹配的规则；若同一目标已恢复干净基线且规则不存在，仅可清除 `pending` 或 `removing` 日志，不写规则，拒绝清除 `active`。
  - 2026-12-13 [隔离测试](../lhm/integration/docker-policy/README.md)：仅在离线 Debian 13 QEMU 客机内独立运行 `integration/docker-policy/run.py`。真实 Docker 26.1.5、iptables-nft、单个 IPv4 TCP 桥接 NAT 策略端口：按来源放行或丢弃新连接（DROP 1→2，RETURN 1），已有连接与对照端口仍可用。清理后 filter/NAT 规范化哈希均恢复，无 LHM 测试规则或链残留。
  - 2026-12-13 离线客机复验（SHA-256 前缀：`run.py 72795226d49f`、`client.py b1ee3bfd4afc`）：两次独立运行均继承忽略 `SIGCHLD` 的设置。正常运行退出 0；另一次在规则全部提交后，客机内独立观察进程通过 pidfd 仅终止测试写入进程，监督进程仍运行，按预期退出 1。独立核验回滚后 filter/NAT 规范化哈希与基线一致，无 LHM 链或跳转残留；四组客户端与端口组合各在同一长连接上取得两次 HTTP 200。
  - 2026-12-13 P1：`--dry-run apply firewall --docker-policy` 可选 `--docker-exposure FILE`。在隔离网络命名空间离线测试 Debian 13 空 VM 上真实 Docker 守护进程的盘点报告：非空策略匹配 0 条，仍阻断；空策略返回 `no_rules`。合成的已发布端口匹配 1 条仍阻断；拒绝 `absent`/`missing` 状态矛盾、仅暴露未发布端口的冲突记录及等价 IPv6 重复项。未改动在线规则。
- [ ] **Site WAF（Caddy + CrowdSec）**：仅支持固定版本的 stock 预览，生产激活被阻断；`waf-strict` 仅支持无请求体 HTTP/1 GET 且仅跑了合成测试。尚未在一次性 VM 运行正式验收场景（[waf-acceptance.md](../lhm/integration/waf-acceptance.md) / [waf-trial.md](../lhm/integration/waf-trial.md)）。
  - `waf-strict` 构建摘要不匹配：同用 Go 1.27.4，旧版 `a057d44` 复现了已批准的 Caddy SHA-256 `57a07bb4…`；`1048f3f` 修改 `strict.go` 的空闲连接池后，当前源码两次构建均得到 `03d4289e…`。独立审查前拒绝当前产物，保留原可信摘要。
  - 2026-12-13 P1：已实现 `--check-assets` 离线只读校验，逐级拒绝符号链接，通过同一文件描述符检查并读取各项输入。strict 运行器通过同一已封印且校验过的 `memfd` 执行 Caddy。42 项针对性测试通过，不代表 VM 验收；仍缺经独立审查的离线包清单 `sha256.json` 摘要及完整测试夹具，未激活 WAF。
- [x] **Application service（`app-service`）**：一次性 VM 的 3/3 注册验收及隔离虚拟机真实部署均通过，非生产部署。已补充 `parent_id` 检查，但未复现原 guest 的 `ambiguous mount table`，原机根因仍未确认。
  - 2026-12-13 在全新隔离的 Debian 13 QEMU TCG 完整虚拟机（NSS 仅 `files`）中，修复 Debian `procps` 的 `newconffile`、`remove-on-upgrade` 解析后，通过 CLI 交互注册 `myapp` 成功。服务为 active，静态 UID/GID 为 `999/990`。在私有挂载命名空间内确认根目录只读、状态目录可写，inode 与可信标记匹配。`/healthz` 返回 HTTP 200，响应体完全匹配。第二次执行普通 apply 无变更、未重启，PID 不变。
  - 2026-12-13 Debian 13 KVM 主测试机 `lhm-test` 仅运行 `--dry-run`：NSS 配置 `files systemd` 未通过仅允许 `files` 的检查。`/proc/self/mountinfo` 和 `/proc/1/mountinfo` 各 26 条记录均通过检查，但未覆盖原 guest 的应用挂载命名空间。
- [x] **Journald server profile**（2026-12-13）：在 Debian 13 KVM（systemd 257）原生执行 `lhm apply logging --profile server` 成功。journald 重启并完成 flush，直接从 `/var/log/journal` 读到持久化样本，无待处理变更。`query` 显示合并配置符合预期（最大用量 512M、保留可用空间 1G、保留期 30 天），`logrotate -d` 通过。再次 apply 后文件和 journald PID 均未变。未实测负载下的容量限制、到期清理或系统重启后的持久性。

---

## 3. 2026-12-10 审查报告中源码层面尚未修复的问题

`1048f3f` + `4b364a6` 已修掉大部分 P0/P1，但核对源码以下条目仍在：

- [x] **R5（High）**：[`_docker_ready`](../lhm/src/lhm/modules/exposure.py#L297) 已修复运行中 Docker 被误报为 `unknown` 的问题，[回归测试](../lhm/tests/test_exposure.py#L336) 覆盖 `active/listening` 和 `active/running`。
  - 2026-12-13 `exposure.py` 候选方案：记录套接字 `dev/inode` 和服务 `MainPID/InvocationID` 快照，在每次 Engine GET 前及采集结束时核对。全程共用 3 秒预算，不重试；任何失败或快照变化均丢弃本次采集的全部证据。
  - VM 实测真实 Docker 26.1.5（cgroup v2）：空环境及 8、32 个无网络容器三种场景均观测到预期数量，测试容器已清理。每次连接前的最后一次检查与 `connect` 之间仍有竞态，若服务此时退出，连接仍可能触发套接字激活，无法保证零激活。
- [ ] **S6（High）**：离线 [WAF](../lhm/src/lhm/modules/waf.py) 已用原生 `method` + `path`，忽略路径大小写及尾斜杠；[Fail2Ban](../lhm/src/lhm/modules/fail2ban.py) 仅覆盖部分等价写法（每处分隔符最多 32 个斜杠）。[Caddy](../lhm/src/lhm/modules/caddy.py) 无密钥基线允许有或无 `--environ`，拒绝单元环境覆盖。未来部署凭据前必须检查实际生效的服务启动命令并拒绝 `--environ`，不能从 LHM 进程环境推断；仍须验证上游路由一致性、凭据安全交付及故障时拒绝放行，生产激活仍阻断。
  - 2026-12-13 P1：Debian 13 实机使用 Fail2ban 1.1.0 `fail2ban-regex --usedns=no` 离线验证合成日志：journald 命中 5/5、误报 0/4；文件日志（IPv4/IPv6 套接字对端）命中 81/81、误报 0/114；EPOCH 命中 195/195。未操作运行中的 jail 或防火墙，未激活生产环境。
  - [x] 2026-12-13 全新隔离的 Debian 13 QEMU 虚拟机（无外部网卡，Caddy 2.11.2、Fail2ban 1.1.0-8）：通过真实 CLI `--caddy-direct` 配置并核验 `/admin/login` 防护。来自虚拟机内部私有 veth 的 TEST-NET 源地址连续收到 5 次真实 HTTPS 401 后被自动封禁，两个 nftables 集合均包含该地址，流量被阻断；解封后两个集合均为空，HTTPS 恢复 200。
  - 已观察到 IPv4/IPv6 的 TCP/QUIC 规则，未逐一实测所有流量组合。未注入日志、手动封禁或修改宿主机规则；不代表 WAF 生产验收通过。
- [x] **S8（Medium）**：源码修复已完成，离线回归测试和代码审查均已通过。
  - [x] 2026-12-13 Debian 13 VM 降权与环境隔离验证：使用 `_fetch_identity`，向 `Runner.stream` 显式传入 `env={}`，确认子进程以 `_apt`（`42:65534`）运行，无附加组和有效 capabilities，`umask 077`，未继承父进程设置的模拟令牌 `GH_TOKEN` 和 `GITHUB_TOKEN`。
  - 同日 Debian 13 KVM：`_apt` 匿名下载固定版本 sing-box `1.14.5`（amd64），SHA256 匹配，发布元数据获取成功。Debian 的 `gh` 2.46 不支持 `release verify-asset`，拒绝 `--format`；实际调用生产验证代码抛出 `SingBoxArtifactError`，并非认证失败。未安装或执行下载的制品。
  - 修复前，经签名验证的 `gh` 2.107.0 支持 `--format`，但缓存目录只读，匿名验证报错 `no valid Sigstore verifiers could be initialized` 并停止，并非认证失败。
  - [x] 修复后，`HOME` 和配置目录保持只读，每次调用为 `_apt` 单独创建 `0700` 的 `XDG_CACHE_HOME`（不能隔离同 UID 的进程）。在私有挂载命名空间内绑定挂载经签名验证的 `gh` 2.107.0，匿名端到端验证当时的最新版 sing-box `v1.14.9`（release ID `476970540`）：SHA256 匹配，签名声明验证通过，临时文件已清理。未使用凭据，未安装制品；宿主机仍为不支持 `verify-asset` 的 `gh` 2.46。
  - 同一 Debian VM 使用测试身份和路径验证临时文件与 UNIX 套接字：含模拟密钥标记的配置文件权限为 `0640`，测试 GID 为 `65534`，扩展 ACL 已清除。套接字 `0600`、父目录 `0700` 时通过；套接字 `0660` 或父目录 `0750` 时均被拒绝。
  - [x] Debian VM 使用真实 `caddy` 账户（未使用替身）补验：含模拟密钥标记的临时文件为 `root:caddy 0640`，扩展 ACL 已清除；`caddy` 可读，`_apt` 读取被拒绝。该 VM 无历史备份。
  - Debian Caddy 2.6.2 将 `|0600` 当作套接字文件名的一部分，实际权限为 `0775`，回环测试失败。经签名验证的 trixie-backports 2.11.2 通过 11/11 项检查。在私有网络隔离的服务中以 `caddy` 用户运行，父目录权限为 `0700`，真实套接字从旧版 `0200` 迁移至 `0600`，inode 不变，回环响应已改变。版本预检要求最低稳定版 2.7.3，实测拒绝 2.6.2、接受 2.11.2。
  - [x] 在完整隔离的 Debian 13 虚拟机中，Caddy 2.11.2 使用发行包自带的服务单元，无 drop-in。运行配置与旧版托管配置精确匹配，套接字地址不带权限后缀，实际权限为 `0200`。在 CLI 确认执行 `lhm apply caddy` 后，父目录为 `0700`、套接字为 `0600`，HTTP 返回 308，后端返回 200。再次执行显示 `SKIPPED`，服务 `InvocationID` 未变。
  - 验证范围：仅限上述 VM 场景，未进行生产部署或真实凭据验证。源码已将含密 Caddyfile 收紧至 `root:caddy 0640`、清除扩展 ACL 并保护新备份。
  - [ ] 生产环境：私下审计历史 `Caddyfile.bak*` 的权限和 ACL，必要时轮换凭据。历史备份不会自动修改，可能泄密。
  - WAF 变更前先运行 `lhm apply caddy`。在线迁移仅接受与旧版托管配置精确匹配的运行配置、`0200` 套接字和可信的 `0755` 或 `0700` 父目录；最终严格要求目录 `0700`、套接字 `0600`。若重载无法迁移，在维护窗口停止 `caddy.service` 后重跑。
  - sing-box 下载已降权，`gh release verify-asset` 隔离匿名运行，不继承令牌或登录状态。若 CLI/API 要求认证，普通更新失败，不跳过验证或回退到首次安装的固定版本。
- [x] **R9**：[`singbox_nss_sources.py`](../lhm/src/lhm/core/singbox_nss_sources.py) 已补齐 Ubuntu 22.04/24.04；`singbox_unit_manager.py` 已修复 `apt upgrade systemd` 后未 reexec 时 PID 1 仍引用已删除 inode 的识别逻辑，并补充离线回归测试。此时仍拒绝操作，维护前须人工核验。
  - 2026-12-13 Debian 13 VM：PID 1 可执行文件与磁盘文件的 inode 一致；完整运行 `inspect_sources` 时因系统级动态加载器预加载项按预期拒绝操作。
  - 另一台完全离线的 Debian 13 虚拟机使用经签名验证的真实软件包升级 systemd（257.9 → 257.13）。升级前 `inspect_sources` 通过；`dpkg --unpack` 后 PID 1 仍引用已删除的旧 inode，与磁盘文件不一致。因软件包尚未配置完成，构建状态检查先抛出 `SourceError`，未验证 `StalePID1Error` 专用分支。
  - `dpkg --configure` 后 inode 恢复一致，`inspect_sources` 再次通过，未手动执行 reexec。虚拟机关机时出现两条系统总线警告。
  - [x] 另行受控注入（非软件包升级）：`systemd` 与 `libnss-systemd` 均为 257.13，原子替换 systemd 可执行文件，保持 SHA256 和文件元数据一致。PID 1 仍引用已删除的旧 inode，`inspect_sources` 抛出 `StalePID1Error`。在虚拟机内执行 `systemctl daemon-reexec` 后 inode 恢复一致，检查通过；`dpkg` 状态文件哈希未变，失败单元数为 0。
- [ ] **已知边界（2026-11-23 复审延续）**：Ed25519 公钥无子群点校验（stdlib 限制）。

---

## 4. P2 中期架构债

见 [2026-12-10 审查报告](reviews/2026-12-10-architecture-reliability-security-review.md) 第五节 P2：

- [x] **A1 模块拆分与去私有耦合**：前期已拆出 SSH 密钥与配置、巡检、恢复控制台及网卡探测；随后分两阶段将 Caddy 探测、文件管理、运行时、发布与恢复移至 `core/`，`caddy.py` 仅负责编排（1489→337 行）。已进一步拆分 `ssh.py`、`singbox.py`、`singbox_service.py`、`app_unit.py`、`cli.py`、`fail2ban.py` 六个入口模块。AST 统计仅覆盖 `firewall.py`、`firewall_ssh.py`、`singbox_caddy.py`，跨模块 `_private` 符号引用点合计 88→53→0。
  - Docker 策略已拆出 `docker_live`、`docker_restrict`、`docker_transaction` 和 `docker_persistent`。此前隔离实验和临时限制回滚不覆盖安装版 `docker-policy` 的 `install`、`status`、`recover`、`remove` 生命周期，仍待独立 VM 验收。
- [x] **A2 WAF 预览契约与死代码清理**：[`waf.py`](../lhm/src/lhm/modules/waf.py) 仅支持固定版本的 stock 预览；预览与验收均拒绝混用 stock 和 strict 处理器，strict 仅供实验，生产激活仍阻断。已移除 `waf_activation.py`、`WafEvidence` 和 `docker_policy.py` 的重复采集路径，Docker 暴露数据统一使用规范化记录。
  - [ ] **A2 剩余：统一配置构建器与模板**：待 [waf-strict](../lhm/integration/waf-strict/README.md) 通过一次性 VM 验收及集成验证后，再以单一经审查的构建器和模板替换 stock 目标。
- [x] **A3 消除绕过 `Runner`**：`Runner.stream` 支持有界字节流，dry-run 仅执行固定的离线 swap 清单探测。隔离运行的守卫脚本内嵌同一进程执行内核；SSH 权限修复仅为 `chmod` 派生子进程，不执行外部命令。
- [x] **A4 路径信任原语收口**：`app_unit`（经 `unit_paths`）、`app_identity`、`app_health`、`singbox_service`（经 `singbox_service_host`）、`apt_timer`、`apt_source_migration`、`apt_runtime`、`maintenance` 和 `docker_policy` 已共享 [`core/fs_trust.py`](../lhm/src/lhm/core/fs_trust.py) 的逐级打开与校验原语。递归目录树检查和经批准的路径别名仍保留各自的显式规则。
- [x] **A6 APT Worker 指纹解耦**：v3 指纹仅覆盖 [`WORKER_FILES`](../lhm/src/lhm/core/apt_runtime.py) 声明的源码与模板依赖闭包，已通过针对性离线验收。[安装脚本](../lhm/scripts/install-apt-security.sh) 支持 `--upgrade --from <已审查的旧提交 SHA>`，仅允许使用完全相同的固定版 CPython 镜像，校验失败即拒绝升级。已移除旧版 `unattended-upgrades` 模板及渲染逻辑。
  - 2026-12-13 Debian 13 VM：从源码运行 `worker_main --probe` 和 `worker_main --probe --windowed`，结果均与 v3 `runtime_identity` 完全一致。
  - Debian 13 隔离补验：分别基于真实提交 `aecb7a86` 和已核验的工作区快照创建测试提交，使用同一 CPython 3.13.18 实际安装 v2，再从 v2 升级至 v3。安装和升级后两种探针均匹配对应版本的指纹；缺少维护窗口策略时按预期拒绝执行。
  - [x] 2026-12-13 Debian 13 KVM：v3 在维护窗口内手动启动的 `--windowed` 服务中完成扫描（仅报告）。验后已恢复原 APT 源列表、定时器和服务，`dpkg --audit` 无异常，保留 v3。
  - [x] 2026-12-13 Debian 13 KVM：定时器自然触发后，v3 完成仅报告扫描，未变更软件包版本。定时器和 APT 源列表已恢复并与原配置一致，两种探针均匹配 v3 指纹。
