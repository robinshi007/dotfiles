# 待完成任务清单

- **盘点日期**：2026-12-11
- **代码基线**：`main` `4b364a6`（与 `origin/main` 同步）

---

## 1. 立即待办：Linux 目标机复跑完整测试验证

`4b364a6` 修复了 `1048f3f` 后在 Linux 上暴露的 57 项 `pytest` 回归，但尚未在 Linux 宿主上重新验证完整测试矩阵（见 [2026-12-10 审查报告](reviews/2026-12-10-architecture-reliability-security-review.md) 第六/七节）：

- [ ] 在 `lhm/` 下复跑 `uv run --locked pytest`（全量 ~4,093 项测试）。
- [ ] 在仓库根目录复跑 Bash 测试：[test_dot_sync.sh](../test_dot_sync.sh)、[test_term_info.sh](../test_term_info.sh)、[test_precheck.sh](../test_precheck.sh)。
- [ ] 复跑 Docker 集成测试（[lhm/integration/README.md](../lhm/integration/README.md)），重点验证移除 `ssh` 沙箱后的 `07_sandbox_logging_alert_backup.sh`。
- [ ] 完成平台适配验证：[README.md](../README.md#L40) 中 **Ubuntu 26.04** 仍未验证（目前仅验证 Debian 13）。

---

## 2. 核心五项任务的实机验收与功能推进

见 [lhm/README.md](../lhm/README.md#L38-L50)，以下 5 项当前处于暂停检查点，尚未完成生产/真实环境验收：

- [ ] **APT 维护窗口**：仅有离线覆盖，未在真实 VM 中跑过定时任务。
- [ ] **Docker 暴露与策略**：仅实现只读盘点与 `--dry-run` 策略预览；未实现规则下发、包过滤或外部可达性校验。
- [ ] **Site WAF（Caddy + CrowdSec）**：仍为 preview-only，生产激活被阻断；`waf-strict` 仅支持无请求体 HTTP/1 GET 且仅跑了合成测试。尚未在一次性 VM 运行正式验收场景（[waf-acceptance.md](../lhm/integration/waf-acceptance.md) / [waf-trial.md](../lhm/integration/waf-trial.md)）。
- [ ] **Application service（`app-service`）**：3/3 注册验收已在一次性 VM 通过，但无真实宿主机部署；原 guest 上的 `ambiguous mount table` 问题虽在代码层补了 `parent_id` 检查，但原机实证未闭环。
- [ ] **Journald server profile**：仅离线校验，未在真实宿主机验证。

---

## 3. 2026-12-10 审查报告中源码层面尚未修复的问题

`1048f3f` + `4b364a6` 已修掉大部分 P0/P1，但核对源码以下条目仍在：

- [ ] **R5（High）**：[`_docker_ready`](../lhm/src/lhm/modules/exposure.py#L232-L273) 仍要求 `docker.socket` 为 `inactive`/`failed`，在标准 Debian/Ubuntu Docker 宿主上会误报 `unknown`。
- [ ] **S6（High）**：[`_path_expression`](../lhm/src/lhm/modules/waf.py#L73-L76) 与 [caddy-access-filter.conf.tmpl](../lhm/templates/caddy-access-filter.conf.tmpl) 仍直接匹配未规范化的 `{http.request.uri}`；[`waf.py`](../lhm/src/lhm/modules/waf.py#L37) 用环境变量注入 CrowdSec API Key 与 [`caddy.py`](../lhm/src/lhm/modules/caddy.py) 强制 `--environ` 的冲突未解决。
- [ ] **S8（Medium）**：含 secret 路由的 Caddyfile 权限、`Caddyfile.tmpl` admin socket 权限、`singbox_release.py` 下载阶段降权与清理 `GH_TOKEN` 尚未处理。
- [ ] **R9（部分）**：[`singbox_nss_sources.py`](../lhm/src/lhm/core/singbox_nss_sources.py) 已补齐 Ubuntu 22.04/24.04，但 `singbox_unit_manager.py` 在 `apt upgrade systemd` 后未 reexec 导致的 PID 1 inode 失配未处理。
- [ ] **已知边界（2026-11-23 复审延续）**：Ed25519 公钥无子群点校验（stdlib 限制）。

---

## 4. P2 中期架构债

见 [2026-12-10 审查报告](reviews/2026-12-10-architecture-reliability-security-review.md) 第五节 P2：

- [ ] **A1 模块拆分与去私有耦合**：虽已拆出 `ssh_keys.py`、`ssh_config.py`、`checkers.py`，但 `ssh.py`、`singbox.py`、`singbox_service.py`、`app_unit.py`、`cli.py`、`fail2ban.py`、`caddy.py` 仍偏大，且 `singbox_caddy.py`、`firewall.py`/`firewall_ssh.py` 仍直接导入跨模块 `_private` 符号。
- [ ] **A2 WAF 双轨收敛与死代码清理**：生产 [`waf.py`](../lhm/src/lhm/modules/waf.py) 与试验版 [waf-strict](../lhm/integration/waf-strict/README.md) 仍割裂；[waf_activation.py](../lhm/src/lhm/modules/waf_activation.py) 等未接线代码及 `docker_policy.py` 重复采集路径尚未清理/收敛。
- [ ] **A3 消除绕过 `Runner`**：[`caddy_guard.py`](../lhm/src/lhm/core/caddy_guard.py#L50)、`waf.py`、`singbox_*`、`firewall_install_guard.py`、`swap.py` 仍有直接 `subprocess`/`exec_fn` 调用。
- [ ] **A4 路径信任原语收口**：尚未抽取统一 `core/fs_trust.py` 替代 4+ 套重复实现。
- [ ] **A6 APT Worker 指纹解耦**：[`runtime_identity`](../lhm/src/lhm/core/apt_runtime.py#L35-L57) 仍对全部 `src/lhm/**/*.py` 和 `templates/**/*.tmpl` 计算哈希，无关改动即令已安装 worker 失效，且缺少受支持的原地升级脚本。
