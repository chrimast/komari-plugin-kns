# Changelog

This file records public releases. Private development history before the first public release is intentionally not included.

## [1.4.17] - 2026-12-30

- 安装节点第 2 步「配置协议」中，移除按钮改为标题栏右侧的红色 ×，展开或折叠时都能直接移除待安装的协议，不影响已安装节点。

## [1.4.16] - 2026-12-30

- 安装和重配 Hysteria2 节点时可设置跳跃端口范围和间隔，增加 OneBox 能力检查，并将跳跃参数写入订阅。
- 隔离环境控制面 6 步通过；真实客户端和服务端通过用户态 UDP 转发跨 4 个端口下载 6 MiB 成功。真实 nftables 规则和重启恢复未实测。

## [1.4.15] - 2026-12-28

- 去掉安装节点第 3 步「确认并下发」摘要区块的内边距。

## [1.4.14] - 2026-12-27

- 将 Komari 机器清单自动同步间隔从 15 秒调整为 60 秒。
- 机器卡片系统信息移至标题下方单独显示，并压缩 OneBox 只读扫描提示。

## [1.4.13] - 2026-12-27

- 去掉虚拟化分类筛选，机器卡片标签移到机器名称右侧。机器筛选栏右侧的操作按钮按两列两行排列。

## [1.4.11] - 2026-12-26

- 精简机器与节点页面，默认显示全部机器，批量只读扫描覆盖全部在线机器。
- 旧版“不纳管”和禁用远程安装标记不再生效。管理员可主动向在线机器下发安装任务，新探针自动部署仍由独立开关控制。
- 普通 TLS 支持留空 SNI 交由 OneBox 选择，具体能力取决于节点安装器；改进 NAT 端口冲突检查和订阅统计。保留 MiChongs 单主内核，不引入 Tsubasa。

## [1.4.10] - 2026-12-22

- 插件更新栏与 WAF 布局统一，操作按钮随窄屏换行。

## [1.4.9] - 2026-12-22

- 新节点使用 OneBox 主运行时（MiChongs sing-box），保留旧 Xray 节点管理；Reality 留空由节点优选，更新栏加入仓库链接。已有机器请先升级 OneBox 脚本和 sing-box 内核。

## [1.4.8] - 2026-12-15

- Removed the page-only theme switch (跟随 / 亮色 / 暗色) from the top bar. The page always follows the Komari theme, reacts when Komari switches, and ignores any preview saved by an older version.
- The empty top bar is hidden on narrow screens.

## [1.4.7] - 2026-12-15

- Fix: the plugin page was squeezed to a 300px column and pushed to the right edge, with a large blank area beside Komari's sidebar, when the browser window was 768px to 1023px wide (a phone in desktop-site mode is about 980px). Komari 1.6.2 switches its sidebar to the desktop style from 768px but only gets its two-column admin layout from 1024px, so the iframe's 300px intrinsic width sized the content column. While the page is open it now keeps Komari's two-column layout in that range, and removes the rule when the page unloads.

## [1.4.6] - 2026-12-13

- Machines & nodes: the machine list is now up to four columns on wide screens and falls back to three, two and one column by itself as the width shrinks (each card keeps at least 260px), instead of the fixed three / two / one steps.
- Tests: `tests/admin.test.js` is aligned with the current install-check and attention flows (10 tests that had been failing since the previous releases).

## [1.4.5] - 2026-12-13

- Machines & nodes: the machine list is more compact (tighter cards, gaps, buttons and node rows; empty status lines no longer take space; the always-visible permission hint is now only a tooltip). It stays a three-column grid on wide screens and falls back to two / one column on narrow ones.
- Removed the "单列卡片" and "紧凑列表" display modes, the layout switch, its saved `kns-machine-view` preference and the related code and styles.

## [1.4.4] - 2026-12-08

- AnyTLS can use Reality (needs OneBox `1.0.19`, sing-box only): choose "Reality" under Transport security in the install-node advanced options. No domain or certificate is needed and the SNI may be left empty for automatic selection; fingerprint, handshake domain and handshake port are available. The node is emitted to v2rayN, v2rayNG, sing-box and the plain URI list. Mihomo, Stash, Loon and Shadowrocket have no AnyTLS + Reality and skip it (counted as skipped); Surge never supported AnyTLS.
- Reality is rejected for Hysteria2, TUIC and the other protocols.

## [1.4.3] - 2026-12-08

- Install-node protocol list: Trojan and VMess are removed. Every protocol's listen port now follows the VLESS port: the template port when set, otherwise one random high port (20000-59999) picked once and reused, and it skips ports already in use. A port you type by hand is kept.
- AnyTLS gains a Padding scheme (written into the sing-box inbound; needs OneBox 1.0.17) and idle-session check interval / timeout / minimum idle sessions (written into the Mihomo and sing-box subscriptions).
- `.protocol-fields` no longer sets `display:grid` itself.
- Reality SNI auto-selection comes from OneBox `1.0.18`, fetched from `main`: the probe rejects any candidate whose `/` redirects (3xx), and at most 16 candidates are probed (regional sites first, then global). Nothing changes in KNS itself.

## [1.4.2] - 2026-12-07

- The OneBox installer is now always fetched from `chrimast/onebox` `main`; the pinned commit and SHA-256 are gone, so a new OneBox release no longer needs a matching KNS release. OneBox script updates take the script just downloaded as the target (OneBox `1.0.16`). Trade-off: whatever is on that branch runs as root on the probes.
- The default template's listen port can be left empty (or `0`): each new probe then gets its own random high port (20000-59999) that avoids ports already in use there. An explicit port still works, and existing templates keep theirs.
- Subscription formats trimmed to the common ones: V2RayN, V2RayNG, sing-box full, Clash / Mihomo (full and provider), Shadowrocket, Stash, Loon, Surge and the URI list. Removed: Quantumult, Quantumult X, Surfboard, Mellow, SS, SSSub, SSD, Trojan / VLESS / Hysteria2 URI lists and sing-box outbounds. SubConverter targets were trimmed the same way.
- New profiles and the first-run profile default to V2RayN, V2RayNG and sing-box full; the default `format` is sing-box full. Saved profiles lose removed formats on load (an empty profile gets the defaults) and a removed SubConverter default target falls back to Clash.
- The panel can now upgrade the Xray kernel on its own ("升级 Xray 内核" next to the sing-box button, shown once Xray is installed). The request carries `engine: "xray"`, the callback and the probe version are checked against the Xray runtime, and the machine card shows the Xray version and service state. Refused when Xray is not installed.
- Verified on a real Debian 13 probe with OneBox `1.0.16`: install, Xray XHTTP node, import, claim, reconfigure and remote uninstall all worked with working client connections, and the probe was cleaned up afterwards.

## [1.4.1] - 2026-12-07

- Existing Xray VLESS XHTTP Reality nodes can now be scanned, imported and claimed. A claimed node keeps its UUID, Reality keys, path and VLESS Encryption, is renamed to `kns-<id>`, and its mode, path, padding and encryption are recorded so a later reconfigure starts from the real settings. Multi-user nodes, other transports and nodes without saved keys are listed with the reason they cannot be imported.
- First-run setup and the settings page now let you choose the default template by hand: protocol (VLESS + Reality, VLESS XHTTP Reality, Hysteria2, AnyTLS) and its options (vision flow; XHTTP mode, path, padding, VLESS Encryption and its authentication; SNI for Hysteria2 and AnyTLS). The kernel follows the protocol (XHTTP uses Xray, the others sing-box), and a mismatching `engine` is rejected. Options are validated by the same rules as a manual install, and a probe discovered later is installed with exactly this template. Existing installations keep their VLESS + Reality template.
- Pin OneBox `1.0.15` (adapter `1.9.0`) from `chrimast/onebox` commit `14cde9e` with SHA-256 `018335c8e188a6baf91be4b3752ef5daafec94ddc07eab14ffb48b7464fde8e8`. This OneBox release also adds an interactive Xray menu.

## [1.4.0] - 2026-12-07

- Add the `VLESS XHTTP Reality` protocol, served by a new Xray runtime (`onebox-xray`) next to the shared sing-box runtime. Options: XHTTP mode, path, padding bytes, VLESS Encryption (`native`, `xorpub`, `random`, `none`) and its authentication (`x25519`, `mlkem768`). Flow defaults to `xtls-rprx-vision`.
- Pin OneBox `1.0.13` (adapter `1.9.0`) from `chrimast/onebox` commit `e09309c` with SHA-256 `a315c0e5e860df7d9ce3464d7330a2a29a5f207443405b12e9ba84bba4e5b570`.
- Validate callbacks per runtime engine: wrong engine, XHTTP transport, padding and encryption strings are rejected. Reconfiguring cannot move an instance between runtimes.
- Subscriptions: URI (`type=xhttp&mode&path&extra&encryption`), V2RayN/V2RayNG and Mihomo/Stash carry the node. sing-box, Loon, Quantumult X, Surge/Surfboard and Shadowrocket skip it because they cannot represent XHTTP with VLESS Encryption, and the skipped count is reported.
- Plugin update checks and downloads now read releases from `chrimast/komari-plugin-kns`.

## [1.3.5] - 2026-11-20

- Automatically run an installation preflight when an authorized online machine is selected; preserve protocol settings while the read-only check runs.
- Check earlier uncertain Agent tasks for completion before scanning the current OneBox inventory. Clear the dispatch restriction only when both checks succeed, without changing the original task result.
- Show every blocking task on its machine card and provide task details, explicit acknowledgement, and retry controls inside the installation wizard.
- Include recently scanned OneBox listeners in automatic port allocation and server-side conflict checks, including nodes not yet managed by KNS.
- Keep OneBox script `1.0.11` and adapter `1.8.0` pinned; this release changes the KNS installation and task review flow.

## [1.3.4] - 2026-11-20

- Pin OneBox script `1.0.11` by its immutable `v1.0.11` release URL and SHA-256.
- Keep adapter schema 1 and version `1.8.0`.
- Fix interactive menu lock contention so browsing does not hold the shared operation lock, while mutations remain serialized with KNS and ACME.

## [1.3.3] - 2026-11-18

- Pin OneBox script `1.0.10` by its immutable `v1.0.10` release URL and SHA-256.
- Replace the Microsoft `bing.com` default for self-signed TLS certificates with `www.python.org`; Hysteria2, TUIC, AnyTLS, share links, and KNS legacy discovery/import now share the non-Microsoft default and read the certificate CN when `SELF_DOMAIN` is missing.
- Keep adapter schema 1 and version `1.8.0`.

## [1.3.2] - 2026-11-14

- Pin OneBox script `1.0.9` by its `v1.0.9` release URL and SHA-256.
- Include Netnod and NLnet Labs in the default European SNI candidates, expanding the catalog to 29 hosts.
- Limit this new batch to independent civilian organizations; keep adapter schema 1 and version `1.8.0`.

## [1.3.1] - 2026-11-14

- Pin OneBox script `1.0.8` by its immutable `v1.0.8` release URL and SHA-256.
- Include corrected regional SNI labels and strict region-first candidate ranking from OneBox `1.0.8`.
- Keep adapter schema 1 and version `1.8.0`.

## [1.3.0] - 2026-11-14

- Pin OneBox script `1.0.6` by its immutable `v1.0.6` release URL and SHA-256.
- Keep the adapter at schema 1, version `1.8.0`; callbacks still require the exact adapter and script versions.
- Replace static version badges with a live release badge and clarify the Komari manifest compatibility requirement.
- Add quick-start navigation, a deployment diagram, responsive illustration sizing, and links to the detailed documentation.

## [1.0.15] - 2026-11-11

- Standardize existing KNS node names once on upgrade and use those names in subscription output.
- Apply the same standard name format to single-node installs.

## [1.0.14] - 2026-11-11

- Add localized country and region names beside flags in machine filters and pickers.

## [1.0.13] - 2026-11-11

- Add a quick machine filter for Komari-reported regions.
- Display and filter Komari-reported virtualization types, including KVM and LXC, and mark missing reports as unrecognized.

## [1.0.12] - 2026-11-11

- Bundle OneBox script 1.0.5, which removes fixed memory preflight thresholds and reports actual command failures.
- Keep PID headroom protection and RAM-based SNI concurrency adjustment; use the preset when automatic SNI scanning cannot run.
- Clarify likely OOM termination when a remote task exits with code 137.

## [1.0.11] - 2026-11-11

- Bundle OneBox script 1.0.4, which includes available swap in maintenance preflight while honoring visible cgroup limits.
- Clarify effective RAM+swap headroom in resource errors.

## [1.0.10] - 2026-11-11

- Bundle OneBox script 1.0.3 with lower memory gates for routine node operations and a separate gate for kernel upgrades.
- Show measured available memory and the per-operation minimum in resource failure messages.
- Pin the managed OneBox script to its immutable v1.0.3 release tag.

## [1.0.9] - 2026-11-11

- Bundle OneBox script 1.0.2, which automatically detects the server egress region and prioritizes matching Reality SNI candidates while preserving global fallback.
- Keep KNS script update verification aligned with the pinned OneBox script version and checksum.

## [1.0.8] - 2026-11-11

- Generate consistent default node names as country flag, country, Komari machine name, protocol, and port for installs, automatic provisioning, and legacy-node takeover.
- Look up country from the machine's public IP on demand; manual names bypass lookup and lookup failures do not block remote tasks.
- Preserve names of nodes already registered before this release; the new format applies to newly created or taken-over nodes.
- Explain the naming rule and IP geolocation lookup in the installation flow.

## [1.0.7] - 2026-11-10

- Block new remote changes after unresolved or timed-out tasks, including tasks carried over from earlier releases; allow them again after the alert is acknowledged.
- Show the actual blocking reason when an install target is skipped.

## [1.0.6] - 2026-11-10

- Correct Loon node syntax and include VLESS Reality, Hysteria2 obfuscation, bandwidth, ALPN, and AnyTLS settings.
- Include Quantumult X Reality public key, short ID, and VLESS flow; bracket IPv6 endpoints and report unsupported node types as skipped.
- Include documented Hysteria2 ALPN, bandwidth, and Salamander settings in Surge subscriptions.
- Apply protocol and tag filters to legacy subscription nodes and include their matching fields in snapshot invalidation.
- Mark ambiguous Komari dispatch responses for reconciliation and block further remote mutations until the machine has been checked and the alert handled.
- Explain blocked machine install targets and uncertain remote tasks in the workspace.

## [1.0.5] - 2026-11-10

- Show every supported native client format in existing subscription link dialogs, including Loon and Quantumult X.
- Keep the profile's configured pre-generated formats and token unchanged; generate other formats on demand.

## [1.0.4] - 2026-11-10

- Allow resolved task failures and health incidents to be acknowledged without deleting their history; new incidents are shown again.
- Permit fresh initialization when only known empty KNS directories remain, while protecting existing files and services.

## [1.0.3] - 2026-11-10

- Isolate subscription, machine and settings drafts from unrelated background state updates.
- Validate current machine and task state when submitting new installs instead of rejecting unrelated revisions.
- Protect forms while saving, avoid duplicate batch scans, and mark interrupted installation responses as unknown.
- Move installation to a side drawer with a scrollable machine picker; improve offline-target handling, full UUID search and draft tracking.

## [1.0.2] - 2026-11-10

- Name newly claimed nodes consistently with subscription names, including NAT ports.
- Reuse an in-flight claim when the same idempotency key is retried and report dispatch failures accurately.
- Correct the legacy node takeover and batch operation documentation.

## [1.0.1] - 2026-11-10

- Remove machines and their managed nodes from KNS and subscriptions when they are deleted from Komari.
- Avoid revision conflicts between consecutive read-only machine scans and report common scan failure causes.
- Scan online managed machines and claim supported nodes in sequence; verify live presence before sending remote commands.
- Improve machine card borders in light and dark themes.
- Install verified KNS updates from the settings page through Komari's plugin manager.

## [1.0.0] - 2026-11-10

First public release.

- Manage Komari machines and OneBox proxy nodes from a single workspace.
- Install, inspect, reconfigure, restart, reinstall, and uninstall supported nodes.
- Discover and take over supported legacy OneBox inbounds while preserving their node settings.
- Create filtered subscription profiles for URI, Clash / Mihomo, sing-box, Loon, Surge / Surfboard, Quantumult X, Shadowrocket, Stash, Mellow, V2RayN / V2RayNG, Shadowsocks, SSD, and protocol-specific URI lists.
- Choose simple Clash rule templates through an optional external SubConverter; native client formats do not require it.
- Use advanced protocol settings for ALPN, certificate verification, VLESS Reality flow / fingerprint / SpiderX / handshake, Hysteria2 bandwidth / obfs, VMess alterId / cipher, TUIC congestion control / UDP relay, and Shadowsocks methods.
- Follow the Komari light / dark theme automatically, with a page-only preview control and compact embedded navigation.
- Select machines with distinct selection cards, batch selection, clear selected state, and a structured install review with task dispatch status.
- Track remote task status and resolve stale attention items after successful follow-up operations.
- Store state and subscription snapshots as private `0600` files; encrypted offline export remains available with an independent passphrase.
- Pin the reviewed OneBox adapter `1.8.0` at commit `66c18c352dc591e58075b6c10468ff7bc3bba233`.
