# msg-relay — 精简纯转发微信 iLink 客户端（slim-forwarder）

`msg-relay` 是一个精简、安全默认、仅负责收发转发的微信 iLink 官方协议客户端，适用于在隔离环境中配合 hook 长轮询机制使用。

## 核心特性与安全默认

- **中性标识**：默认应用名与 `client_id` 前缀均为 `msg-relay`，欢迎语与日志均为中性文本。
- **纯文本转发**：
  - 入站仅将白名单内 Owner 的文本消息写入待转发队列（`ilink-pending.json`）并触发 hook；
  - 图片、文件、语音、视频消息默认直接忽略，仅记录类型日志，不下载；
  - 出站（`send` / `proactive`）仅接受外部传入的文本原样发送，不在程序内生成、改写或润色内容。
- **默认拒绝陌生人**：未绑定或非白名单账号的消息不入队、不下载、不回复；出站发送同样校验白名单（fail-closed）。
- **单 Owner 绑定窗口**：`ilink.py bind` 打开可配置绑定窗口（默认 600 秒 / 10 分钟），绑定后 `owner.json` 仅包含 Owner 一人；新增白名单只能手动编辑本地 `owner.json` 或 `relay.conf`，不能通过微信消息添加。
- **权限与防提交**：数据目录与状态目录创建时强制 `0700`，`session.json` 等凭证与状态文件强制 `0600`；`.gitignore` 默认忽略 `data/`、日志、媒体、凭证与本地配置文件。
- **无正文日志与自动轮转清理**：`relay.log` / `send_audit.jsonl` / `poll.log` 不记录消息正文，仅记录时间、类型与成败；按大小轮转并自动清理，保留期不超过 7 天。
- **媒体默认关闭**：`media.download_enabled = false`，若显式开启，自动清理保留期不超过 24 小时。
- **无第三方网络请求**：仅与微信 iLink 官方接口（`https://ilinkai.weixin.qq.com` 及开启媒体时的微信 CDN）通信；已移除自更新、版本检查、订阅更新、记忆合并、systemd 守护、keeper、定时维护分发器与内置 LLM/echo 守护。
- **保留能力**：`typing` 输入状态提示、`health` 健康检查（告警仅含状态类别，不含消息正文）、`watchdog` 心跳检查、幂等发送账本（`--key`）。

## 集中配置

完整配置项与中文注释见 [relay.conf.example](relay.conf.example)。
**无需创建配置文件即可安全运行**——缺省时程序自动采用全部安全默认值。如需覆盖，复制 `relay.conf.example` 为 `relay.conf`（或通过环境变量 `ILINK_CONFIG` 指定路径）。

查看当前生效配置（非敏感项）：

```bash
python3 ilink.py config-show
```

## 隔离环境部署步骤

### 1. 准备隔离环境与依赖

- Python 3.10+、`bash`、`jq`、`flock`（Linux `util-linux`）。
- 安装依赖：

```bash
pip install -r requirements.txt
```

- 指定持久化且隔离的数据目录与 hook 状态目录（不要放在 `/tmp`）：

```bash
export ILINK_DATA_DIR="$HOME/msg-relay-data"
export ILINK_HOOK_STATE_DIR="$HOME/hooks/state"
```

- 运行环境预检：

```bash
python3 ilink.py preflight
```

### 2. 扫码登录（人工操作一次）

```bash
python3 ilink.py qrcode
python3 ilink.py login <qrcode-id>
```

确认 `$ILINK_DATA_DIR/session.json` 权限为 `0600`、目录权限为 `0700`。切勿提交或外传 `session.json`。

### 3. Owner 绑定与白名单核对（在启动 hook 之前执行）

```bash
python3 ilink.py bind
```

看到 `BIND_WAITING:600` 后，在 10 分钟内用你的微信账号向 bot 发一条消息完成绑定（输出 `BIND_OK:<owner_id>`）。

核对白名单：

```bash
cat "$ILINK_DATA_DIR/owner.json"
```

确认仅包含你自己的微信账号 ID。如需添加第二个本人账号，只能手动编辑本地 `owner.json` 的 `owner_ids` 或 `relay.conf` 的 `security.extra_allowed_user_ids`，无法通过微信消息添加。

### 4. 启动 Hook 长轮询收发

将 `examples/hook/ilink-watch.sh` 接入你的 hook 运行时（每 ~5 秒触发一轮），传入：

- `HATCH_HOOK_RUNTIME`：hook 运行时库路径
- `ILINK_DATA_DIR`：数据目录
- `ILINK_HOOK_STATE_DIR`：状态目录
- `ILINK_CLIENT`：`ilink.py` 绝对路径

外部消费方收到 `new_wechat_messages` / `pending_wechat_messages` 唤醒后：
1. 原子认领队列：`mv "$ILINK_HOOK_STATE_DIR/ilink-pending.json" "$ILINK_HOOK_STATE_DIR/ilink-processing.json"` 并 `touch` 续租；
2. 读取文本消息并交由外部逻辑处理；
3. 将外部生成的回复原文通过 stdin 原样发送：

```bash
printf '%s' "$REPLY_TEXT" | python3 ilink.py send "$TO" "$CTX" - --key "$MSG_ID"
python3 ilink.py typing "$TO" stop
rm -f "$ILINK_HOOK_STATE_DIR/ilink-processing.json"
```

健康检查（离线/在线）：

```bash
python3 ilink.py health --offline
python3 ilink.py health
```

## 回滚与卸载步骤

提供自动化脚本 [scripts/uninstall.sh](scripts/uninstall.sh)，先用 `--dry-run` 预演，确认后执行：

```bash
# 预演检查将清理的目标
bash scripts/uninstall.sh --dry-run --data-dir "$ILINK_DATA_DIR" --state-dir "$ILINK_HOOK_STATE_DIR"

# 正式执行（停止 hook 进程、清理残留 cron/systemd、删除 session.json 与数据/状态目录）
bash scripts/uninstall.sh --yes --data-dir "$ILINK_DATA_DIR" --state-dir "$ILINK_HOOK_STATE_DIR"
```

手动等效步骤：
1. 在 hook 调度器中停用/删除 `ilink-watch.sh`；
2. 终止残留进程：`pkill -f ilink-watch.sh; pkill -f ilink-warm-wait.sh`；
3. 检查并移除残留定时任务：`crontab -l`；
4. 删除凭证、数据目录与状态目录：`rm -rf "$ILINK_DATA_DIR" "$ILINK_HOOK_STATE_DIR"`。

## 测试

所有测试均使用 mock 替代微信 iLink 接口，不发起真实网络请求：

```bash
python3 -m unittest discover -s tests -v
```
