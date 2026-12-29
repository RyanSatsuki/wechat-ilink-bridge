# msg-relay Hook 长轮询驱动说明

本目录提供纯转发模式的 hook 长轮询脚本：

- `ilink-watch.sh`：每轮执行一次两段式长轮询（`ilink.py poll` -> 原子落盘 `ilink-pending.json` -> 点亮 Owner `typing` -> `ilink.py commit` -> `wake` 唤醒外部消费方）。
- `ilink-warm-wait.sh`：可选的热态守候辅助脚本，供外部消费方在空闲窗口内等待后续消息。

## 安全与精简约定

- **纯转发**：脚本不生成、改写或润色任何回复内容；外部消费方通过 `ilink.py send <to> <ctx> - --key <message_id>` 传入文本原样发送。
- **仅转发文本（默认）**：图片、文件、语音、视频由 `ilink.py poll` 直接忽略并仅记录类型日志，默认不下载媒体、不调用 `fetch-media`。
- **陌生人默认拒绝**：非白名单发送者在 `ilink.py poll` 阶段被直接拒绝（不入队、不下载、不回复）。
- **无敏感正文落日志**：`poll.log` 和 `relay.log` 仅记录时间、事件类型与状态码；`wake` 告警仅包含状态类别（如 `token_expired`、`poll_failing`、`owner_config_failing`、`seen_corrupt`、`pending_corrupt`、`recovered`），不包含消息正文。
- **无后台守护/自更新/定时分发**：不包含 systemd 服务、keeper 守护、cron 分发器、记忆合并、订阅提醒或自更新逻辑。
- **权限**：脚本以 `umask 077` 运行，数据目录和状态目录权限为 `0700`，队列/锁/日志文件权限为 `0600`。

## 环境变量

- `HATCH_HOOK_RUNTIME`：Hook 运行时脚本路径（提供 `log`、`silent`、`wake` 函数）。
- `ILINK_DATA_DIR`：数据目录（默认 `$HOME/msg-relay-data`）。
- `ILINK_HOOK_STATE_DIR`：Hook 状态目录（默认 `$HOME/hooks/state`）。
- `ILINK_CLIENT`：`ilink.py` 路径（默认 `$ILINK_DATA_DIR/ilink.py`）。
- `ILINK_CONFIG`：可选，指定 `relay.conf` 配置文件路径（不设置时使用内置安全默认值）。
