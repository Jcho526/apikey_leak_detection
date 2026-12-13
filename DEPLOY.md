# 日本服务器部署指南

## 前置检查

```bash
# 服务器上确认有这些
docker --version          # >= 20.10
docker compose version    # >= 2.0（注意是 compose 子命令，不是 docker-compose）
git --version
```

如果没装 Docker：

```bash
curl -fsSL https://get.docker.com | sh
sudo systemctl enable --now docker
sudo usermod -aG docker $USER   # 需要重新登录生效
```

---

## 方式一：Docker 部署（推荐）

### 1. 拉代码

```bash
cd /opt
sudo git clone https://github.com/Jcho526/apikey_leak_detection.git
sudo chown -R $USER:$USER /opt/apikey_leak_detection
cd /opt/apikey_leak_detection
```

### 2. 配置凭证

```bash
cp .env.example .env
chmod 600 .env
vi .env
```

填进去：

```ini
GITHUB_TOKENS=ghp_你的token

WECOM_LOG_WEBHOOK=https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxx
WECOM_ALERT_WEBHOOK=https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=yyyy
```

> 多个 token 用逗号分隔：`GITHUB_TOKENS=ghp_a,ghp_b,ghp_c`
> webhook 留空也能跑，只是不推送，日志写本地。

### 3. 建数据目录

```bash
mkdir -p data
```

### 4. 构建并启动

```bash
docker compose up -d --build
```

如果拉 `python:3.10-slim` 卡住（国内网络常见），换镜像加速：

```bash
# 方案 A：用 Docker Hub 镜像站（日本服务器一般直连就行）
# 直接重试即可

# 方案 B：改用其他 base image
sed -i 's|python:3.10-slim|python:3.10-slim-bookworm|' Dockerfile
docker compose up -d --build
```

### 5. 验证

```bash
# 看是否在跑
docker compose ps

# 看日志
docker compose logs -f --tail=50

# 看到这些就正常：
#   🚀 DeepSeek 全网盲扫机 3.5 启动 | Tokens: 1 | 关键词: 22
#   Token 初始状态: T1:5000
#   ═══ 第 1 轮扫描开始 ═══
#   📂 第 1 轮: 发现 N 个新仓库，开始扫描...
```

### 6. 常用运维

```bash
# 停
docker compose down

# 重启（改完 .env 后必须重启）
docker compose restart

# 更新代码
git pull && docker compose up -d --build

# 看资源占用
docker stats deepseek-scanner

# 进容器调试
docker compose exec deepseek-scanner sh
```

---

## 方式二：裸机部署（无 Docker）

Docker 拉不下来时用这个。

```bash
sudo apt update && sudo apt install -y python3 python3-venv git curl

cd /opt
sudo git clone https://github.com/Jcho526/apikey_leak_detection.git
sudo chown -R $USER:$USER /opt/apikey_leak_detection
cd /opt/apikey_leak_detection

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

cp .env.example .env
chmod 600 .env
vi .env
```

创建 systemd 服务：

```bash
sudo tee /etc/systemd/system/deepseek-scanner.service > /dev/null <<'EOF'
[Unit]
Description=DeepSeek API Key Leak Scanner
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%i
WorkingDirectory=/opt/apikey_leak_detection
EnvironmentFile=/opt/apikey_leak_detection/.env
ExecStart=/opt/apikey_leak_detection/.venv/bin/python -u github_env_scanner.py
Restart=always
RestartSec=30
StandardOutput=journal
StandardError=journal

# 安全加固
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/apikey_leak_detection/data

[Install]
WantedBy=multi-user.target
EOF
```

> 把 `User=%i` 改成你的用户名，或者直接用 `User=scanner` 并提前 `useradd -m scanner`。

**关于 EnvironmentFile**：systemd 对 `.env` 的解析比 docker compose 严格——
不支持引号内换行，`#` 注释行可以但含中文注释建议删掉。
如果 `.env` 读不进去，改用直写方式：

```bash
sudo systemctl edit deepseek-scanner --full
# 在 [Service] 段加：
Environment="GITHUB_TOKENS=ghp_xxx"
Environment="WECOM_LOG_WEBHOOK=https://..."
Environment="WECOM_ALERT_WEBHOOK=https://..."
```

注意这样凭证会出现在 `systemctl cat` 输出里，仅限单人服务器使用。

启动：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now deepseek-scanner
sudo systemctl status deepseek-scanner
sudo journalctl -u deepseek-scanner -f
```

---

## 时区

代码用 `datetime.now(timezone.utc)` 取时间阈值，不受服务器时区影响。
但日志时间戳用的是本地时间，建议设置一下看着顺眼：

```bash
sudo timedatectl set-timezone Asia/Tokyo
```

---

## 监控

### 看台账增长

```bash
watch -n 60 'wc -l /opt/apikey_leak_detection/data/*.jsonl'
```

`seen_repos.jsonl` 每天增长几万到十几万行属正常。

### 磁盘占用

```bash
du -sh /opt/apikey_leak_detection/data
```

JSONL 每行约 60 字节，100 万仓库 ≈ 60MB。跑一个月也不会超过 1GB。

### 容器健康

```bash
docker inspect --format='{{.State.Health.Status}}' deepseek-scanner
# healthy
```

### 告警没推送？

先测 webhook 通不通：

```bash
curl -X POST 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=你的key' \
  -H 'Content-Type: application/json' \
  -d '{"msgtype":"text","text":{"content":"test"}}'
# 期望 {"errcode":0,"errmsg":"ok"}
```

如果返回 `errcode:93000`，说明 webhook key 错了或已被删。

---

## 排查

| 现象 | 原因 | 解决 |
|---|---|---|
| `未配置 GITHUB_TOKENS` | .env 没生效 | 确认 `docker compose config` 能看到变量 |
| 日志刷 `❌ Token ... 无效（401）` | token 失效 | 重新生成 token |
| 卡在 `⏳ 所有 Token 暂不可用` | 配额耗尽 | 正常，等 reset（约 1 小时） |
| `[403]` 刷屏 | 搜索限流 | 正常，脚本会自动等待 |
| 无新仓库 | `seen_repos` 已覆盖 | 正常，说明扫过了 |
| 内存持续增长 | JSONL 加载 | 重启容器即可，不会丢数据 |

### 重置台账（谨慎）

想从头扫一遍：

```bash
docker compose down
rm -rf data/*
docker compose up -d
```

> 这会让脚本重新扫描所有历史仓库，配额消耗大，一般不必要。

---

## 安全建议

1. **`.env` 权限设 600**，不要 commit
2. **不要映射端口**，扫描器不需要被访问
3. **token 用最小权限**：只要读公开仓库，别给 `admin:*`
4. **服务器防火墙只开 SSH**

```bash
sudo ufw allow 22/tcp
sudo ufw enable
```

---

## 预期产出

基于实测数据：

| 指标 | 数值 |
|---|---|
| 单轮耗时 | 约 3-10 分钟（取决于新仓库数） |
| 每轮配额消耗 | 50-150 次（core 5000/h 上限） |
| 每小时轮次 | 6-12 轮 |
| 日均扫描仓库 | 数千到上万 |
| 有效 key 概率 | 低，但泄漏的 key 会被捕获 |

真实产出取决于 GitHub 上当前的泄漏情况，不是脚本能决定的。脚本保证的是**不遗漏、不重复、及时发现**。
