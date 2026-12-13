# 日本服务器运维速查

## 连接

```bash
ssh jp        # 已配置免密，直接连
```

## 服务控制

```bash
systemctl status deepseek-scanner     # 状态
systemctl restart deepseek-scanner    # 重启（改完 .env 用）
systemctl stop deepseek-scanner       # 停止
systemctl start deepseek-scanner      # 启动

journalctl -u deepseek-scanner -f     # 实时日志
journalctl -u deepseek-scanner -n 100 # 最近 100 行
journalctl -u deepseek-scanner --since "1 hour ago" | grep "有效 Key"
```

## 看数据

```bash
cd /opt/apikey_leak_detection
wc -l data/*.jsonl                    # 台账行数
tail -5 data/seen_keys.jsonl          # 最近捕获的 key
grep -c "有效" <(journalctl -u deepseek-scanner)  # 有效 key 数量

# 看捕获的 key（打码）
python3 -c "
import json
for l in open('data/seen_keys.jsonl'):
    if l.strip():
        v = json.loads(l)['v']
        print(v[:8] + '...' + v[-4:])
"
```

## 改配置

```bash
vi /opt/apikey_leak_detection/.env
systemctl restart deepseek-scanner
```

改 token 后记得验证：

```bash
curl -s https://api.github.com/user \
  -H "Authorization: Bearer $(grep GITHUB_TOKENS /opt/apikey_leak_detection/.env | cut -d= -f2 | cut -d, -f1)" \
  | head -3
```

## 更新代码

```bash
cd /opt/apikey_leak_detection
git pull
systemctl restart deepseek-scanner
```

## 看门狗

```bash
cat /var/log/dsscan-watchdog.log       # 最近检查记录
/opt/apikey_leak_detection/watchdog.sh # 手动触发一次
```

判定逻辑：5 分钟内无新日志 → 判定卡死 → 自动 `systemctl restart`

## 磁盘

```bash
df -h /                                # 整体
du -sh /opt/apikey_leak_detection/data # 数据目录
journalctl --disk-usage                # 日志占用
journalctl --vacuum-size=100M          # 手动清理
```

`disk-guard.sh` 每小时检查，超 85% 自动清理。

## 故障排查

| 现象 | 检查 | 处理 |
|---|---|---|
| 服务起不来 | `journalctl -u deepseek-scanner -n 50` | 看报错，多半是 .env 问题 |
| 日志刷 401 | token 失效 | 换 token，重启 |
| 卡在 `⏳ 所有 Token 暂不可用` | 配额耗尽 | 等 1 小时 |
| 无新仓库 | `wc -l data/seen_repos.jsonl` | 正常，已扫过 |
| 内存涨到 500M+ | `systemctl show -p MemoryCurrent` | 重启，台账会自动加载 |
| 告警没推送 | 手动 curl 测 webhook | 看 errcode |

## 重置（谨慎）

```bash
systemctl stop deepseek-scanner
rm -rf /opt/apikey_leak_detection/data/*
systemctl start deepseek-scanner
```

会重新扫描所有历史仓库，配额消耗大，一般不必要。

## 服务器信息

| 项 | 值 |
|---|---|
| IP | 64.83.49.141 |
| 系统 | Ubuntu 24.04.1 LTS |
| 配置 | 2 核 / 1.9GB 内存 / 30GB 磁盘 |
| 时区 | Asia/Tokyo (JST) |
| 代码路径 | /opt/apikey_leak_detection |
| 数据路径 | /opt/apikey_leak_detection/data |
| 服务名 | deepseek-scanner |
| 内存上限 | 800MB |
| CPU 上限 | 150% |
