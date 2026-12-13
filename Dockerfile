FROM python:3.10-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TZ=Asia/Tokyo

# 时区数据 + 健康检查用的 curl
RUN apt-get update && apt-get install -y --no-install-recommends \
        tzdata ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /data

COPY requirements.txt /app/
# 不指定镜像源，用容器默认的 PyPI；日本服务器直连即可
RUN pip install -r requirements.txt

COPY github_env_scanner.py /app/

# 非 root 运行
RUN useradd -m -u 1000 scanner \
    && chown -R scanner:scanner /app /data
USER scanner

# 健康检查：进程存活 + 台账目录可写
HEALTHCHECK --interval=5m --timeout=10s --start-period=2m --retries=3 \
    CMD python -c "import os,sys,time; \
d='/data'; \
ok=os.path.isdir(d) and os.access(d, os.W_OK); \
sys.exit(0 if ok else 1)"

CMD ["python", "-u", "github_env_scanner.py"]
