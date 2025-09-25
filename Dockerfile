# -------- 第一阶段：构建 --------
FROM python:3.12-slim AS builder

# 安装系统依赖，编译工具和 pycairo 相关库
RUN apt-get update && apt-get install -y sudo \
    patchelf \
    python3-brlapi \
    pkg-config \
    libcairo2-dev \
    gcc \
    g++ \
    make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# 复制依赖文件
COPY requirements.txt .

# 创建虚拟环境，安装依赖和 Nuitka
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install nuitka \
    && /opt/venv/bin/pip install -r requirements.txt

# 复制项目代码
COPY . .

# 用 Nuitka 编译 start.py，输出到 build 目录
RUN /opt/venv/bin/python -m nuitka \
    --standalone \
    --output-dir=build \
    start.py

# 检查生成的文件并重命名
RUN if [ -f "build/start.dist/start" ]; then \
        mv build/start.dist/start build/start.dist/run.bin; \
    elif [ -f "build/start.dist/start.bin" ]; then \
        mv build/start.dist/start.bin build/start.dist/run.bin; \
    else \
        echo "Error: No compiled file found"; \
        ls -la build/start.dist/; \
        exit 1; \
    fi

# -------- 第二阶段：运行 --------
FROM debian:bookworm-slim

# 安装运行时依赖
RUN apt-get update && apt-get install -y \
    iptables \
    sudo \
    libssl3 \
    libstdc++6 \
    zlib1g \
    ca-certificates \
    python3-brlapi \
    && rm -rf /var/lib/apt/lists/*

ENV LANG C.UTF-8
WORKDIR /app

# 复制编译产物和配置文件
COPY --from=builder /app/build/start.dist/ /app/
COPY --from=builder /app/config.default.yaml /app/
COPY --from=builder /app/tls_mitm/scripts /app/tls_mitm/scripts
COPY --from=builder /app/certs /app/certs

# 容器启动执行 run.bin
CMD ["./run.bin"]