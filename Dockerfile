# syntax=docker/dockerfile:1
# AUTH 独立镜像：认证域（auth/ 已含原 core 底座，本仓不再有独立 core/ 包）。
#
# **跨仓库只走网络，不走 import**：本镜像不含业务侧 app/，也不 import 它；
# 反向亦然——service 镜像不含 auth/。两进程只经 /auth/internal/* 通信。
#
# 与 service 镜像的差异：不含 libreoffice/poppler（文档转换）等业务重依赖，
# 也不含业务 worker（prefect/clickhouse 等按需惰性 import，未装则相关能力不启用）。

# ---- 构建阶段：用 uv 安装依赖 ----
FROM python:3.13-slim-bookworm AS builder
COPY --from=ghcr.io/astral-sh/uv:0.12.12 /uv /uvx /bin/
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock ./
# 只装运行时依赖（alembic 已在主依赖里，启动期迁移需要）；不装 pytest/ruff 等 dev 组。
RUN uv sync --frozen --no-install-project --no-dev

# ---- 运行阶段 ----
FROM python:3.13-slim-bookworm
WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH="/app"

# auth 域源码（已含原 core 底座：ORM/会话/消息总线/存储/端口等基建）
COPY auth/ /app/auth/
COPY alembic/ /app/alembic/
COPY alembic.auth.ini /app/alembic.auth.ini
COPY scripts/ /app/scripts/

# 非 root 运行：进程只需写 /tmp（临时文件）与 alembic 可能需要的目录。
# 代码与环境属 root 且只读——缩小「拿到进程全部凭据（DB/JWT 私钥）」的爆炸半径。
RUN groupadd --gid 10001 lkm \
    && useradd --uid 10001 --gid lkm --create-home --shell /usr/sbin/nologin lkm
ENV HOME=/home/lkm
USER lkm

EXPOSE 8001
# 独立 AUTH 进程：认证、用户资料、内部身份读面、JWKS 与健康检查。
CMD ["sh", "-c", "exec uvicorn auth.main:app --host ${LKM_AUTH_HOST:-0.0.0.0} --port ${LKM_AUTH_PORT:-8001}"]
