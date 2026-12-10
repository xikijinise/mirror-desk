# 镜像台

镜像台独立项目，后端已重写为纯 **Rust** 单文件静态二进制（`x86_64-unknown-linux-musl`，体积约 **4.7 MB**，空载内存约 **3.5～4 MB**），内置全部前端静态页面与纯 Rust APK/XAPK 核验器，彻底摆脱 Node.js、`aapt`、`apksigner` 与 JRE 依赖。

## 项目结构

- `backend/`：Rust 下载与 AI 对话服务（`axum` + `tokio` + `reqwest/rustls` + `zip` + 纯 Rust 二进制 AXML / APK v1·v2·v3 签名证书解析），通过 `include_str!` 内嵌前端页面，同时支持 `MIRROR_STATIC_DIR` 外部覆盖。
- `frontend/index.html`：对话式主页面。
- `frontend/api.html`：独立的 API 与服务配置页，支持填写 `AI_BASE_URL`、`AI_API_KEY`、`AI_MODEL`、站点域名、节点名、R2 缓存与管理令牌，支持一键连通性测试、热保存生效（无需重启）和导出 `.env`。
- `frontend/software.html`、`frontend/uuids.html`：软件清单页与 UUID 管理页。
- `Dockerfile` & `docker-compose.yml`：多阶段构建 + `FROM scratch` 极简镜像（最终镜像约 **5 MB**）。
- `deploy/nginx/`、`deploy/systemd/`、`deploy/cloudflare/`：反代模板、systemd 单元与 R2 Edge Worker。
- `docs/进度.md`：项目进度与部署记录。

## 快速部署

### 方式一：极简 Docker 预构建镜像秒启（推荐，免本地编译，拉取约 2.1 MB / 解压约 7 MB）

无需克隆代码、无需本地编译，直接运行：

```sh
docker run -d --name mirror-desk --restart unless-stopped \
  -p 18120:18120 -v mirror_data:/data \
  ghcr.io/xikijinise/mirror-desk:latest
```

如需锁定具体版本，可将 `:latest` 替换为发布版本号（如 `:1.0.1` 或 `:1.0`）。

或使用 Compose 启动（同样直接拉取预构建镜像，不触发本地编译）：

```sh
git clone https://github.com/xikijinise/mirror-desk.git
cd mirror-desk
docker compose up -d
```

如需本地从源码构建镜像：

```sh
docker build -t mirror-desk:latest .
```

### 方式二：编译静态单二进制直接运行（零运行时依赖）

支持任何 Linux 发行版（Ubuntu / Debian / Alpine 通用）：

```sh
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc \
  cargo build --release --target x86_64-unknown-linux-musl --manifest-path backend/Cargo.toml
```

产物位于 `backend/target/x86_64-unknown-linux-musl/release/mirror-agent`（约 4.7 MB），直接拷贝到目标服务器运行即可：

```sh
MIRROR_AGENT_HOST=0.0.0.0 MIRROR_AGENT_PORT=18120 \
MIRROR_ROOT=./data/workspaces MIRROR_LOG_ROOT=./data/logs \
MIRROR_ORIGIN=http://127.0.0.1:18120 MIRROR_NODE_NAME=Mirror \
./mirror-agent
```

### 通过 `/api.html` 完成配置

启动后访问 `http://<服务器地址>:18120/api.html`（或配置反向代理后访问 `https://<你的域名>/api.html`）：

1. **首次引导模式**：当 `AI_API_KEY` 与 `MIRROR_TOOL_TOKEN` 均未配置时，`/api.html` 自动开放首次配置入口。
2. **填写配置并测试**：填入站点地址（`MIRROR_ORIGIN`）、OpenAI 兼容接口（`AI_BASE_URL`、`AI_API_KEY`、`AI_MODEL`），点击 **测试连通性** 验证后保存即可立即生效，无需重启服务。
3. **保护配置页**：保存时建议同时设置 **管理访问令牌（`MIRROR_TOOL_TOKEN`）**；完成初始配置后，未授权访客访问 `/api/config` 返回 `403`。
4. **配置持久化**：网页保存的配置以 `0600` 权限写入 `$MIRROR_LOG_ROOT/runtime-config.json`（可通过 `MIRROR_CONFIG_FILE` 指定路径）。

## 编译与检查

```sh
cargo check --manifest-path backend/Cargo.toml
```

不要将真实环境配置、密码或 API Token 加入仓库，使用 `.env.example` 展示所需配置项。

