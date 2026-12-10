# 镜像台项目说明

本文件夹专门用于开发和维护“镜像台”项目。这里的源码、文档、测试和部署配置都属于镜像台，请勿混入其他项目的内容；“直说”等其他项目独立管理。

## 项目结构

- `frontend/`：镜像台前端页面（`index.html`、`api.html`、`software.html`、`uuids.html`），编译时内嵌进 Rust 二进制。
- `backend/`：Rust 后端下载与 AI 服务（`Cargo.toml`、`src/`）。
- `Dockerfile`、`docker-compose.yml`：多阶段构建 + `FROM scratch` 极简容器配置。
- `deploy/nginx/`：Nginx 配置。
- `deploy/systemd/`：systemd 服务配置。
- `docs/进度.md`：项目进度与待办事项。
- `README.md`：项目说明、构建和部署方式。

## 开发约定

- 开始修改前先查看相关代码和文档，沿用项目现有结构与行为。
- 修改后端代码时运行 `cargo check --manifest-path backend/Cargo.toml`（必要时执行 `musl` 静态构建），并在交付说明中报告验证结果。
- 不要将真实环境配置、密码或 API Token 写入仓库。使用 `.env.example` 展示所需配置项。
- 部署路径、服务信息和线上测试方法以 `README.md` 及 `docs/进度.md` 中的项目记录为准。
