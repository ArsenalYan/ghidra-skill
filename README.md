# Ghidra 二进制分析技能（MCP 版本）

基于 [PyGhidra](https://github.com/NationalSecurityAgency/ghidra) 和 [MCP 协议](https://modelcontextprotocol.io/) 构建的 Ghidra 无头二进制静态分析服务，专为 Claude Code 等 AI Agent 平台设计。

本项目的功能架构参考了 [mrphrazer/ghidra-headless-mcp](https://github.com/mrphrazer/ghidra-headless-mcp)，在其基础上针对漏洞挖掘分析场景进行了针对性增强，并重写了 [PyGhidra_LLMtools.py](backend/PyGhidra_LLMtools.py) 中原有的 LangChain Agent 实现，迁移至标准的 MCP 工具协议。

## 设计目标

- 将 Ghidra 分析能力以标准 MCP 工具的形式暴露给 AI Agent
- 支持二进制漏洞挖掘中的典型分析流程：反编译、函数识别、字符串搜索、交叉引用、调用图
- 优先实现已验证的核心功能，再按需求逐步扩展
- 兼容 Claude Code 技能系统，开箱即用

## 功能概览

本技能共提供 **35 个 MCP 工具**，覆盖以下功能域：

### 二进制导入与分析
| 工具 | 说明 |
|------|------|
| `import_binary` | 导入二进制文件，支持 user_id/project_name，含 100MB 上限和文件访问控制 |
| `get_program_info` | 获取程序元信息（架构、入口点、基址） |

### 函数管理
| 工具 | 说明 |
|------|------|
| `list_functions` | 列出所有函数，支持名称过滤和分页 |
| `decompile_function` | 按函数名反编译为 C 伪代码，含局部变量和参数列表 |
| `disassemble_function` | 按函数名反汇编为汇编指令 |
| `get_function_by_name` | 按函数名查找函数地址和签名 |
| `get_function_at` | 按地址查找函数 |
| `address_in_function` | 判断某地址是否位于函数内，返回所在函数 |
| `rename_function` | 重命名函数 |

### 交叉引用与调用图
| 工具 | 说明 |
|------|------|
| `get_xrefs_to` | 指向某地址的交叉引用，支持 reference_type 类型过滤 |
| `get_xrefs_from` | 从某地址出发的交叉引用，支持 reference_type 类型过滤 |
| `get_callers` | 调用指定函数的所有函数 |
| `get_callees` | 指定函数调用的所有函数 |
| `get_callgraph` | 生成 nodes+edges 调用图，支持 depth 和 direction 参数 |

### 符号与字符串
| 工具 | 说明 |
|------|------|
| `list_symbols` | 列出所有符号（标签、导入、导出） |
| `list_imports` | 列出外部导入函数 |
| `list_exports` | 列出导出入口点 |
| `list_strings` | 搜索字符串，支持 search_type（contains/exact/regex）和 encoding |
| `rename_symbol` | 重命名地址上的符号 |

### 内存与注释
| 工具 | 说明 |
|------|------|
| `list_memory_blocks` | 列出内存块及其地址范围和权限（r/w/x） |
| `set_comment` | 在地址上设置注释（eol/pre/post/plate/repeatable） |
| `get_comment` | 读取地址上的注释 |
| `list_comments` | 分页列出注释，支持 pattern 过滤 |

### 项目管理
| 工具 | 说明 |
|------|------|
| `create_project` | 创建分析项目（支持 user_id 多用户隔离），状态 → created |
| `delete_project` | 删除项目及关联 Ghidra 数据，状态 → deleted |
| `list_projects` | 列出用户所有项目及其状态（默认排除已删除） |
| `get_project_info` | 获取项目详情（架构、入口点、状态等） |

### MinIO 对象存储
| 工具 | 说明 |
|------|------|
| `minio_health` | 检查 MinIO 连通性和 bucket 信息 |
| `minio_upload` | 上传本地文件到 MinIO |
| `minio_download` | 从 MinIO 下载文件到本地路径 |
| `minio_list` | 列出桶内对象，支持 prefix 过滤 |
| `minio_delete` | 删除桶内对象 |
| `minio_presigned_url` | 生成预签名临时下载 URL（默认 1 小时有效） |
| `minio_upload_result` | 上传 JSON 格式的分析结果到 MinIO |

### 系统
| 工具 | 说明 |
|------|------|
| `health_ping` | 健康检查 — 确认服务器可达 |
| `list_mcp_users` | 列出所有已创建的用户 |
| `delete_mcp_user` | 删除用户及全部项目数据 |

## 项目结构

```
.
├── server.py               # MCP 服务器入口（FastMCP）
├── backend.py              # Ghidra 后端，封装 PyGhidra API
├── project_manager.py      # 项目生命周期管理
├── minio_storage.py        # MinIO 对象存储模块
├── workspace.py            # 多用户工作区隔离
├── requirements.txt        # Python 依赖
├── setup.sh                # 一键初始化脚本
├── CLAUDE.md               # 技能说明文档（中文）
├── README.md               # 本文件
├── ghidra_11.4_PUBLIC/     # Ghidra 安装目录（或软链接）
├── jdk-21.0.7/             # JDK 安装目录（或软链接）
├── hacknote                # 测试用二进制样本
├── backend/                # 参考项目和需求文档
└── .claude/                # Claude Code 项目配置
```

## 环境要求

- Python 3.11+
- [Ghidra](https://ghidra-sre.org/) 11.x 安装
- JDK 21+

## 部署方式

### 1. 本地部署

Ghidra 和 JDK 已直接存放在项目根目录，无需额外配置路径。如需从零初始化环境：

```bash
bash setup.sh
```

该脚本会自动：
- 检查 Ghidra 和 JDK 是否已存在于当前目录，若不存在则尝试从系统路径软链接
- 安装所需的 Python 依赖

**启动 MCP 服务器（stdio 模式，Claude Code 默认使用）：**
```bash
python server.py
```

**启动 MCP 服务器（TCP 模式，用于远程访问或调试）：**
```bash
python server.py --transport tcp --host 127.0.0.1 --port 9876
```

### 2. Claude Code 集成

在本项目的 `.claude/settings.local.json` 中已预置了相关权限。要让 Claude Code 自动启动 MCP 服务器，在项目或用户的 `.claude/settings.json` 中添加：

```json
{
  "mcpServers": {
    "ghidra": {
      "command": "python",
      "args": [
        "/home/arsyan/Desktop/ghidra-skill/server.py"
      ],
      "transport": "stdio"
    }
  }
}
```

重新启动 Claude Code 会话后，35 个 Ghidra 工具即可在对话中直接调用。

### 3. 自定义路径配置

如果 Ghidra 或 JDK 不在项目根目录，可以通过以下方式指定：

- **环境变量：**
  ```bash
  export GHIDRA_INSTALL_DIR=/自定义/path/to/ghidra
  export JAVA_HOME=/自定义/path/to/jdk
  ```
- **命令行参数：**
  ```bash
  python server.py --ghidra-install-dir /自定义/path/to/ghidra --java-home /自定义/path/to/jdk
  ```

- **MinIO 环境变量（可选）：**
  ```bash
  export MINIO_ENDPOINT=localhost:9000
  export MINIO_ACCESS_KEY=minioadmin
  export MINIO_SECRET_KEY=minioadmin
  export MINIO_BUCKET=vulnmate-mcp
  export MINIO_SECURE=false
  ```

## 响应格式

所有工具返回统一 JSON 格式，包含执行耗时：

```json
{
  "success": true,
  "data": { "program_name": "hacknote", "architecture": "x86:LE:32:default", ... },
  "metadata": { "execution_time_ms": 14473 }
}
```

错误响应包含结构化错误码：

```json
{
  "success": false,
  "error": { "code": "FUNCTION_NOT_FOUND", "message": "...", "details": {} },
  "metadata": { "execution_time_ms": 15 }
}
```

## 典型分析流程

当被要求分析一个二进制文件是否存在漏洞时，建议按以下步骤操作：

1. **创建项目** — 调用 `create_project` 创建分析项目
2. **导入二进制** — 调用 `import_binary` 并传入绝对路径和 `project_name`
3. **了解程序概况** — 调用 `get_project_info` 或 `get_program_info` 查看架构和入口点
4. **查看所有函数** — 调用 `list_functions` 列出全部函数
5. **检查外部依赖** — 调用 `list_imports` 了解使用了哪些库函数
6. **反编译关键函数** — 用 `decompile_function` 反编译 `main` 等入口函数
7. **追踪调用链** — 用 `get_callees` / `get_callers` / `get_callgraph` 分析函数调用关系
8. **分析交叉引用** — 用 `get_xrefs_to` 查找关键地址的引用来源
9. **搜索敏感字符串** — 用 `list_strings` 查找可能揭示功能的字符串

## 与原实现（PyGhidra_LLMtools.py）的对比

| 方面 | 原实现 | 新实现 |
|------|--------|--------|
| 集成方式 | LangChain Agent | MCP 标准协议 |
| 工具数量 | 5 个 | 35 个 |
| 认证方式 | 硬编码 API Key | 由 MCP 宿主层处理 |
| 二进制路径 | 硬编码 | 每个工具作为参数传入 |
| 分页支持 | 无 | `list_functions` 等支持 offset/limit |
| 响应格式 | LangChain 格式 | 统一 JSON（`data` + `metadata.execution_time_ms` + 结构化错误） |
| 项目生命周期 | 无 | create→import→ready→delete 状态流转 |
| 多用户隔离 | 无 | 独立工作区、项目隔离、MinIO 前缀、文件访问控制 |
| MinIO 存储 | 无 | 上传/下载/列表/删除/预签名 URL |
| 可扩展性 | 需修改 Agent | 直接添加 `@mcp.tool()` |

## 局限性

- 当前为单文件分析模式，不支持多二进制协同分析
- 不包含 Ghidra 调试器、版本跟踪、BSim 等功能
- 不支持会话持久化（每次调用独立打开/关闭程序）
- 暂未实现 HTTP/SSE 传输协议和 Docker 容器化部署

## 安全说明

- MCP 通信（stdio/TCP）默认为未加密传输
- 本服务仅应在受信任的本地或容器化环境中运行
- 请勿将本服务直接暴露给不可信的网络或用户

## 参考

- [Ghidra 官方文档](https://ghidra.re/)
- [MCP 协议规范](https://modelcontextprotocol.io/)
- [MinIO Python SDK](https://min.io/docs/minio/linux/developers/python/API.html)
- [mrphrazer/ghidra-headless-mcp](https://github.com/mrphrazer/ghidra-headless-mcp)（功能架构参考）
