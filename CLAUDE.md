# Ghidra 二进制分析技能

通过 MCP 服务器提供 Ghidra 驱动的二进制静态分析能力。

## 概述

本技能利用 Ghidra 的无头分析引擎，封装 PyGhidra 为 35 个 MCP 工具，覆盖以下能力：

- 二进制导入与自动分析（ELF、PE、Mach-O、DEX、JAR、RAW），含 100MB 上限
- 函数反编译为 C 伪代码（含局部变量和参数列表）
- 函数反汇编为汇编指令
- 函数列表、搜索、按名称/地址查找
- 交叉引用分析（xrefs to/from），支持类型过滤
- 调用图分析（callers/callees、nodes+edges 图，支持 depth/direction）
- 字符串搜索（contains/exact/regex 三种模式）
- 符号/导入/导出枚举
- 内存块列表
- 函数和符号重命名
- 注释管理（设置/获取/列表）
- 健康检查端点
- 项目生命周期管理（创建/删除/列表/详情，状态流转跟踪）
- 多用户隔离（独立工作区、项目隔离、MinIO 键前缀、文件访问控制）
- MinIO 对象存储（上传/下载/列表/删除/预签名 URL）

## 初始化

Ghidra 和 JDK 已存放在项目根目录。一键初始化：

```bash
bash setup.sh
```

或手动操作：

1. Ghidra（`ghidra_11.4_PUBLIC/`）和 JDK（`jdk-21.0.7/`）已在当前目录。如需覆盖：
   ```bash
   export GHIDRA_INSTALL_DIR=/自定义/path/to/ghidra
   export JAVA_HOME=/自定义/path/to/jdk
   ```
2. 安装 Python 依赖：`pip install -r requirements.txt`
3. （可选）配置 MinIO 存储：
   ```bash
   export MINIO_ENDPOINT=localhost:9000
   export MINIO_ACCESS_KEY=minioadmin
   export MINIO_SECRET_KEY=minioadmin
   export MINIO_BUCKET=vulnmate-mcp
   export MINIO_SECURE=false
   ```

## Claude Code 集成

在 `.claude/settings.json`（项目或用户级别）中添加：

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

或使用 TCP 模式：
```bash
python server.py --transport tcp --host 127.0.0.1 --port 9876
```

## 独立使用

```bash
# stdio 模式（默认，供 MCP 客户端使用）
python server.py

# TCP 模式（用于远程访问或调试）
python server.py --transport tcp --host 127.0.0.1 --port 9876
```

## 可用工具

### 二进制导入与信息
| 工具 | 说明 |
|------|------|
| `import_binary` | 导入二进制文件进行分析，支持 project_name 关联项目 |
| `get_program_info` | 获取程序元数据（架构、入口点、基址） |

### 函数管理
| 工具 | 说明 |
|------|------|
| `list_functions` | 列出所有函数，支持名称过滤和分页 |
| `decompile_function` | 反编译函数为 C 伪代码，含局部变量和参数 |
| `disassemble_function` | 反汇编函数为汇编指令 |
| `get_function_by_name` | 按名称查找函数地址和签名 |
| `get_function_at` | 按地址查找函数 |
| `address_in_function` | 判断地址是否在函数内 |
| `rename_function` | 重命名函数 |

### 交叉引用与调用图
| 工具 | 说明 |
|------|------|
| `get_xrefs_to` | 指向某地址的交叉引用，支持类型过滤 |
| `get_xrefs_from` | 从某地址出发的交叉引用，支持类型过滤 |
| `get_callers` | 调用指定函数的所有函数 |
| `get_callees` | 指定函数调用的所有函数 |
| `get_callgraph` | 生成 nodes+edges 调用图，支持 depth 和 direction |

### 符号与字符串
| 工具 | 说明 |
|------|------|
| `list_symbols` | 列出所有符号 |
| `list_imports` | 列出外部导入 |
| `list_exports` | 列出导出入口点 |
| `list_strings` | 搜索字符串（contains/exact/regex） |
| `rename_symbol` | 重命名地址上的符号 |

### 内存与注释
| 工具 | 说明 |
|------|------|
| `list_memory_blocks` | 列出内存块及权限 |
| `set_comment` | 在地址上设置注释（eol/pre/post/plate/repeatable） |
| `get_comment` | 读取地址上的注释 |
| `list_comments` | 列出注释，支持过滤和分页 |

### 项目管理
| 工具 | 说明 |
|------|------|
| `create_project` | 创建分析项目（状态 → created） |
| `delete_project` | 删除项目及关联 Ghidra 数据 |
| `list_projects` | 列出所有项目及状态 |
| `get_project_info` | 获取项目详情（架构、入口点、状态等） |

### MinIO 存储
| 工具 | 说明 |
|------|------|
| `minio_health` | 检查 MinIO 连通性 |
| `minio_upload` | 上传本地文件到 MinIO |
| `minio_download` | 从 MinIO 下载文件到本地 |
| `minio_list` | 列出桶内对象 |
| `minio_delete` | 删除桶内对象 |
| `minio_presigned_url` | 生成预签名临时下载链接 |
| `minio_upload_result` | 上传分析结果（JSON）到 MinIO |

### 系统
| 工具 | 说明 |
|------|------|
| `health_ping` | 健康检查 |
| `list_mcp_users` | 列出所有用户 |
| `delete_mcp_user` | 删除用户及所有数据 |

## 分析工作流

对二进制进行漏洞分析时，建议按以下步骤操作：

1. 调用 `create_project` 创建项目
2. 调用 `import_binary` 导入二进制文件，传入 `project_name`
3. 调用 `get_program_info` 或 `get_project_info` 了解架构和入口点
4. 调用 `list_functions` 列出所有函数
5. 调用 `list_imports` 查看外部库依赖
6. 用 `decompile_function` 反编译关键函数（main、用户输入处理函数等）
7. 用 `get_callees` / `get_callers` 追踪调用链
8. 用 `get_xrefs_to` 查找关键地址的引用来源
9. 用 `list_strings` 查找敏感字符串

## 路径处理

二进制路径必须为绝对路径。常用位置：

- 项目目录：`/home/arsyan/Desktop/ghidra-skill/`
- 示例：`/home/arsyan/Desktop/ghidra-skill/hacknote`

## 响应格式

所有工具返回统一响应格式：

**成功：**
```json
{
  "success": true,
  "data": { ... },
  "metadata": { "execution_time_ms": 150 }
}
```

**失败：**
```json
{
  "success": false,
  "error": { "code": "FUNCTION_NOT_FOUND", "message": "...", "details": {} },
  "metadata": { "execution_time_ms": 15 }
}
```

错误码包括：`BINARY_NOT_FOUND`、`FILE_TOO_LARGE`、`FUNCTION_NOT_FOUND`、`SYMBOL_NOT_FOUND`、`PROJECT_NOT_FOUND`、`PROJECT_EXISTS`、`INVALID_TRANSITION`、`ALREADY_DELETED`、`MINIO_UNREACHABLE`、`MINIO_UPLOAD_FAILED`、`MINIO_DOWNLOAD_FAILED`、`MINIO_LIST_FAILED`、`MINIO_DELETE_FAILED`、`MINIO_PRESIGN_FAILED`、`JSON_PARSE_ERROR`、`INTERNAL_ERROR`。

## 项目结构

```
.
├── server.py                # MCP 服务器入口（FastMCP）
├── backend.py               # Ghidra 后端，封装 PyGhidra API
├── project_manager.py       # 项目生命周期管理
├── minio_storage.py         # MinIO 对象存储模块
├── workspace.py             # 多用户工作区隔离
├── requirements.txt         # Python 依赖
├── setup.sh                 # 一键初始化脚本
├── CLAUDE.md                # 本文件
├── README.md                # 项目文档（中文）
├── ghidra_11.4_PUBLIC/      # Ghidra 安装目录
├── jdk-21.0.7/              # JDK 安装目录
├── hacknote                 # 测试用二进制样本
├── backend/                 # 参考项目与需求文档
└── .claude/                 # Claude Code 配置
```
