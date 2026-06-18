# 河审 Heaudit — 全域合规审计引擎

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-47%2F47-brightgreen.svg)](tests/)

中国首个开源微信小程序合规检查工具。一条命令扫描整个项目，输出硬阻断/软阻断/评分，每条规则附带法条原文和罚款金额。

## 安装

```bash
pip install heaudit
```

## 快速开始

```bash
# 在项目根目录执行合规扫描
cd your-miniapp/
heaudit check

# 详细模式 — 显示法条原文和罚款金额
heaudit check -v

# JSON 输出 — 接入 CI/CD 管线
heaudit check --json

# 查看所有规则
heaudit rules --list

# 生成合规模板
heaudit generate template privacy
heaudit generate list

# 信任治理面板
heaudit trust --status
```

## 项目配置

在项目根目录创建 `.compliance.yml`：

```yaml
name: 我的小程序
type: miniapp
category: ai-mental-health  # 自动匹配适用的法规
```

支持的类别：`ai-mental-health` | `ai-career` | `finance` | `local-life` | `seo-tool` | `tool` | `ai-health-elderly`

## 覆盖法规

| 法规 | 规则数 | 状态 |
|------|--------|------|
| 《个人信息保护法》(PIPL) | 2 | 基础覆盖 |
| 《网络安全法》 | 4 | 已覆盖 |
| 《数据安全法》 | 5 | 已覆盖 |
| 《广告法》 | 7 | 已覆盖 |
| 《未成年人保护法》 | 5 | 已覆盖 |
| 《生成式人工智能服务管理暂行办法》 | 8 | 已覆盖 |
| 《消费者权益保护法》 | 4 | 已覆盖 |
| 《互联网信息服务管理办法》 | 2 | 已覆盖 |
| 《移动互联网应用程序信息服务管理规定》 | 2 | 已覆盖 |
| 《互联网信息服务深度合成管理规定》 | 3 | 已覆盖 |
| 《互联网弹窗信息推送服务管理规定》 | 2 | 已覆盖 |
| 《互联网用户账号信息管理规定》 | 2 | 已覆盖 |
| 《网络信息内容生态治理规定》 | 2 | 已覆盖 |
| 微信小程序平台运营规范 | 11 | 已覆盖 |
| 《互联网应用适老化及无障碍改造专项行动方案》 | 1 | 已覆盖 |
| 专项法（危机干预/金融/内容治理） | 3 | 已覆盖 |

## 架构

```
heaudit/          # SDK 核心
  checks/         # 合规规则（声明式配置 + Python 检查函数）
  sandbox/        # 四层沙箱（能力网关→进程隔离→系统调用过滤→审计追踪）
  trust/          # 五维信任治理（生命周期+CI降级+行为基线+继承链+仪表盘）
  template/       # 合规模板生成器
tests/            # 测试套件
```

### 沙箱四层

| 层级 | 机制 | 说明 |
|------|------|------|
| L0 能力网关 | AST 扫描 imports | 拦截 os/subprocess/ctypes 等危险模块 |
| L1 进程隔离 | multiprocessing spawn | 5 秒超时，独立进程执行检查函数 |
| L2 系统调用过滤 | seccomp-bpf / Win32 API Hook | 平台自适应白名单 |
| L3 审计追踪 | SHA256 证据哈希 | 完整审计链，支持 JSON/CSV 导出 |

### 信任治理五维

- **解析器**: L0→L3 信任等级映射
- **生命周期**: active → expiring_soon → expired
- **行为基线**: 异常检测（失败数 15 倍阈值）
- **继承链**: fork 链条溯源
- **仪表盘**: `heaudit trust --status`

## 开发

```bash
git clone https://github.com/jianqing-studio/heaudit.git
cd heaudit
pip install -e ".[dev]"
pytest tests/ -v
```

## 许可证

GNU Affero General Public License v3.0 (AGPL-3.0) — 详见 [LICENSE](LICENSE)

Copyright 2026 渐青信息技术工作室
