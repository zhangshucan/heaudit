# 河审 Heaudit — 全域合规审计引擎

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-226%2F226-brightgreen.svg)](tests/)
[![Gitee Star](https://gitee.com/heaudit/heaudit/badge/star.svg?theme=dark)](https://gitee.com/heaudit/heaudit)

**两条命令，两个维度，全面守护你的代码上线前的安全。**

| 命令 | 做什么 | 适用场景 |
|------|--------|---------|
| `heaudit check` | 合规扫描 — 微信小程序16+法规自动检查 | 小程序上线前/版本更新前 |
| `heaudit audit check` | 开源审计 — 密钥/PII/商业代码泄漏扫描 | git push 前 / 开源发布前 |

每条规则附带法条原文和罚款金额。每次扫描生成 SARIF 2.1.0 报告，可接入 GitHub CodeQL / Gitee Go。

## 安装

```bash
pip install heaudit
```

## 快速开始

### 合规扫描 — `heaudit check`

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
```

### 开源审计 — `heaudit audit check`

```bash
# 全量扫描（8个检测器）
heaudit audit check --path .

# 仅扫描暂存文件（pre-commit 快路径，<2秒）
heaudit audit check --path . --staged-only

# JSON 输出 — 接入 CI/CD
heaudit audit check --path . --fmt json

# SARIF 输出 — 上传 GitHub CodeQL
heaudit audit check --path . --fmt sarif

# 深度扫描 — 含 Git 历史残留检查
heaudit audit check --path . --deep
```

## 检测器清单

### 合规扫描（16+法规，63条规则）

覆盖《PIPL》《网络安全法》《数据安全法》《广告法》《未成年人保护法》《生成式AI暂行办法》《消费者权益保护法》《互联网信息服务管理办法》《深度合成管理规定》等16+法规 + 微信小程序平台运营规范。

### 开源审计（8个检测器）

| # | 检测器 | 检测内容 | 严重度 |
|---|--------|---------|--------|
| 1 | KeyDetector | API Key/Token/密码 — 香农熵 + 正则库(sk-/ghp_/Bearer/AKIA) | critical |
| 2 | PIIDetector | 身份证(校验和)/手机号/银行卡(Luhn)/邮箱 | critical |
| 3 | IPDetector | 公网IP（排除私有/环回），白名单机制 | critical |
| 4 | UsernameDetector | GitHub/Gitee用户名、真实姓名、git config | critical |
| 5 | PathDetector | Windows/Linux绝对路径硬编码 | warning |
| 6 | CommercialBoundaryDetector | 私有商业代码是否被误包含在公开仓库 | critical |
| 7 | GitignoreDetector | 必需规则存在性 + 暂存文件违规检查 | warning |
| 8 | GitHistoryDetector | git log 历史中曾提交的密钥（深度模式） | info |

**退出码**: `0`=干净 `1`=有警告 `2`=有严重问题（拦截 push）

## 项目配置

在项目根目录创建 `.compliance.yml`：

```yaml
name: 我的小程序
type: miniapp
category: ai-mental-health  # 自动匹配适用的法规
```

支持的类别：`ai-mental-health` | `ai-career` | `finance` | `local-life` | `seo-tool` | `tool` | `ai-health-elderly`

## pre-commit 钩子（一键安装）

```bash
# 安装 pre-commit 钩子 — 每次 git commit 自动扫描
pip install pre-commit
cd your-project/
cp D:\heaudit\.pre-commit-config.yaml ./.pre-commit-config.yaml
pre-commit install
```

## CI/CD 集成

**GitHub Actions** — 每次 push/PR 自动扫描，SARIF 结果上传 CodeQL：

```yaml
# .github/workflows/audit.yml
name: 开源发布安全审计
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install heaudit
      - run: heaudit audit check --path . --fmt sarif > audit-results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: audit-results.sarif
```

**Gitee Go** — 同样一行命令接入：

```yaml
# .gitee-ci.yml
steps:
  - step: shell
    script: pip install heaudit && heaudit audit check --path . --fmt json
```

## 定价

| 方案 | 价格 | 适用 |
|------|------|------|
| 哨兵 | **¥0/月** | 1个项目，手动扫描，永久免费 |
| 守望者 | **¥99/月** | 3个项目，每日自动扫描，邮件报告，14天免费试用 |
| 精算师 | **¥299/月** | 20个项目，每小时扫描，API接入，自定义规则，5人团队 |

年付享 8 折。详见 [仪表盘定价页](https://gitee.com/heaudit/heaudit) 或 `heaudit dashboard`。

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

Copyright 2026 张树灿 (zhangshucan)
