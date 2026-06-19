# 安全策略

## 报告漏洞

如果您发现河审 Heaudit 的安全漏洞，请通过以下方式私下报告：

- **邮箱**: security@jianqing.studio（待主体审批后激活）
- **Gitee Issues**: 暂不用于安全报告（公开可见）

请勿在公开渠道讨论安全漏洞。我们会在 48 小时内确认收到报告，并在 30 天内发布修复。

## 支持版本

| 版本 | 支持状态 |
|------|---------|
| 0.1.x (main) | 全面支持 |

## 安全设计

### 密钥管理

- 所有 API Key/Token 通过 DPAPI vault 加载，禁止硬编码
- JWT secret 通过 `api_key_loader.get_key()` 加载
- 支付密钥（微信/支付宝）通过 `payment_sdk` → DPAPI vault 加载
- API Key 数据库中仅存储 SHA-256 哈希 + 前缀

### 用户数据保护

- 密码：bcrypt + salt（rounds=10）
- 用户源码：`.heaudit-backups/` 临时存储，扫描完成后可清理
- 扫描结果：仅用户本人可查看
- 不收集手机号、身份证、真实姓名

### 沙箱机制

用户自定义检查函数在四层沙箱中执行：
- L0：AST 扫描拦截危险 imports
- L1：独立进程执行（multiprocessing spawn）
- L2：系统调用白名单过滤
- L3：审计追踪（SHA256 证据哈希）

### 开源范围

本仓库为公开开源版本。以下模块不在开源范围内：
- 支付模块（`heaudit/pay.py`）
- 订阅模块（`heaudit/subscription.py`）
- 认证模块（`heaudit/auth.py`）
- 服务端（`heaudit/server.py`）
- 数据库（`heaudit/db.py`）
- 通知模块（`heaudit/notify.py`）
- 视觉检查（`heaudit/vision.py`）
- 存储适配器（`heaudit/store_adapter.py`）

## 合规

河审 Heaudit 自身遵循以下法规的安全要求：
- 《个人信息保护法》(PIPL)
- 《数据安全法》(DSL)
- 《网络安全法》(CSL)
- 《生成式人工智能服务管理暂行办法》

详见 `合规/` 目录下的完整合规文档。

## 致谢

我们会在修复后公开致谢安全研究员（除非您要求匿名）。
