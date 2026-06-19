# 贡献指南

感谢你对河审 Heaudit 的关注！

## 开发环境

```bash
git clone git@gitee.com:heaudit/heaudit.git
cd heaudit
pip install -e ".[dev]"
pytest tests/ -v
```

要求 Python 3.12+。

## 提交规范

### Commit Message

```
<type>: <简短描述>

类型：
  feat     — 新规则或新功能
  fix      — Bug 修复
  docs     — 文档更新
  refactor — 重构（无功能变化）
  test     — 测试
  chore    — CI/CD / 构建
```

### 分支策略

- `master` — 稳定发布分支
- `feat/<功能名>` — 新功能分支
- `fix/<问题描述>` — Bug 修复分支

## 添加新规则

1. 在 `heaudit/checks/` 下新建 Python 文件（或扩展现有文件）
2. 定义 `Rule` 实例，包含：
   - `id` — 唯一标识
   - `name` — 中文规则名
   - `severity` — `HARD_BLOCK` / `SOFT_BLOCK` / `WARN` / `INFO`
   - `provenance` — 法规来源（Provenance 对象）
   - `check_fn` — 检查函数
3. 在 `register()` 函数中注册
4. 添加单元测试（≥3 个正例 + 3 个负例）

## 代码风格

- Python 文件首行加 Windows GBK 编码保护（见现有文件）
- 零外部依赖（stdlib only），但可使用 `click`, `pydantic`, `pyyaml`, `rich`
- 检测器独立 try/except，一个崩溃不影响其他
- 密钥永不出现于代码、日志、错误消息中

## 测试

```bash
# 全量测试
pytest tests/ -v

# 单文件
pytest tests/test_checks.py -v

# 覆盖率
pytest tests/ --cov=heaudit --cov-report=term
```

目标：226+ 测试全部通过。

## 开源协议

AGPL-3.0。贡献即同意以此协议授权你的代码。
