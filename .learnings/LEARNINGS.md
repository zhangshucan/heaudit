# Learnings

Corrections, insights, and knowledge gaps.

**Categories**: correction | insight | knowledge_gap | best_practice | reflection

---

## [LRN-20260618-001] best_practice

**Logged**: 2026-06-18T16:10:00+08:00
**Priority**: high
**Status**: pending
**Area**: backend | config

### Summary
合规自检脚本扫描自身检测规则源码导致极限词误报——checks/*.py中包含的极限词正则模式被当成"内容"扫描

### Details
compliance_check.py 的 check_content_safety 对 heaudit/ 目录下所有 .py 文件做极限词扫描。但 checks/ad_law.py 本身包含 `_EXTREME_WORDS = re.compile(r"最好|最佳|最大|...")` ——这些是检测目标不是实际内容。自检脚本扫描自身规则文件，产生11条误报。

**修复**: 在 check_content_safety 中排除 `checks/` 目录，因为该目录下的极限词是检测模式而非产品内容。同一模式适用于所有含内置检测词库的合规工具。

### Suggested Action
合规自检工具应始终排除自身规则定义文件。通用方案：在 compliance_check.py 的 content safety 扫描中排除 `checks/`、`data/` 目录。

### Metadata
- Source: conversation
- Related Files: D:\heaudit\server\compliance_check.py, D:\heaudit\heaudit\checks\ad_law.py
- Tags: compliance, false-positive, self-scan, extreme-words
- Pattern-Key: harden.self_scan_exclusion

---

## [LRN-20260618-002] best_practice

**Logged**: 2026-06-18T16:10:00+08:00
**Priority**: medium
**Status**: pending
**Area**: backend | config

### Summary
极限词字典从Python源码外置到JSON数据文件，双重收益：避免自检误报 + 非开发人员可维护

### Details
fixer.py 原先将18组极限词→替代词硬编码为类属性字典 `_EXTREME_WORDS_MAP`。外置到 `heaudit/data/extreme_words.json` 后：
1. 合规自检扫描 .py 文件时不再误报（JSON不在扫描范围内）
2. 非技术人员可直接编辑JSON增删极限词，无需改Python代码
3. 使用类级别缓存（`_EXTREME_WORDS_MAP: dict = None`）+ `_load_extreme_words()` 懒加载，性能无退化

### Suggested Action
所有"数据而非逻辑"的配置（极限词库、法规条款引用、平台规则清单）都应外置为JSON/YAML，与Python源码分离。

### Metadata
- Source: conversation
- Related Files: D:\heaudit\heaudit\fixer.py, D:\heaudit\heaudit\data\extreme_words.json
- Tags: data-externalization, extreme-words, separation-of-concerns
- Pattern-Key: simplify.data_externalization
- See Also: LRN-20260618-001

---

## [LRN-20260618-003] reflection

**Logged**: 2026-06-18T16:10:00+08:00
**Status**: pending

### CONTEXT
Heaudit 合规自检全面修复：从3硬阻断+10软阻断修复到0硬阻断+3软阻断（仅剩外部依赖）。涉及8个文件修改+4个新建文件，跨合规文档/数据库/API/CLI/共享工具链。

### REFLECTION
合规修复天然分三类，不应混为一谈：
1. **代码级可修复**（7项）— 缺失文件/字段/端点/日志，写代码即可解决
2. **检查逻辑缺陷**（2项）— THIRD_PARTY检查永远返回False（未验证隐私政策内容）、CONTENT_SAFETY扫描自身规则文件
3. **外部依赖**（3项）— 算法备案需主体资质、HTTPS需部署配置、数据库加密需换引擎
把三类混在一起追求"全部PASS"是错误目标。应该追求"代码级清零，外部依赖文档化"。

### LESSON
合规自检报告应区分"可修复"和"已确认外部依赖"两组。外部依赖项不应标记为FAIL（制造噪音），而应标记为ACKNOWLEDGED（带阻断条件和预期解决时间）。下次做合规修复时，先分类再推进，避免在外部依赖上浪费精力。

### Metadata
- Source: conversation
- Related Files: D:\heaudit\server\compliance_check.py
- Tags: compliance, triage, external-dependencies, methodology

---

## [LRN-20260619-001] correction

**Logged**: 2026-06-19T00:05:00+08:00
**Priority**: high
**Status**: pending
**Area**: docs | infra

### Summary
报告合规缺口时未先验证文件系统，两处判断错误：compliance_check.py 实际存在于 server/ 目录（20项检查），compliance_diff_bridge.py 早已映射（line 168）

### Details
用户要求"验证一下上述列表缺口是不是真实存在"。glob + grep 验证后发现：
- compliance_check.py ✅ 存在（`D:\heaudit\server\compliance_check.py`，20项检查，16/20通过）
- compliance_diff_bridge.py ✅ 已映射（line 168: `"heaudit": Path("D:/heaudit/server/compliance_check.py")`）
- SECURITY.md/CONTRIBUTING.md/CODE_OF_CONDUCT.md ✅ 确实缺失
- kb_hook.py ✅ 确实未接入（workflow_kb_config.json无"河审"条目）

**教训**：第4次复发"验证先于声明"模式（见 feedback_verify_before_claim，Recurrence-Count升至4）。即使是基于会话记忆的推理（"其他项目有的，Heaudit应该也没有"），也必须用 glob/grep 逐一确认后才能说"缺失"。

### Suggested Action
任何"缺失清单"类报告，每个条目必须附带验证命令和输出——不能仅凭推理。

### Metadata
- Source: user_feedback
- Related Files: D:\heaudit\server\compliance_check.py, D:\shared-skills-tools\compliance_diff_bridge.py
- Tags: verify-before-claim, false-gap, compliance
- See Also: LRN-20260613-005
- Recurrence-Count: 4
- First-Seen: 2026-06-08
- Last-Seen: 2026-06-19

---

## [LRN-20260619-002] best_practice

**Logged**: 2026-06-19T00:05:00+08:00
**Priority**: high
**Status**: pending
**Area**: docs | infra

### Summary
合规基础设施补齐的标准流程：跨项目对标 → 逐一 glob/grep 验证 → 分类（真缺口/判断错误/部分错误）→ 批量修复 → 重新验证

### Details
本次 Heaudit 合规补齐遵循了用户指定的验证驱动流程：
1. 跨项目侦查（Agent 搜索5个项目合规文件）
2. 逐项 glob/grep 验证（发现2个判断错误、3个真缺口、1个部分错误）
3. 分类修复（README徽章/SECURITY/CONTRIBUTING/CODE_OF_CONDUCT/GLM迁移/kb_hook接入）
4. 修复后验证（226测试通过，exit 0，compliance_check 17/20，GLM-4V残留清零）

**关键原则**：先验证再修复，先分类再行动。不是"列出一堆缺口→全部新建"，而是"逐一验证→区分真伪→精准修复"。

### Suggested Action
跨项目合规对标的标准模板：①侦查所有项目合规文件 ②列出对照表 ③逐项验证 ④分类（真缺口/已存在/不适用）⑤修复真缺口 ⑥重新验证

### Metadata
- Source: conversation
- Related Files: D:\heaudit\SECURITY.md, D:\heaudit\CONTRIBUTING.md, D:\heaudit\CODE_OF_CONDUCT.md, D:\heaudit\server\compliance_check.py
- Tags: compliance, cross-project, verify-then-fix, methodology
- Pattern-Key: harden.verify_driven_gap_analysis

---

## [LRN-20260619-003] reflection

**Logged**: 2026-06-19T00:05:00+08:00
**Status**: pending

### CONTEXT
Heaudit 合规基础设施补齐：从跨项目对标（数字生存助手/温镜/青途/生存攻略）到缺口验证到批量修复。涉及5个新建/修改文件，全项目18处GLM-4V→GLM-5V-Turbo迁移，compliance_check 17/20通过（0硬阻断）。

### REFLECTION
1. **跨项目合规模式已成熟**：五个项目的合规做法高度统一（compliance_check.py + 合规/目录 + compliance_diff_bridge + regulation_watcher + kb_hook），形成可复制的合规基础设施模板。Heaudit 补齐后成为第5个完全接入的项目。
2. **compliance_diff_bridge 的价值被低估**：Heaudit 的合规桥映射（line 168）早已存在，但从未被主动提及。这说明"集成≠可见"——自动化集成的组件容易在审计时被忽略。需要在合规文档中增加"已接入基础设施清单"章节。
3. **GLM模型名称散落在合规文档中**：18处引用分布在6个文件中，手动逐一修改容易遗漏。应该有一个"AI服务商配置"单点来源，所有文档引用它——类似 `CONFIG["ai_vision_model"] = "GLM-5V-Turbo"`。

### LESSON
下次为新项目做合规接入时：①运行 compliance_diff_bridge.py --panel 确认映射状态 ②先检查已有集成再报告缺口 ③模型名称/API端点等动态信息应有单一配置源。

### Metadata
- Source: conversation
- Related Files: D:\heaudit\合规\, D:\shared-skills-tools\compliance_diff_bridge.py, D:\shared-skills-tools\workflow_kb_config.json
- Tags: compliance, cross-project, reflection, single-source-of-truth
