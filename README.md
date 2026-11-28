# **代码审计手册**

多语言漏洞模式 · 全链路速查命令 · Windows/Linux 双版本 · 组件 CVE 对照 · AI/LLM 应用安全 · 数据流工具链

**Java · PHP · Python · Node.js · Go · .NET · C/C++ · AI/LLM**




- **[代码审计手册](#代码审计手册)**
- **[第一部分 总论](#第一部分-总论)**
  - [1.1 手册使用说明](#11-手册使用说明)
  - [1.2 核心方法论：Source → Sink → Sanitizer](#12-核心方法论source--sink--sanitizer)
  - [1.3 审计模式选择](#13-审计模式选择)
  - [1.4 十步标准审计流水线](#14-十步标准审计流水线)
  - [1.5 侦察命令库（全语言通用，接手项目第一轮）](#15-侦察命令库全语言通用接手项目第一轮)
  - [1.5.1 项目结构与技术栈识别](#151-项目结构与技术栈识别)
  - [1.5.2 Source 入口全景枚举（按语言）](#152-source-入口全景枚举按语言)
  - [1.5.3 配置与敏感信息定位（信息泄露面）](#153-配置与敏感信息定位信息泄露面)
  - [1.5.4 认证/授权机制定位](#154-认证授权机制定位)
  - [1.5.5 数据库/ORM 使用方式识别](#155-数据库orm-使用方式识别)
  - [1.6 漏洞分级标准](#16-漏洞分级标准)
- **[第二部分 通用漏洞模式审计](#第二部分-通用漏洞模式审计)**
  - [2.1 SQL 注入](#21-sql-注入)
  - [审计骨架](#审计骨架)
  - [值参数 vs 结构参数（核心概念）](#值参数-vs-结构参数核心概念)
  - [参数类型与注入风险](#参数类型与注入风险)
  - [通用易漏点（全语言适用）](#通用易漏点全语言适用)
  - [SQL 注入 Payload 速查（验证用）](#sql-注入-payload-速查验证用)
  - [修复方案对照表](#修复方案对照表)
  - [2.2 反序列化](#22-反序列化)
  - [Java 已知 Gadget 链速查](#java-已知-gadget-链速查)
  - [2.3 文件上传](#23-文件上传)
  - [高危模式清单](#高危模式清单)
  - [安全校验五件套](#安全校验五件套)
  - [2.4 路径穿越与任意文件读取](#24-路径穿越与任意文件读取)
  - [攻击 Payload 速查](#攻击-payload-速查)
  - [过滤绕过技巧](#过滤绕过技巧)
  - [防御标准写法](#防御标准写法)
  - [2.5 命令注入](#25-命令注入)
  - [2.6 SSRF](#26-ssrf)
  - [2.7 XXE](#27-xxe)
  - [2.8 XSS 与 SSTI](#28-xss-与-ssti)
  - [2.9 认证与越权](#29-认证与越权)
  - [2.10 业务逻辑审计](#210-业务逻辑审计)
- **[第三部分 Java 专项审计](#第三部分-java-专项审计)**
  - [3.1 Java 高危漏洞总清单](#31-java-高危漏洞总清单)
  - [3.2 Java 快速排除模式（Grep 速查）](#32-java-快速排除模式grep-速查)
  - [3.3 Java SQL 注入专项（JDBC / MyBatis / Hibernate）](#33-java-sql-注入专项jdbc--mybatis--hibernate)
  - [JDBC 危险 vs 安全](#jdbc-危险-vs-安全)
  - [MyBatis 危险 vs 安全](#mybatis-危险-vs-安全)
  - [Hibernate / JPA 危险 vs 安全](#hibernate--jpa-危险-vs-安全)
  - [SQL 注入全链路命令集（Java）](#sql-注入全链路命令集java)
  - [3.4 Java 反序列化专项](#34-java-反序列化专项)
  - [原生序列化（ObjectInputStream）](#原生序列化objectinputstream)
  - [Fastjson](#fastjson)
  - [反序列化全链路命令集（Java）](#反序列化全链路命令集java)
  - [3.5 Java XXE 专项](#35-java-xxe-专项)
  - [解析器危险 vs 安全配置对照](#解析器危险-vs-安全配置对照)
  - [XXE 全链路命令集（Java）](#xxe-全链路命令集java)
  - [3.6 Java SSRF / 文件操作 / 命令执行命令集](#36-java-ssrf--文件操作--命令执行命令集)
  - [3.7 Java 认证专项命令集](#37-java-认证专项命令集)
  - [3.8 Java 框架安全速查表](#38-java-框架安全速查表)
  - [Log4Shell 专项检索（10 秒判定）](#log4shell-专项检索10-秒判定)
- **[第四部分 PHP 专项审计](#第四部分-php-专项审计)**
  - [4.1 PHP 高危漏洞总清单](#41-php-高危漏洞总清单)
  - [4.2 PHP 快速排除模式](#42-php-快速排除模式)
  - [4.3 PHP 全链路命令集](#43-php-全链路命令集)
  - [4.4 PHP 框架安全速查](#44-php-框架安全速查)
  - [ThinkPHP 专项（国内高频）](#thinkphp-专项国内高频)
- **[第五部分 Python 专项审计](#第五部分-python-专项审计)**
  - [5.1 Python 高危漏洞总清单](#51-python-高危漏洞总清单)
  - [5.2 Python 快速排除模式](#52-python-快速排除模式)
  - [5.3 Python 全链路命令集](#53-python-全链路命令集)
  - [5.4 Python 框架安全速查](#54-python-框架安全速查)
- **[第六部分 Node.js 专项审计](#第六部分-nodejs-专项审计)**
  - [6.1 Node.js 高危漏洞总清单](#61-nodejs-高危漏洞总清单)
  - [6.2 Node.js 全链路命令集](#62-nodejs-全链路命令集)
- **[第七部分 Go 专项审计](#第七部分-go-专项审计)**
  - [7.1 Go 高危漏洞总清单](#71-go-高危漏洞总清单)
  - [7.2 Go 全链路命令集](#72-go-全链路命令集)
- **[第八部分 .NET / ASP.NET 专项审计](#第八部分-net--aspnet-专项审计)**
  - [8.1 .NET 高危漏洞总清单](#81-net-高危漏洞总清单)
  - [8.2 .NET 全链路命令集](#82-net-全链路命令集)
  - [8.3 ASP.NET Core 安全速查](#83-aspnet-core-安全速查)
- **[第九部分 C/C++ 专项审计](#第九部分-cc-专项审计)**
  - [9.1 C/C++ 漏洞模式分类](#91-cc-漏洞模式分类)
  - [缓冲区溢出](#缓冲区溢出)
  - [整数溢出](#整数溢出)
  - [内存管理](#内存管理)
  - [9.2 C/C++ 全链路命令集](#92-cc-全链路命令集)
- **[第十部分 组件 CVE 速查（国内高频）](#第十部分-组件-cve-速查国内高频)**
  - [10.1 Log4j](#101-log4j)
  - [10.2 Fastjson](#102-fastjson)
  - [10.3 Spring](#103-spring)
  - [10.4 Struts2](#104-struts2)
  - [10.5 Shiro](#105-shiro)
  - [10.6 Jackson / Commons](#106-jackson--commons)
  - [10.7 组件扫描命令集](#107-组件扫描命令集)
- **[第十一部分 自动化工具链](#第十一部分-自动化工具链)**
  - [11.1 本地 Semgrep 规则库使用](#111-本地-semgrep-规则库使用)
  - [11.2 Semgrep 单规则调试（写新规则时）](#112-semgrep-单规则调试写新规则时)
  - [11.3 跨语言速查命令总表](#113-跨语言速查命令总表)
  - [11.4 依赖扫描工具对照](#114-依赖扫描工具对照)
- **[第十二部分 报告与交付](#第十二部分-报告与交付)**
  - [12.1 审计报告标准结构](#121-审计报告标准结构)
  - [12.2 单条漏洞详情模板](#122-单条漏洞详情模板)
  - [12.3 质量保障红线](#123-质量保障红线)
- **[第十三部分 跨平台命令对照（Windows 适配）](#第十三部分-跨平台命令对照windows-适配)**
  - [13.1 运行环境三选一](#131-运行环境三选一)
  - [13.2 Linux → Windows 命令对照总表](#132-linux--windows-命令对照总表)
  - [检索类（grep → ripgrep）](#检索类grep--ripgrep)
  - [结构类（find/comm/wc → PowerShell）](#结构类findcommwc--powershell)
  - [PowerShell 单双引号规则（写命令前必知）](#powershell-单双引号规则写命令前必知)
  - [13.3 高频命令 Windows 原生版（ripgrep 为主）](#133-高频命令-windows-原生版ripgrep-为主)
  - [侦察定位（对应 1.5 节）](#侦察定位对应-15-节)
  - [Java SQL 注入检索（对应 3.3 节）](#java-sql-注入检索对应-33-节)
  - [Java 反序列化 / XXE（对应 3.4-3.5 节）](#java-反序列化--xxe对应-34-35-节)
  - [无鉴权 Controller 差集（越权候选清单，rg+PowerShell 组合拳）](#无鉴权-controller-差集越权候选清单rgpowershell-组合拳)
  - [四语言并查（对应 11.3 节，rg 版）](#四语言并查对应-113-节rg-版)
  - [组件扫描 / Log4Shell 判定（PowerShell 版）](#组件扫描--log4shell-判定powershell-版)
  - [纯 PowerShell 版本（无 rg 环境兜底）](#纯-powershell-版本无-rg-环境兜底)
  - [13.4 自助转换五规则（任何命令自己转）](#134-自助转换五规则任何命令自己转)
  - [13.5 三种环境怎么选（实战建议）](#135-三种环境怎么选实战建议)
- **[第十四部分 AI/LLM 应用安全审计](#第十四部分-aillm-应用安全审计)**
  - [14.1 攻击面总览](#141-攻击面总览)
  - [14.2 Prompt 注入与越狱护栏](#142-prompt-注入与越狱护栏)
  - [14.3 Agent 工具调用与 MCP 注入](#143-agent-工具调用与-mcp-注入)
  - [14.4 RAG 检索增强投毒](#144-rag-检索增强投毒)
  - [14.5 模型供应链与推理基础设施](#145-模型供应链与推理基础设施)
  - [14.6 LLM 框架危险模式检索命令集](#146-llm-框架危险模式检索命令集)
- **[第十五部分 数据流追踪工具链](#第十五部分-数据流追踪工具链)**
  - [15.1 工具选型对照](#151-工具选型对照)
  - [15.2 Semgrep taint 模式实战](#152-semgrep-taint-模式实战)
  - [15.3 CodeQL 查询模板](#153-codeql-查询模板)
  - [15.4 Joern 数据流查询](#154-joern-数据流查询)
- **[第十六部分 审计易漏点反查表](#第十六部分-审计易漏点反查表)**
  - [16.1 Sink 分级清单](#161-sink-分级清单)
  - [16.2 高频遗漏场景反查](#162-高频遗漏场景反查)
  - [16.3 加密/随机数/权限专项命令](#163-加密随机数权限专项命令)

# **第一部分 总论**

## **1.1 手册使用说明**

本手册面向人工代码安全审计，覆盖 Java、PHP、Python、Node.js、Go、.NET、C/C++ 七大语言，内容包括：

**方法论**：Source→Sink→Sanitizer 数据流模型与十步标准审计流水线

**漏洞模式库**：每类漏洞的 Sink 关键词、Source 场景、Sanitizer 核查点、易漏点

**语言专项**：各语言高危漏洞清单、框架安全速查表、快速排除模式（Grep 0 hits → SKIP）

**组件 CVE 速查**：log4j、fastjson、Struts2、Shiro、Spring 等国内高频组件漏洞版本对照

**速查命令**：每章配"侦察定位 → Sink 检索 → 防护核查 → 降噪过滤"四段式命令块，可直接复制到终端执行

**本地工具链**：本地 Semgrep 规则库（3201 条规则、29 个语言目录）的使用方法

**使用建议**：

接手新项目：先读第一部分方法论，按十步流水线推进

专项审计某类漏洞：查对应语言章节的 Sink 表 + 命令块

快速圈定攻击面：用各语言"快速排除模式"表里的 Grep 命令（0 hits 直接跳过该方向）

验证组件风险：查第十部分组件 CVE 速查表

**Windows 用户**：正文章节命令是 Linux 风格（Git Bash 里原样可跑，或查第十三部分对照表换算 ripgrep/PowerShell 原生版）

## **1.2 核心方法论：Source → Sink → Sanitizer**

漏洞成立的公式：

不可信输入 (Source) + 可达危险操作 (Sink) + 防护缺失或失效 (Sanitizer 缺位)

三者同时成立 → 漏洞成立

缺任何一环 → 不构成漏洞

审计全部工作 = 穷举这条路径：

**找数据从哪来**（Source）：HTTP 参数、请求体、Header、Cookie、文件上传、数据库读取（二次注入）、消息队列

**数数据到哪去**（Sink）：SQL 执行、命令执行、反序列化、文件操作、网络请求、模板渲染、表达式计算

**查路上有没有人拦**（Sanitizer）：参数化查询、白名单、编码转义、规范化校验——核查其**位置、方式、匹配范围、调用顺序、覆盖完整性**五要素

**Sanitizer 五问核查法**（判断防护是否有效）：

| **核查项** | **问题**           | **常见失效**                                   |
| ---------- | ------------------ | ---------------------------------------------- |
| 位置       | 防护在数据流哪一环 | 在 Sink 之前被拼接，防护失效                   |
| 方式       | 用什么手段防护     | 过滤黑名单 vs 白名单，黑名单易绕过             |
| 匹配       | 防护的规则覆盖什么 | replace("../","") 可被 ....// 绕过             |
| 顺序       | 防护与危险操作先后 | 先解码后过滤 vs 先过滤后解码                   |
| 覆盖       | 所有路径都防护了吗 | 只防了 GET 没防 POST、只防了主流程漏了异常分支 |

## **1.3 审计模式选择**

| **模式**   | **适用场景**                 | **范围**                              | **典型产出**               |
| ---------- | ---------------------------- | ------------------------------------- | -------------------------- |
| quick      | CI/CD、PR Review、小项目     | 高危漏洞、硬编码密钥、依赖 CVE        | 简报式发现清单             |
| quick-diff | Git 增量审计、PR 安全评审    | 仅 diff 变更文件及受影响调用链        | 增量风险报告               |
| standard   | 常规审计、上线前评审         | OWASP Top 10 + 认证授权 + 加密 + 注入 | 标准审计报告               |
| deep       | 重要项目、渗透准备、合规审计 | 全覆盖 + 攻击链 + 业务逻辑 + 组件 CVE | 完整审计报告 + PoC         |
| cnvd       | CNVD/CVE 漏洞挖掘            | Sink 全覆盖 + 链式推理 + PoC 构建     | 漏洞报告（PoC + 影响范围） |

**关键原则**：用户/领导指定的模式不可自行降级。项目规模大不是降级理由，而是拆分并行审计的理由。

## **1.4 十步标准审计流水线**

| **步骤** | **名称**                   | **精力占比** | **产出**               |
| -------- | -------------------------- | ------------ | ---------------------- |
| 0        | 威胁建模与范围拆解         | 5%           | 审计范围定义、威胁模型 |
| 1        | 只读结构梳理               | 10%          | 文件清单、模块地图     |
| 2        | 枚举全部输入入口 (Source)  | 10%          | 输入入口表             |
| 3        | 危险函数全局检索 (Sink)    | 10%          | Sink 分布图            |
| 4        | 逐点数据流追踪             | 25%          | Source→Sink 链路清单   |
| 5        | 防护有效性核查 (Sanitizer) | 15%          | 防护核查结论           |
| 6        | 业务逻辑专项审计           | 10%          | 逻辑漏洞发现           |
| 7        | 漏洞链关联推理             | 5%           | 攻击链分析             |
| 8        | 双轴分级输出               | 5%           | 确认/疑似发现清单      |
| 9        | 修复建议与复测             | 5%           | 修复方案 + 复测方法    |

**执行顺序口诀**：侦察 → 入口 → Sink → 数据流 → 防护 → 逻辑 → 链 → 分级 → 修复 → 报告。

## **1.5 侦察命令库（全语言通用，接手项目第一轮）**

### **1.5.1 项目结构与技术栈识别**

```bash
# === 技术栈识别（Java） ===

find . -name "pom.xml" -o -name "build.gradle" -o -name "build.gradle.kts" | head -20

grep -r "spring-boot\|struts2\|shiro\|mybatis\|dubbo\|netty" --include="pom.xml" -l

grep -A 3 "spring-boot-starter-web\|spring-boot-starter-parent" pom.xml | head -20

cat pom.xml | grep -B 2 -A 2 "<version>" | head -40  # 版本清单
```

```bash
# === 技术栈识别（PHP） ===

find . -name "composer.json" | head -5

grep -E "laravel|thinkphp|symfony|yii|wordpress" composer.json

find . -name "thinkphp" -o -name "ThinkPHP" -type d | head -3

ls -la | head -30                   # 目录结构速览

find . -maxdepth 1 -name "*.php" | head -10
```

```bash
# === 技术栈识别（Python） ===

find . -name "requirements.txt" -o -name "Pipfile" -o -name "pyproject.toml" | head -5

cat requirements.txt

find . -name "manage.py"                # Django

find . -name "app.py" -o -name "wsgi.py" -o -name "asgi.py" | head -5
```

```bash
# === 技术栈识别（Node.js） ===

cat package.json | grep -E "\"(express|koa|fastify|next|nuxt|egg|nest)"

grep -E "\"(ejs|pug|handlebars|nunjucks|art-template)" package.json

grep -E "\"(mysql|pg|mongodb|sequelize|knex|typeorm|prisma)" package.json
```

```bash
# === 技术栈识别（Go / .NET） ===

cat go.mod | head -30

find . -name "*.csproj" -o -name "*.sln" | head -10

grep -E "Microsoft.AspNetCore|EntityFramework" *.csproj
```

```bash
# === 项目规模速估 ===

find . -name "*.java" | wc -l

find . -name "*.php" | wc -l

find . -name "*.py" | wc -l

find . -name "*.js" -not -path "*/node_modules/*" | wc -l

find . -name "*.go" | wc -l

find . -name "*.cs" | wc -l
```

### **1.5.2 Source 入口全景枚举（按语言）**

```bash
# === Java：Controller/Servlet 入口 ===

grep -rn "@RestController\|@Controller\|@RequestMapping" --include="*.java" -l | wc -l

grep -rn "@GetMapping\|@PostMapping\|@PutMapping\|@DeleteMapping\|@PatchMapping" --include="*.java" | wc -l

grep -rn "extends HttpServlet\|extends Controller\|implements Servlet" --include="*.java" -l

grep -rn "extends BaseAction\|extends Action" --include="*.java" -l   # Struts1/2

grep -rn "@Path(" --include="*.java" -l | head -10            # JAX-RS

grep -rn "web.xml" -r . | head -3

find . -name "web.xml" -exec grep -l "servlet-mapping\|url-pattern" {} \;
```

```bash
# === Java：参数入口（数据流入点） ===

grep -rn "@RequestParam\|@PathVariable\|@RequestBody\|@RequestHeader\|@CookieValue" --include="*.java" | wc -l

grep -rn "request\.getParameter\|request\.getAttribute" --include="*.java" -l | wc -l

grep -rn "getHeader(\|getCookies(\|getInputStream()" --include="*.java" | wc -l
```

```bash
# === PHP：超全局变量 ===

grep -rn "\$_GET\|\$_POST\|\$_REQUEST\|\$_COOKIE\|\$_SERVER\|\$_FILES" --include="*.php" -l | wc -l

grep -rn "\$_GET\[" --include="*.php" | awk -F: '{print $1}' | sort -u | head -20  # 哪些文件用了 GET
```

```bash
# === Python：入口 ===

grep -rn "@app\.route\|@router\.(get|post|put|delete)\|@api\.route" --include="*.py" -l | wc -l

grep -rn "request\.args\|request\.form\|request\.json\|request\.files\|request\.data" --include="*.py" | wc -l

grep -rn "args\.get(\|form\.get(\|json\.get(" --include="*.py" -l | head -10
```

```bash
# === Node.js：入口 ===

grep -rn "app\.(get|post|put|delete)(\|router\.(get|post|put|delete)(" --include="*.js" -l | wc -l

grep -rn "req\.(query|body|params|headers|cookies)" --include="*.js" -l | wc -l
```

```bash
# === Go：入口 ===

grep -rn "http\.HandleFunc\|\.GET(\|\.POST(\|\.Group(" --include="*.go" -l | wc -l

grep -rn "r\.FormValue\|r\.URL\.Query()\|c\.Query\|c\.PostForm\|c\.Param" --include="*.go" | wc -l
```

```bash
# === .NET：入口 ===

grep -rn "\[HttpGet\|\[HttpPost\|\[Route(" --include="*.cs" -l | wc -l

grep -rn "Request\.Query\|Request\.Form\|Request\.Body\|Request\.Headers" --include="*.cs" | wc -l
```

### **1.5.3 配置与敏感信息定位（信息泄露面）**

```bash
# === 配置文件全定位 ===

find . -name "*.properties" -o -name "application*.yml" -o -name "application*.yaml" -o -name "*.env" | head -20

find . -name "config*.php" -o -name "settings*.py" -o -name "settings*.ini" | head -10

find . -name "docker-compose*.yml" -o -name "Dockerfile" | head -10
```

```bash
# === 数据库连接串（连密码一起捞） ===

grep -rn "jdbc:\|mysql://\|postgresql://\|mongodb://\|redis://\|amqp://" --include="*.properties" --include="*.yml" --include="*.yaml" --include="*.xml" --include="*.php" --include="*.py"

grep -rniE "password\s*=\s*['\"][^'\"]{4,}" --include="*.properties" --include="*.yml" --include="*.env"
```

```bash
# === 硬编码密钥全家桶（全语言） ===

grep -rniE "(password|passwd|secret|api_?key|access_?key|token|private_key)\s*[:=]\s*['\"][^'\"]{6,}" --include="*.java" --include="*.php" --include="*.py" --include="*.js" --include="*.go" --include="*.cs" --include="*.properties"

grep -rn "AKID\|AKIA\|BEGIN RSA PRIVATE KEY\|BEGIN PRIVATE KEY\|BEGIN OPENSSH" --include="*.java" --include="*.php" --include="*.py" --include="*.js" --include="*.yml"

grep -rniE "(app_?secret|app_?key|aes_?key|encrypt_?key|sign_?key)\s*[:=]" --include="*.yml" --include="*.properties" --include="*.php" --include="*.py" | head -30
```

```bash
# === JWT/加密初始化向量等 ===

grep -rniE "(jwt|bearer)\s*[:=]\s*['\"]ey" --include="*.js" --include="*.py" --include="*.java"

grep -rn "iv\s*=\s*\"\|salt\s*=\s*\"" --include="*.java" --include="*.php" --include="*.py"
```

```bash
# === 前端泄露（source map、调试开关） ===

find . -name "*.map" -not -path "*/node_modules/*" | head -10

grep -rn "console\.log\|debugger" --include="*.js" -l | wc -l

grep -rn "DEBUG\s*=\s*True" --include="*.py"   # Django/Flask 生产环境必须 False

grep -rn "app\.debug\s*=\s*true\|APP_DEBUG.*true" --include="*.yml" --include="*.env" --include="*.php"
```

### **1.5.4 认证/授权机制定位**

```bash
# === Shiro ===

find . -name "ShiroConfig*" -o -name "ShiroFilter*" | head -5

grep -rn "filterChainDefinition\|setRememberMe\|SecurityUtils" --include="*.java" -l

grep -rn "rememberMe" --include="*.java" --include="*.xml" | head -10

find . -name "*.ini" -exec grep -l "dsPassword\|rememberMe" {} \;   # shiro.ini
```

```bash
# === Spring Security ===

find . -name "SecurityConfig*" -o -name "WebSecurityConfig*" -o -name "SecurityConfiguration*" | head -5

grep -rn "antMatchers\|permitAll\|hasRole\|hasAuthority" --include="*.java" | head -30

grep -rn "@PreAuthorize\|@Secured\|@RolesAllowed" --include="*.java" | wc -l
```

```bash
# === JWT ===

grep -rn "Jwts\.parser\|SignatureAlgorithm\|jwt\.sign\|jsonwebtoken" --include="*.java" --include="*.js" --include="*.py" -l

grep -rn "alg.*none\|algorithm.*none" --include="*.java" --include="*.js" | head -5  # none 算法
```

```bash
# === 无认证端点速查（可能遗漏鉴权） ===

grep -rn "permitAll\|/public/\|/open/\|/anonymous" --include="*.java" --include="*.yml" | head -20

grep -rn "@Anonymous\|@IgnoreAuth\|@PassToken\|@LoginFree" --include="*.java" | head -10

grep -rn "excludePathPatterns\|addPathPatterns" --include="*.java" | head -10  # 拦截器排除路径
```

### **1.5.5 数据库/ORM 使用方式识别**

```bash
# === ORM 识别 ===

grep -rn "JdbcTemplate\|NamedParameterJdbcTemplate" --include="*.java" -l | wc -l

grep -rn "@Mapper\|SqlSession" --include="*.java" -l | wc -l      # MyBatis

find . -name "*Mapper.xml" | wc -l

grep -rn "@Entity\|createQuery\|EntityManager" --include="*.java" -l | wc -l  # JPA/Hibernate
```

```bash
# === DAO 基类（通用 SQL 构建处，高危） ===

find . -name "Abstract*Dao*.java" -o -name "Base*Dao*.java" -o -name "Base*Support*.java" -o -name "*JdbcSupport*.java" | head -10

grep -rn "extends BaseDao\|extends AbstractDao" --include="*.java" | wc -l
```

```bash
# === PHP ORM ===

grep -rn "DB::raw\|whereRaw\|selectRaw\|raw(" --include="*.php" | head -20

grep -rn "->query(\|->execute(" --include="*.php" | grep -v "prepare" | head -20
```

```bash
# === Python ORM ===

grep -rn "\.raw(\|text(\|execute(" --include="*.py" | head -20

grep -rn "cursor\.execute" --include="*.py" | grep -E "\+|%s.*%|format" | head -10
```

## **1.6 漏洞分级标准**

双轴分级：**严重度 × 置信度**。

**严重度** = 可达性 R × 0.40 + 影响范围 I × 0.35 + 利用复杂度 C × 0.25，映射 CVSS 3.1

**置信度**：确认（可复现/代码路径明确）vs 疑似（模式匹配命中但数据流未闭环）

| **严重等级** | **CVSS** | **判定要点**                                   |
| ------------ | -------- | ---------------------------------------------- |
| C (Critical) | 9.0-10.0 | 可直接导致系统沦陷（RCE、认证绕过进管理后台）  |
| H (High)     | 7.0-8.9  | 可造成重大损害（SQL 注入可脱库、任意文件读取） |
| M (Medium)   | 4.0-6.9  | 可造成一定损害（存储型 XSS、CSRF）             |
| L (Low)      | 0.1-3.9  | 建议修复（反射 XSS、信息泄露）                 |

**漏洞编号建议**：{C/H/M/L}-{漏洞类型缩写}-{序号}，如 H-SQL-001。

**执行条件分析（防误报的硬要求）**：发现危险模式后必须标注可利用性：

| **状态**     | **含义**                     | **何时标注**                     |
| ------------ | ---------------------------- | -------------------------------- |
| 待验证       | 代码存在拼接，执行条件未确认 | 数据库分支/环境未知              |
| 已确认可利用 | 已验证代码路径会执行         | 有 PoC 或明确数据流              |
| 不可利用     | 代码存在但目标环境下不执行   | 如 if(isOracle()) 而实际是 MySQL |
| 环境依赖     | 仅特定环境可利用             | 需确认部署配置                   |

# **第二部分 通用漏洞模式审计**

## **2.1 SQL 注入**

### **审计骨架**

枚举 SQL Sink → 追 Source → 核查 Sanitizer → 修复与复测。

### **值参数 vs 结构参数（核心概念）**

| **参数类型**               | **能否参数化**   | **防护方式**     |
| -------------------------- | ---------------- | ---------------- |
| 值参数（WHERE 条件值）     | 可以，参数化绑定 | #{} / ? / @param |
| 结构参数（表名/列名/排序） | 不能             | 白名单映射       |

结构参数不能参数化是 SQL 注入审计最重要的认知：**ORDER BY、GROUP BY、动态表名、动态列名只能靠白名单**。

### **参数类型与注入风险**

| **参数类型** | **注入风险** | **原因**                         |
| ------------ | ------------ | -------------------------------- |
| String       | 高危         | 可注入任意 SQL 片段              |
| Integer/int  | 低           | 非法输入抛 NumberFormatException |
| Long/long    | 低           | 同上                             |
| Boolean      | 低           | 只能 true/false                  |

**重点盯 String 类型参数，尤其 orderBy、order、groupBy、sortField、sortColumn、keyword 这类排序/搜索字段。**

### **通用易漏点（全语言适用）**

ORDER BY / GROUP BY 拼接（最常被遗漏，因为无法参数化）

动态表名/列名拼接

IN 子句动态拼接

LIKE 模糊查询未转义通配符（% _）

二次注入：数据入库时未净化，读出后再拼入 SQL

多数据库分支（isOracle/isMySQL）：不同分支防护不一致

### **SQL 注入 Payload 速查（验证用）**

**通用**：'、1' AND '1'='1、--、#、/* */

**Oracle**：时间盲注 1' AND DBMS_PIPE.RECEIVE_MESSAGE('a',5)='a；UNION UNION SELECT NULL,NULL FROM DUAL--；报错 1' AND 1=CTXSYS.DRITHSX.SN(1,'~')--

**MySQL**：时间盲注 1' AND SLEEP(5)--；UNION UNION SELECT 1,2,3--；报错 1' AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))--

**PostgreSQL**：时间盲注 1'; SELECT PG_SLEEP(5)--；堆叠 1'; DROP TABLE test--；报错 1' AND 1=CAST((SELECT version()) AS INT)--

**SQL Server**：时间盲注 1'; WAITFOR DELAY '0:0:5'--；堆叠 1'; EXEC xp_cmdshell('whoami')--；报错 1' AND 1=CONVERT(INT,@@VERSION)--

### **修复方案对照表**

| **场景**      | **修复**                    |
| ------------- | --------------------------- |
| 值参数拼接    | 改用参数化查询              |
| MyBatis ${}   | 改用 #{}                    |
| 动态 ORDER BY | 白名单映射                  |
| 动态表名列名  | 白名单映射                  |
| IN 子句       | foreach + #{}               |
| LIKE 查询     | 转义通配符后参数化 / CONCAT |
| 二次注入      | 写入时净化 + 读取时参数化   |

## **2.2 反序列化**

反序列化是 RCE 重灾区。通用审计要点：

**全量搜索 Sink**（各语言关键词见专项章节）

**确认 Source 可控**：数据来源是否外部输入

**检查防护**：类型白名单 / safeMode / ObjectInputFilter

**检查依赖版本**：classpath 上是否存在已知 Gadget 链组件

### **Java 已知 Gadget 链速查**

| **Gadget 链**           | **依赖组件**               | **影响**         |
| ----------------------- | -------------------------- | ---------------- |
| CommonsCollections1-7   | Apache Commons Collections | RCE              |
| CommonsBeanCollections1 | Apache Commons BeanUtils   | RCE              |
| Groovy1                 | Groovy                     | RCE              |
| Spring1-2               | Spring Framework           | RCE              |
| Jdk7u21                 | JDK 7u21 及以下            | RCE              |
| C3P0                    | c3p0 连接池                | RCE / 加载远程类 |
| BCEL                    | BCEL                       | RCE              |

## **2.3 文件上传**

### **高危模式清单**

| **模式**       | **代码特征**                           | **风险**             |
| -------------- | -------------------------------------- | -------------------- |
| 原始文件名直写 | getOriginalFilename() / item.getName() | 文件名可控、路径穿越 |
| Web 根目录写入 | getRealPath("/uploads")                | 可执行文件上传       |
| 无类型校验     | 无扩展名/Content-Type 白名单           | 任意文件上传         |
| 无路径规范化   | 直接 new File(dir + fileName)          | 路径穿越/文件覆盖    |
| 无重命名       | 不生成随机名                           | 文件覆盖/路径可预测  |

### **安全校验五件套**

| **校验点** | **建议做法**                           |
| ---------- | -------------------------------------- |
| 文件名     | 去除路径分隔符、只保留文件名部分       |
| 目录限制   | 固定基础目录 + getCanonicalPath() 校验 |
| 类型校验   | 扩展名白名单 + Content-Type + 魔数校验 |
| 上传目录   | 非 Web 根目录，或严格访问控制          |
| 重命名     | 随机名或哈希名（UUID）                 |

## **2.4 路径穿越与任意文件读取**

### **攻击 Payload 速查**

| **类型**   | **Payload**                                    | **说明**       |
| ---------- | ---------------------------------------------- | -------------- |
| Linux 基础 | ../../../etc/passwd                            | 读用户账户     |
| Linux 提权 | ../../../etc/shadow                            | 读密码哈希     |
| Windows    | ..\..\..\..\windows\system32\drivers\etc\hosts | 读 hosts       |
| 单次编码   | ..%2f..%2f..%2fetc%2fpasswd                    | %2f = /        |
| 双重编码   | ..%252f..%252f..%252fetc%252fpasswd            | %252f = %2f    |
| Unicode    | ..%c0%af..%c0%afetc%c0%afpasswd                | %c0%af = /     |
| 反斜杠     | ..%5c..%5c..%5cetc%5cpasswd                    | %5c = \        |
| 绝对路径   | /etc/passwd、C:\windows\win.ini                | 直接绝对路径   |
| file 协议  | file:///etc/passwd                             | 配合 SSRF      |
| 空字节     | ../../../etc/passwd%00.txt                     | 旧版 Java 截断 |

### **过滤绕过技巧**

| **过滤规则**      | **绕过 Payload**  | **原理**       |
| ----------------- | ----------------- | -------------- |
| replace("../","") | ....//            | 移除后拼回 ../ |
| replace("..","")  | ....              | 移除后拼回 ..  |
| contains("..")    | ..%2f（URL 编码） | 编码绕过       |
| 大小写            | ..\..\（Windows） | 系统特性       |

### **防御标准写法**

```java
public String safeReadFile(String fileName) throws IOException {

  String basePath = "/var/uploads";

  File file = new File(basePath, fileName);

  String canonicalPath = file.getCanonicalPath();

  if (!canonicalPath.startsWith(basePath)) {

    throw new SecurityException("Path traversal detected: " + fileName);

  }

  // ... 读取文件

}
```

## **2.5 命令注入**

**核心认知**：

经过 shell 解释（sh -c / cmd /c）→ 参数注入、管道、反引号全部生效，高危

参数数组传递（spawn / execve）→ 只有参数注入（- 开头变选项），相对安全

**审计要点**：用户输入是否进入命令字符串；是否经过 shell 解释；参数注入（- 开头的参数会变成命令选项）。

## **2.6 SSRF**

**审计要点**：URL/host 是否用户可控；是否限制协议（file:// / gopher:// 必须禁）；是否限制目标网段（私网、链路本地、元数据地址）；重定向后是否重新校验目标；DNS 解析后的真实 IP 是否校验（防 DNS rebinding）。

## **2.7 XXE**

**核心判定表（配置有效性）**：

| **配置**                            | **防护效果** | **备注**                 |
| ----------------------------------- | ------------ | ------------------------ |
| disallow-doctype-decl = true        | 完全防护     | 拒绝所有 DOCTYPE，最安全 |
| external-general-entities = false   | 部分防护     | 仅禁用通用外部实体       |
| external-parameter-entities = false | 部分防护     | 仅禁用参数外部实体       |
| setValidating(false)                | **无防护**   | 验证与外部实体无关       |
| setNamespaceAware(true)             | **无防护**   | 命名空间与外部实体无关   |

**完整防护要求（满足其一）**：1. disallow-doctype-decl = true（推荐）；2. 同时设置 external-general-entities = false **且** external-parameter-entities = false

## **2.8 XSS 与 SSTI**

**XSS**：盯输出点（echo / send / innerHTML / Raw 输出），确认是否编码

**SSTI**：用户输入进入模板**内容**（而非模板**变量**）即 SSTI

## **2.9 认证与越权**

**检测重点**：注解/特性覆盖是否完整；Filter/拦截器链是否可绕过（路径规范化差异）；资源归属校验：findById(userId, id) vs findById(id)（水平越权）；会话固定、登出失效。

## **2.10 业务逻辑审计**

反事实推理法：对每个业务状态转换问"如果不满足前置条件会怎样"：

状态机：订单状态能否跳步（未支付→已发货）

越权：横向（同级用户互访）、纵向（普通用户触达管理员功能）

边界：数量为负、金额精度、整数溢出

异常分支：超时/并发重复提交（竞态）

支付/积分：篡改价格参数后服务端是否重算

# **第三部分 Java 专项审计**

## **3.1 Java 高危漏洞总清单**

| **#** | **漏洞类型** | **Sink 关键词**                                              |
| ----- | ------------ | ------------------------------------------------------------ |
| 1     | SQL 注入     | createQuery / JdbcTemplate.query / MyBatis ${} / Statement.executeQuery |
| 2     | 反序列化     | ObjectInputStream.readObject / JSON.parseObject / ObjectMapper.readValue / XStream.fromXML / XMLDecoder |
| 3     | JNDI 注入    | InitialContext.lookup / Context.lookup                       |
| 4     | 命令执行     | Runtime.getRuntime().exec / ProcessBuilder / ScriptEngine.eval / GroovyShell.evaluate |
| 5     | XXE          | DocumentBuilderFactory / SAXParserFactory / SAXReader / SAXBuilder / XMLReader |
| 6     | SSRF         | RestTemplate / WebClient / HttpClient / URL.openConnection / OkHttpClient |
| 7     | 文件操作     | new File() / FileInputStream / Files.readAllBytes / MultipartFile.transferTo |
| 8     | 表达式注入   | SpelExpressionParser.parseExpression / Ognl.getValue / MVEL.eval / JEXL |
| 9     | 认证/越权    | @PreAuthorize / @Secured / Shiro @RequiresPermissions / Filter 链 |

## **3.2 Java 快速排除模式（Grep 速查）**

| **Grep 模式**                         | **攻击面**   | **0 hits → SKIP** |
| ------------------------------------- | ------------ | ----------------- |
| ObjectInputStream\|XMLDecoder         | 反序列化     | 跳过反序列化方向  |
| InitialContext\|\.lookup\(            | JNDI 注入    | 跳过 JNDI 检查    |
| ScriptEngine\|GroovyShell\|Nashorn    | 脚本引擎 RCE | 跳过脚本引擎      |
| DocumentBuilder\|SAXParser\|XMLReader | XXE          | 跳过 XXE          |
| fastjson\|JSON\.parse                 | Fastjson     | 跳过 Fastjson     |
| Runtime\.exec\|ProcessBuilder         | 命令执行     | 跳过命令注入      |

## **3.3 Java SQL 注入专项（JDBC / MyBatis / Hibernate）**

### **JDBC 危险 vs 安全**

| **类型** | **危险模式**                                           | **安全模式**         |
| -------- | ------------------------------------------------------ | -------------------- |
| 查询     | stmt.executeQuery("..."+var)                           | pstmt.setXxx(1, var) |
| 拼接     | +、StringBuilder、String.format、MessageFormat、concat | ? 占位符             |
| ORDER BY | " order by " + orderBy                                 | 白名单校验           |

### **MyBatis 危险 vs 安全**

| **类型** | **危险模式**      | **安全模式**                              |
| -------- | ----------------- | ----------------------------------------- |
| 参数     | ${param}          | #{param}                                  |
| like     | '%${keyword}%'    | CONCAT('%', #{keyword}, '%') 或 bind 标签 |
| order by | ORDER BY ${col}   | 白名单校验后使用 / choose 标签            |
| in       | IN (${ids})       | <foreach> 标签                            |
| 动态表名 | FROM ${tableName} | 白名单校验                                |

### **Hibernate / JPA 危险 vs 安全**

| **类型** | **危险模式**                     | **安全模式**                  |
| -------- | -------------------------------- | ----------------------------- |
| HQL      | "FROM User WHERE name='"+n+"'"   | query.setParameter("name", n) |
| Native   | createNativeQuery(sql+var)       | 参数绑定                      |
| Criteria | Restrictions.sqlRestriction(str) | CriteriaBuilder API           |
| 排序     | " order by " + sortField         | 白名单校验                    |

### **SQL 注入全链路命令集（Java）**

```bash
# === 高危文件定位（优先级排序） ===

find . -name "*Pagination*.java" -o -name "*PageHelper*.java" -o -name "*Pager*.java" | head -10

find . -name "*JdbcSupport*.java" -o -name "*JdbcTemplate*.java" -o -name "*SqlUtil*.java" | head -10

find . -name "Abstract*Dao*.java" -o -name "Base*Dao*.java" -o -name "Base*Support*.java" | head -10

find . -name "*Mapper.xml" -o -name "*Dao.xml" | wc -l
```

```bash
# === 拼接型 SQL 检索（行为匹配，不管命名） ===

# execute 系列带 + 或 .append 或 format

grep -rn "executeQuery\|executeUpdate\|execute(" --include="*.java" | grep -E "\+|\.append|String\.format|MessageFormat" | head -30

# SQL 关键字与变量拼接（五种构造方式一次捞全）

grep -rnE "\" *(select|SELECT|insert|INSERT|update|UPDATE|delete|DELETE)[^\"]*\" *\+ *[a-zA-Z_]" --include="*.java" | head -30

grep -rnE "\.append\(\" *(where|WHERE|and|AND|or|OR|like|LIKE|order|ORDER|group|GROUP|limit|LIMIT)[^\"]*\"\)" --include="*.java" | head -20

grep -rn "String\.format(\" *[Ss][Ee][Ll][Ee][Cc][Tt]" --include="*.java" | head -10

grep -rn "MessageFormat\.format" --include="*.java" | head -10
```

```bash
# === ORDER BY / GROUP BY 注入（P0，最常漏） ===

grep -ri "order by\|group by" --include="*.java" | grep -E "\+|\.append|format" | grep -v "ORDER BY \?" | head -20

grep -rn "getOrderBy\|getSortField\|getOrder\b\|getSortOrder\|getSortColumn\|getOrderByField" --include="*.java" | head -20

grep -rnE "\.append\(\" *(order|ORDER) *(by|BY) *\"\)" --include="*.java" | head -10
```

```bash
# === MyBatis ${} 检索 ===

# XML mapper 里的 ${}（排除 #{}）

grep -rn '\${' --include="*.xml" | grep -iv "#{" | grep -iv "maven\|pom\|settings" | head -40

# 注解 SQL 里的 ${}

grep -rn "@Select.*\${\|@Update.*\${\|@Insert.*\${\|@Delete.*\${" --include="*.java" | head -20

# LIKE 拼接

grep -rn "like.*\${\|LIKE.*\${" --include="*.xml" | head -10

# 动态表名/列名

grep -rnE "from *\$\{|select *\$\{|table.*\$\{" --include="*.xml" | head -10
```

```bash
# === Hibernate / JPA ===

grep -rn "createQuery\|createNativeQuery\|createSQLQuery" --include="*.java" | grep -E "\+|format" | head -20

grep -rn "queryForObject\|jdbcTemplate" --include="*.java" | grep -E "\+|\.append|format" | head -20
```

```bash
# === 防护核查（参数化覆盖率） ===

grep -rn "prepareStatement(" --include="*.java" | wc -l

grep -rn "setString\|setInt\|setLong\|setObject" --include="*.java" | wc -l

grep -rn "#{.*}" --include="*.xml" | wc -l

# 白名单校验存在性（有则降低误报）

grep -rnE "(Set|List|Map)<String>.*(ALLOWED|PERMITTED|VALID|WHITELIST)" --include="*.java" | head -10

grep -rn "contains(.*orderBy\|contains(.*sortField" --include="*.java" | head -5
```

```bash
# === 二次注入定位（读库后再拼 SQL） ===

grep -rn "while.*(rs\.next\|resultSet\.next)" --include="*.java" -A 5 | grep -E "append|String\.format|\+ *\" *(select|SELECT|where|WHERE)" | head -20
```

## **3.4 Java 反序列化专项**

### **原生序列化（ObjectInputStream）**

| **项**   | **内容**                                                     |
| -------- | ------------------------------------------------------------ |
| Sink     | ObjectInputStream.readObject() / readUnshared() / XMLDecoder |
| Source   | RMI、JMX、Redis/Memcached 缓存、Kafka/RocketMQ 消息体、HTTP Cookie/Header |
| 防护核查 | ObjectInputFilter（JEP 290，JDK 9+）、resolveClass 白名单重写 |
| 修复     | ObjectInputFilter 限制类 / 改用 JSON / 升级 Commons Collections ≥ 3.2.2 |

### **Fastjson**

**版本风险分界**：

| **版本区间**  | **风险**                       |
| ------------- | ------------------------------ |
| < 1.2.24      | 无 autoType 限制，直接 RCE     |
| 1.2.25-1.2.41 | 黑名单 + checkAutoType，可绕过 |
| 1.2.42        | 黑名单哈希化，仍可绕过         |
| 1.2.43-1.2.68 | 持续攻防                       |
| ≥ 1.2.68      | safeMode 可关闭 autoType       |
| 2.x           | 默认禁用 autoType              |

### **反序列化全链路命令集（Java）**

```bash
# === 原生序列化 Sink ===

grep -rn "ObjectInputStream\|readObject\|readUnshared\|XMLDecoder" --include="*.java" | head -30

# 输入是否来自请求

grep -rn "new ObjectInputStream" --include="*.java" | grep -iE "request|getInputStream|cookie|header"

# 防护存在性（JEP 290 / resolveClass 白名单）

grep -rn "ObjectInputFilter\|resolveClass\|setObjectInputFilter" --include="*.java" | head -10
```

```bash
# === Fastjson ===

grep -rn "setAutoTypeSupport\|SupportAutoType\|addAccept\|setSafeMode" --include="*.java" | head -10

grep -rn "JSON\.parseObject\|JSON\.parse\|JSON\.parseArray\|JSONObject\.parseObject\|toJavaObject" --include="*.java" | grep -vE "\"[^\"]*\"" | head -30

# 排除常量输入（降噪）

grep -rn "JSON\.parseObject(" --include="*.java" | grep -v 'parseObject("' | head -20

# 版本确认

grep -B 2 -A 4 "fastjson" pom.xml | grep -E "artifactId|version"

grep -rn "com\.alibaba\.fastjson" --include="*.java" -l | wc -l
```

```bash
# === Jackson ===

grep -rn "enableDefaultTyping\|activateDefaultTyping\|@JsonTypeInfo" --include="*.java" | head -10

grep -rn "ObjectMapper.*readValue" --include="*.java" | grep -viE "constant|config" | head -20
```

```bash
# === XStream / XMLDecoder / HttpInvoker ===

grep -rn "fromXML\|XStream" --include="*.java" | head -10

grep -rn "XMLDecoder" --include="*.java" | head -5

grep -rn "HttpInvokerServiceExporter\|RemoteInvocationSerializingExporter" --include="*.java" --include="*.xml" | head -5
```

```bash
# === Gadget 依赖核查（pom.xml 一把梭） ===

grep -rnE "(commons-collections3?|commons-beanutils|groovy|c3p0|javassist|bcel)" pom.xml -A 3 | grep -E "artifactId|version" | head -30

mvn dependency:tree 2>/dev/null | grep -iE "commons-collections|beanutils|groovy|c3p0"  # 传递依赖也要看
```

## **3.5 Java XXE 专项**

### **解析器危险 vs 安全配置对照**

| **解析器**             | **危险写法**                | **安全配置**                          |
| ---------------------- | --------------------------- | ------------------------------------- |
| DocumentBuilderFactory | newInstance() 直接 parse    | setFeature disallow-doctype-decl=true |
| SAXParserFactory       | 同上                        | setFeature 在 **factory** 上          |
| SAXReader (dom4j)      | new SAXReader() 直接 read   | setFeature disallow-doctype-decl=true |
| SAXBuilder (JDOM)      | new SAXBuilder() 直接 build | setFeature 同上                       |
| XMLReader              | 直接 parse                  | setFeature external-*-entities=false  |
| XMLInputFactory (StAX) | 直接 createXMLStreamReader  | setProperty 双禁                      |
| TransformerFactory     | 直接 newTransformer         | setAttribute ACCESS_EXTERNAL_*=""     |
| JAXB Unmarshaller      | unmarshal(StreamSource)     | 先安全 DBF 解析再传 Document          |

### **XXE 全链路命令集（Java）**

```bash
# === Sink 全定位（九大解析器一把梭） ===

grep -rn "DocumentBuilderFactory\.newInstance\|SAXParserFactory\.newInstance\|XMLReaderFactory\.createXMLReader\|XMLInputFactory\.newInstance\|TransformerFactory\.newInstance\|SchemaFactory\.newInstance" --include="*.java" | head -40

grep -rn "new SAXReader\|new SAXBuilder\|new DocumentBuilder" --include="*.java" | head -20

grep -rn "\.parse(.*InputSource\|\.parse(.*InputStream\|\.parse(.*StringReader" --include="*.java" | head -20
```

```bash
# === 防护核查（有 setFeature 才算有防护） ===

grep -rn "disallow-doctype-decl" --include="*.java" | wc -l

grep -rn "external-general-entities" --include="*.java" | wc -l

grep -rn "external-parameter-entities" --include="*.java" | wc -l

grep -rn "ACCESS_EXTERNAL_DTD\|ACCESS_EXTERNAL_SCHEMA\|ACCESS_EXTERNAL_STYLESHEET" --include="*.java" | wc -l

grep -rn "IS_SUPPORTING_EXTERNAL_ENTITIES\|SUPPORT_DTD" --include="*.java" | wc -l
```

```bash
# === 伪防护排查（setValidating 不是 XXE 防护） ===

grep -rn "setValidating(false)\|setValidating(true)" --include="*.java" | head -10

# 交叉验证：同一文件里既有 newInstance 又无 setFeature 的（高危候选）

for f in $(grep -rln "DocumentBuilderFactory.newInstance" --include="*.java"); do

 if ! grep -q "setFeature\|setProperty" "$f"; then echo "NO_PROTECTION: $f"; fi

done
```

```bash
# === XML 输入来源核查（是否解析请求内容） ===

grep -rn "parse(request\|getInputStream()" --include="*.java" -B 2 | grep -E "parse|SAX|Document" | head -10
```

## **3.6 Java SSRF / 文件操作 / 命令执行命令集**

```bash
# === SSRF：Sink 定位 ===

grep -rn "new URL(\|openConnection\|HttpURLConnection" --include="*.java" | head -20

grep -rn "RestTemplate\|OkHttpClient\|HttpClient\|WebClient" --include="*.java" -l | head -10

grep -rn "getForObject\|getForEntity\|postForObject\|postForEntity\|\.exchange(" --include="*.java" | wc -l

# Sink 与用户输入同现（高危候选）

grep -rn "openConnection\|new URL(" --include="*.java" | grep -iE "request|param|getHeader|userInput|config" | head -10

grep -rn "getForObject\|postForObject" --include="*.java" -A 1 | grep -iE "request|param|input" | head -10
```

```bash
# === 文件操作：路径来源核查 ===

grep -rn "new FileInputStream\|new FileReader\|new File(" --include="*.java" | grep -iE "request|getParameter|getHeader|getCookie|variable|param" | head -20

grep -rn "Files\.readAllBytes\|Files\.readAllLines\|Files\.write\|Files\.copy\|Files\.move" --include="*.java" | grep -viE "constant|static|Paths\.get\(\"" | head -20

# 防护核查（canonical 校验存在性）

grep -rn "getCanonicalPath\|getCanonicalFile\|normalize()\|\.startsWith(" --include="*.java" | head -20
```

```bash
# === 命令执行 ===

grep -rn "Runtime\.getRuntime\(\)\.exec\|new ProcessBuilder" --include="*.java" | head -20

# 拼接命令串（高危形态）

grep -rn "Runtime.*exec" --include="*.java" | grep -E "\+|String\.format|\.append" | head -10

# sh -c 形态（shell 解释，最高危）

grep -rn "exec(.*sh.*-c\|exec(.*cmd.*/c" --include="*.java" | head -10
```

```bash
# === 表达式注入 ===

grep -rn "SpelExpressionParser\|parseExpression\|SpelParserContext" --include="*.java" | head -10

grep -rn "Ognl\.\|OgnlUtil\|#context" --include="*.java" | head -10

grep -rn "ScriptEngine\|GroovyShell\|Nashorn\|javax\.script" --include="*.java" -l | head -10
```

```bash
# === JNDI 注入 ===

grep -rn "InitialContext\|Context\.lookup\|\.lookup(" --include="*.java" | grep -viE "constant|static.*\"" | head -20

# lookup 参数用户可控（log4shell 类）

grep -rn "lookup(" --include="*.java" | grep -iE "request|param|input|user|msg" | head -10
```

```bash
# === 上传 ===

grep -rn "getOriginalFilename\|\.getName()\|FileItem" --include="*.java" | head -20

grep -rn "transferTo\|write(" --include="*.java" | grep -iE "file|upload" | head -10

grep -rn "getRealPath\|/upload\|/uploads" --include="*.java" --include="*.yml" | head -10

# 防护核查

grep -rn "UUID\.randomUUID\|FilenameUtils\.getName\|endsWith(.*jpg\|suffix" --include="*.java" | grep -vi "import" | head -10
```

## **3.7 Java 认证专项命令集**

```bash
# === 注解覆盖完整性（鉴权覆盖面估算） ===

echo "Total controllers:"; grep -rn "@RestController\|@Controller" --include="*.java" -l | wc -l

echo "With @PreAuthorize:"; grep -rln "@PreAuthorize\|@Secured\|@RolesAllowed" --include="*.java" | wc -l

# 列出无注解的 Controller 文件（越权候选清单）

comm -23 <(grep -rln "@RestController\|@Controller" --include="*.java" | sort) \

     <(grep -rln "@PreAuthorize\|@Secured\|@RolesAllowed\|@RequiresPermissions" --include="*.java" | sort) | head -20
```

```bash
# === Shiro 链与绕过 ===

grep -rn "filterChainDefinitionMap\|antMatcher\|setFilterChain" --include="*.java" -A 10 | head -40

grep -rn "anon\b\|authc\b\|perms\[" --include="*.java" --include="*.ini" | head -20

# RememberMe（反序列化入口）

grep -rn "setRememberMe\|rememberMe" --include="*.java" --include="*.xml" --include="*.ini" | head -10
```

```bash
# === 越权：资源归属校验 ===

# findById(id)（无 userId 约束，水平越权候选）

grep -rnE "findById\(\s*[a-zA-Z]+\s*\)\|getById\(\s*[a-zA-Z]+\s*\)\|selectById\(\s*[a-zA-Z]+\s*\)" --include="*.java" | head -20

# findById(userId, id)（带归属，安全形态）

grep -rnE "findById\(\s*\w+\s*,\s*\w+" --include="*.java" | wc -l
```

```bash
# === 会话管理 ===

grep -rn "session\.setAttribute\|session\.getId\|invalidate()" --include="*.java" | head -10

grep -rn "sessionId\|JSESSIONID" --include="*.java" --include="*.xml" | head -10
```

```bash
# === JWT ===

grep -rn "Jwts\.parser\|SignatureAlgorithm\|setSignedKey\|jwt\.decode\|jwt\.sign" --include="*.java" | head -10

grep -rn "none.*algorithm\|algorithm.*none\|alg.*NONE" --include="*.java" | head -5

# 弱密钥候选（短字符串签名密钥）

grep -rn "setSigningKey\|SECRET" --include="*.java" --include="*.yml" | grep -vE "env|getenv|vault" | head -10
```

## **3.8 Java 框架安全速查表**

| **框架**        | **关键安全特性**            | **常见漏洞**             |
| --------------- | --------------------------- | ------------------------ |
| Spring Security | Filter 链、认证管理器       | 鉴权绕过、白名单配置错误 |
| Shiro           | 过滤器链、Remember Me       | 反序列化、鉴权绕过       |
| MyBatis         | #{} 参数化 vs ${} 拼接      | SQL 注入                 |
| Fastjson        | autoType 黑名单/白名单      | 反序列化 RCE             |
| Jackson         | @JsonTypeInfo 多态          | 反序列化                 |
| Log4j           | Message Lookup Substitution | JNDI 注入（Log4Shell）   |
| Struts2         | OGNL 表达式                 | RCE（S2-045 等）         |

### **Log4Shell 专项检索（10 秒判定）**

```bash
# 依赖命中

grep -rn "log4j-core\|log4j-api" pom.xml -A 2 | grep -E "artifactId|version"

# 2.0-2.14.1 = Log4Shell；2.15.0 = CVE-2021-45046；2.0-2.16 = DoS

# 触点确认（日志参数是否带用户输入）

grep -rnE "log(ger)?\.(info|warn|error|debug)\(\s*[^)]*req|log.*\$\{|log.*format.*user" --include="*.java" | head -10

# JNDI 触发面

grep -rn "lookups\|JndiLookup\|\${jndi" --include="*.java" --include="*.properties" | head -10

# 缓解配置

grep -rn "log4j2\.formatMsgNoLookups\|noLookups" --include="*.java" --include="*.properties" --include="*.yml" | head -5
```

# **第四部分 PHP 专项审计**

## **4.1 PHP 高危漏洞总清单**

| **#** | **漏洞类型**  | **Sink 关键词**                                              |
| ----- | ------------- | ------------------------------------------------------------ |
| 1     | SQL 注入      | mysqli_query / PDO::query / PDO::exec / DB::raw / whereRaw   |
| 2     | 命令注入      | exec / system / passthru / shell_exec / proc_open / popen / 反引号 |
| 3     | 文件包含/穿越 | include / require / file_get_contents / readfile / show_source |
| 4     | 反序列化      | unserialize / __wakeup / __destruct / phar://                |
| 5     | XSS           | echo / print 直接输出 / {$var\|raw}                          |
| 6     | SSRF          | curl_exec / file_get_contents(远程) / fsockopen              |
| 7     | 代码执行      | eval / assert / preg_replace(/e) / create_function / call_user_func |
| 8     | XXE           | DOMDocument / simplexml_load_string                          |

## **4.2 PHP 快速排除模式**

| **Grep 模式**                     | **攻击面** | **0 hits → SKIP** |
| --------------------------------- | ---------- | ----------------- |
| unserialize\|__wakeup\|__destruct | 反序列化   | 跳过反序列化      |
| eval\|assert\|create_function     | 代码执行   | 跳过动态执行      |
| exec\|system\|passthru\|proc_open | 命令注入   | 跳过命令注入      |
| include.*\$\|require.*\$          | 文件包含   | 跳过文件包含      |
| curl_exec\|fsockopen              | SSRF       | 跳过 SSRF         |

## **4.3 PHP 全链路命令集**

```bash
# === 项目画像 ===

find . -name "composer.json" -exec grep -l "require" {} \; | head -3

ls -la; find . -maxdepth 2 -type d | head -20

find . -name "*.php" | wc -l

# 入口定位

find . -name "index.php" -o -name "route*.php" -o -name "bootstrap*" | head -10
```

```bash
# === SQL 注入 ===

# 拼接 SQL（变量直接进查询串）

grep -rnE "(mysqli_query|->query|->exec|pg_query)\s*\(.*[^)]*\." --include="*.php" | grep -vE "prepare|bindParam|\?" | head -30

# WHERE/ORDER BY 拼接

grep -rnE "\" *(where|WHERE|order by|ORDER BY|like|LIKE)[^\"]*\" *\. *\$" --include="*.php" | head -30

# ORM raw

grep -rn "DB::raw\|whereRaw\|selectRaw\|orderByRaw\|havingRaw" --include="*.php" | head -20

# 防护核查

grep -rn "prepare(\|bindParam\|bindValue\|->execute" --include="*.php" | wc -l

grep -rn "mysqli_real_escape_string\|addslashes" --include="*.php" | wc -l

# $_GET/$_POST 直接进查询（最高危形态）

grep -rnE "(query|exec)\(.*\$_(GET|POST|REQUEST)" --include="*.php" | head -10
```

```bash
# === 命令注入 ===

grep -rnE "\b(exec|system|passthru|shell_exec|popen|proc_open)\s*\(" --include="*.php" | head -30

# 用户输入直接进命令

grep -rnE "(exec|system|passthru|shell_exec)\s*\(.*\$_(GET|POST|REQUEST)" --include="*.php" | head -10

# 拼接形态

grep -rnE "\b(exec|system|passthru|shell_exec)\s*\([^)]*\. *\$" --include="*.php" | head -20

# 反引号执行

grep -rnE '`.*\$' --include="*.php" | head -10

# escapeshellarg 防护核查

grep -rn "escapeshellarg\|escapeshellcmd" --include="*.php" | wc -l
```

```bash
# === 文件包含/读取 ===

grep -rnE "(include|require|include_once|require_once)\s*\(?\s*\$" --include="*.php" | head -20

grep -rnE "(file_get_contents|fopen|readfile|show_source|highlight_file)\s*\(.*\$_(GET|POST|REQUEST)" --include="*.php" | head -20

grep -rnE "(file_get_contents|readfile)\s*\(.*\. *\$" --include="*.php" | head -20

# allow_url_include 配置（决定远程包含可行性）

grep -rn "allow_url_include\|allow_url_fopen" --include="*.ini" --include="*.php" | head -5
```

```bash
# === 反序列化 ===

grep -rn "unserialize\s*(" --include="*.php" | head -20

# 魔术方法（POP 链起点）

grep -rn "function __destruct\|function __wakeup\|function __toString\|function __call\|function __get" --include="*.php" | head -20

# phar 反序列化

grep -rn "phar://" --include="*.php" | head -10

# 用户输入直接 unserialize（最高危）

grep -rnE "unserialize\s*\(.*\$_(GET|POST|REQUEST|COOKIE)" --include="*.php" | head -10
```

```bash
# === 代码执行 ===

grep -rnE "\beval\s*\(\s*\$" --include="*.php" | head -10

grep -rnE "\bassert\s*\(\s*\$" --include="*.php" | head -10

grep -rn "preg_replace.*\/[a-zA-Z]*e[a-zA-Z]*'" --include="*.php" | head -10

grep -rn "create_function\|call_user_func" --include="*.php" | head -20

# 动态变量调用

grep -rnE "\$\{" --include="*.php" | head -10  # 可变变量
```

```bash
# === XSS / SSRF ===

grep -rnE "(echo|print)\s*\$_(GET|POST|REQUEST)" --include="*.php" | head -20

grep -rnE "echo.*\|raw" --include="*.php" --include="*.html" | head -10

grep -rn "curl_setopt.*CURLOPT_URL\|curl_init\(" --include="*.php" | grep -iE "user|input|request" | head -10

grep -rnE "file_get_contents\s*\(\s*\$_(GET|POST)" --include="*.php" | head -10
```

```bash
# === 弱类型/杂项 ===

grep -rn "== \$" --include="*.php" | grep -v "===" | head -20   # 松散比较

grep -rn "md5(\|sha1(" --include="*.php" | grep -iE "password|pwd" | head -10  # 弱哈希存密码

grep -rnE "\$.*= *file_put_contents" --include="*.php" | head -10
```

## **4.4 PHP 框架安全速查**

| **框架**    | **关键安全特性**      | **常见漏洞**                        |
| ----------- | --------------------- | ----------------------------------- |
| Laravel     | Eloquent ORM 参数绑定 | raw 查询注入、Mass Assignment       |
| ThinkPHP    | 路由过滤              | 路由绕过、SQL 注入（历史 RCE 多发） |
| Symfony     | Twig 模板             | SSTI                                |
| WordPress   | nonce 机制            | SQL 注入、XSS、CSRF                 |
| Yii         | ActiveRecord          | SQL 注入                            |
| CodeIgniter | 输入过滤类            | XSS、SQL 注入                       |

### **ThinkPHP 专项（国内高频）**

```bash
# 版本识别（5.x 系列多个 RCE）

grep -rn "THINK_VERSION\|think_version" thinkphp/base.php thinkphp/library/think/App.php 2>/dev/null | head -3

find . -name "App.php" -path "*think*" -exec grep -m1 "VERSION" {} \; 2>/dev/null

# invokeFunction 调用（5.1.x RCE 触发面）

grep -rn "invokeFunction\|ReflectionMethod" --include="*.php" | head -10

# 控制器名未过滤（5.0.x RCE）

grep -rn "exec.*controller\|controller.*exec" --include="*.php" | head -5
```

# **第五部分 Python 专项审计**

## **5.1 Python 高危漏洞总清单**

| **#** | **漏洞类型** | **Sink 关键词**                                              |
| ----- | ------------ | ------------------------------------------------------------ |
| 1     | 命令注入     | os.system / subprocess.* / os.popen / eval / exec            |
| 2     | 反序列化     | pickle.loads / yaml.load（非 safe_load）/ marshal.loads / jsonpickle.decode |
| 3     | SSTI         | render_template_string / Template(（string 拼接）            |
| 4     | SQL 注入     | cursor.execute（拼接）/ Django raw() / % 格式化              |
| 5     | SSRF         | requests.get/post / urlopen / httpx / aiohttp                |
| 6     | 文件操作     | open()（用户路径）/ tarfile.extractall / zipfile.extractall（Zip Slip） |

## **5.2 Python 快速排除模式**

| **Grep 模式**                      | **攻击面** | **0 hits → SKIP** |
| ---------------------------------- | ---------- | ----------------- |
| pickle\|yaml\.load\|marshal        | 反序列化   | 跳过反序列化      |
| eval\|exec\|compile\|__import__    | 代码执行   | 跳过动态执行      |
| render_template_string\|Template\( | SSTI       | 跳过模板注入      |
| subprocess\|os\.system\|os\.popen  | 命令注入   | 跳过命令注入      |
| requests\.get\|urllib\.request     | SSRF       | 跳过 SSRF         |

## **5.3 Python 全链路命令集**

```bash
# === 项目画像 ===

cat requirements.txt | head -30

find . -name "manage.py" | head -3      # Django

find . -name "app.py" -o -name "main.py" | head -5

find . -name "settings*.py" | head -5

# 入口枚举

grep -rn "@app\.route\|@blueprint\.route\|@api_view\|@router\." --include="*.py" | wc -l

grep -rn "@app\.route" --include="*.py" | awk -F: '{print $1}' | sort -u | head -10
```

```bash
# === 命令注入 ===

grep -rnE "(os\.system|os\.popen|subprocess\.(run|call|check_output|Popen))\s*\(.*(%s|\+|\.format|f\").*" --include="*.py" | head -20

# shell=True（走 shell 解释，高危标志）

grep -rn "shell\s*=\s*True" --include="*.py" | head -10

# 用户输入直接进命令

grep -rnE "(os\.system|subprocess\.(run|Popen|call)).*request" --include="*.py" | head -10
```

```bash
# === 反序列化 ===

grep -rn "pickle\.loads\|pickle\.load\b\|cPickle" --include="*.py" | head -10

grep -rn "yaml\.load\b" --include="*.py" | grep -v "safe_load" | head -10   # 非 safe_load 全是高危

grep -rn "marshal\.loads\|jsonpickle\.decode\|shelve\.open" --include="*.py" | head -10
```

```bash
# === SSTI ===

grep -rn "render_template_string\|Template(.*%" --include="*.py" | head -10

grep -rn "render_template_string(request\|render_template_string(.*format" --include="*.py" | head -5

# Jinja2 从字符串构建模板

grep -rn "from_string\|jinja2\.Template\|Environment(.*auto" --include="*.py" | head -10
```

```bash
# === SQL 注入 ===

grep -rn "cursor\.execute" --include="*.py" | grep -E "\+|%s|\bformat\(|f\"|f'" | head -20

grep -rn "\.raw(\|raw_sql\|text(" --include="*.py" | head -10

# 参数化防护核查

grep -rn "execute(.*%s\|execute(.*\?" --include="*.py" | wc -l

grep -rn "cursor\.execute" --include="*.py" | grep -vE "%|\+|format" | wc -l  # 安全调用占比
```

```bash
# === SSRF ===

grep -rnE "(requests\.(get|post|put|delete)|urlopen|urllib\.request\.urlopen|httpx\.(get|post))\s*\(.*(request|args|param|input)" --include="*.py" | head -20

grep -rn "request\.args\.get\|request\.form\.get\|request\.json\.get" --include="*.py" | head -20
```

```bash
# === 文件操作 / Zip Slip ===

grep -rn "tarfile\.open\|extractall\|zipfile\.ZipFile" --include="*.py" | head -10

grep -rn "open(.*request\|send_file(.*request\|send_from_directory" --include="*.py" | head -10

# 防护核查

grep -rn "os\.path\.abspath\|\.resolve()\|startswith" --include="*.py" | head -20
```

```bash
# === 配置泄露 ===

grep -rn "DEBUG\s*=\s*True" --include="*.py" --include="*.env" | head -5

grep -rn "SECRET_KEY\s*=\s*['\"]" --include="*.py" | head -5   # 硬编码密钥

grep -rn "ALLOWED_HOSTS" --include="*.py" -A 1 | head -6
```

```bash
# === 弱加密 ===

grep -rn "hashlib\.md5\|hashlib\.sha1" --include="*.py" | grep -iE "password|pwd|token" | head -10

grep -rn "random\.random\|random\.randint" --include="*.py" | grep -iE "token|key|password|secret" | head -5
```

## **5.4 Python 框架安全速查**

| **框架** | **关键安全特性**        | **常见漏洞**                       |
| -------- | ----------------------- | ---------------------------------- |
| Django   | ORM 参数化、CSRF 中间件 | raw() 注入、DEBUG=True 泄露        |
| Flask    | Jinja2 自动转义         | SSTI、DEBUG RCE、Secret Key 硬编码 |
| FastAPI  | Pydantic 验证           | SQL 注入、SSRF                     |
| Tornado  | 模板自动转义            | SSTI                               |

# **第六部分 Node.js 专项审计**

## **6.1 Node.js 高危漏洞总清单**

| **#** | **漏洞类型** | **Sink 关键词**                                              |
| ----- | ------------ | ------------------------------------------------------------ |
| 1     | SQL 注入     | connection.query / db.raw（Knex）/ sequelize.query / 模板字符串拼接 |
| 2     | 命令注入     | child_process.exec / execSync（危险）；spawn / execFile（较安全） |
| 3     | XSS          | res.send(userInput) / innerHTML / 模板 =<% / !!=             |
| 4     | SSTI         | EJS <%= %> / Pug !{} / Handlebars {{{ }}} / {{ expr\| safe }} |
| 5     | SSRF         | axios.get / fetch / http.get / got                           |
| 6     | NoSQL 注入   | {$where: userInput} / {$gt: ""}                              |

## **6.2 Node.js 全链路命令集**

```bash
# === 项目画像 ===

cat package.json | grep -E "\"(express|koa|fastify|next|egg|nest|ejs|pug|handlebars|mysql|pg|mongodb|sequelize|knex|mongoose)"

find . -name "*.js" -not -path "*/node_modules/*" | wc -l

find . -name "*.vue" -not -path "*/node_modules/*" | wc -l

ls node_modules 2>/dev/null | wc -l
```

```bash
# === 路由入口 ===

grep -rnE "(app|router)\.(get|post|put|delete|patch)\(" --include="*.js" --include="*.ts" | wc -l

grep -rnE "app\.(get|post)\(" --include="*.js" | awk -F: '{print $1}' | sort -u | head -10
```

```bash
# === 命令注入 ===

grep -rnE "child_process|require\('child_process'\)" --include="*.js" -l | head -5

grep -rnE "\.(exec|execSync)\s*\(" --include="*.js" --include="*.ts" | head -20

# exec 拼接用户输入（高危形态）

grep -rnE "\.(exec|execSync)\s*\([^)]*(req\.|query|body|params)" --include="*.js" | head -10

grep -rnE "exec\s*\(\s*[\`'\"][^\`'\"]*\$\{" --include="*.js" | head -10

# spawn 参数数组（相对安全，确认无注入）

grep -rnE "\.spawn\s*\(" --include="*.js" | head -10
```

```bash
# === SQL 注入 ===

# 模板字符串拼 SQL（一眼高危）

grep -rnE "(SELECT|INSERT|UPDATE|DELETE)[^\`]*\$\{(req|query|body|params)" --include="*.js" --include="*.ts" | head -10

grep -rnE "\.query\s*\(\s*[\`'\"][^\`'\"]*\$\{" --include="*.js" | head -20

# Knex / Sequelize raw

grep -rnE "\.whereRaw\(|\.orderByRaw\(|\.havingRaw\(|knex\.raw\(" --include="*.js" --include="*.ts" | head -20

# 防护核查（参数化）

grep -rnE "\.query\s*\(\s*[\`'\"][^\`'\"]*\?" --include="*.js" | wc -l

grep -rn "mysql\.format\|escape(" --include="*.js" | head -10
```

```bash
# === NoSQL 注入 ===

grep -rnE "(find|findOne|update|aggregate)\s*\(\s*\{\s*\$" --include="*.js" | head -20

grep -rn "\$where\|\$gt\|\$ne\|\$regex\|\$nin" --include="*.js" --include="*.ts" | grep -iE "req|body|query|params" | head -10

# 请求体直接进查询（最高危）

grep -rnE "(find|findOne)\(\s*req\.(body|query|params)" --include="*.js" | head -10

# mongo-sanitize 等防护

grep -rn "mongo-sanitize\|express-mongo-sanitize\|sanitize" --include="*.js" -l | head -5
```

```bash
# === XSS / 原型污染 ===

grep -rnE "res\.send\s*\(\s*req\.|res\.send\s*\(\s*\$\{" --include="*.js" | head -10

grep -rn "innerHTML\s*=\s*req\|\.html(req\." --include="*.js" | head -5

# 原型污染（merge/extend 递归）

grep -rnE "(merge|extend|defaultsDeep|\.set)\s*\(.*req\.(body|query)" --include="*.js" | head -10

grep -rn "__proto__\|constructor\[" --include="*.js" | head -10
```

```bash
# === SSRF ===

grep -rnE "(axios|fetch|got|http\.get|https\.get)\s*\(\s*(req\.|\$\{)" --include="*.js" --include="*.ts" | head -20
```

```bash
# === JWT ===

grep -rn "jsonwebtoken\|jwt\.sign\|jwt\.verify" --include="*.js" -l | head -5

grep -rn "algorithms.*none\|algorithm.*'none'" --include="*.js" | head -5

grep -rnE "secret\s*[:=]\s*['\"]" --include="*.js" --include="*.env" | head -5
```

```bash
# === 模板引擎危险输出 ===

grep -rn "ejs\.render\|renderFile" --include="*.js" | grep -E "req\.|user" | head -10

grep -rnE "\| *safe\|!!=|!{" --include="*.ejs" --include="*.pug" --include="*.hbs" --include="*.njk" | head -20
```

# **第七部分 Go 专项审计**

## **7.1 Go 高危漏洞总清单**

| **#** | **漏洞类型** | **Sink 关键词**                                |
| ----- | ------------ | ---------------------------------------------- |
| 1     | SQL 注入     | db.Query/Exec（拼接）、gorm.Raw / gorm.Where   |
| 2     | 命令注入     | exec.Command（/bin/sh -c + 用户输入高危）      |
| 3     | 路径穿越     | os.ReadFile / http.ServeFile / http.FileServer |
| 4     | SSRF         | http.Get/Post / http.NewRequest + client.Do    |

## **7.2 Go 全链路命令集**

```bash
# === 项目画像 ===

cat go.mod | head -30

grep -E "gin-gonic|echo|beego|gorm|database/sql" go.mod

find . -name "*.go" | wc -l
```

```bash
# === 路由入口 ===

grep -rnE "\.(GET|POST|PUT|DELETE|PATCH)\s*\(\s*\"" --include="*.go" | wc -l

grep -rnE "http\.HandleFunc\(" --include="*.go" | wc -l

grep -rnE "\.Group\(" --include="*.go" | head -10
```

```bash
# === SQL 注入 ===

grep -rnE "(Query|QueryRow|Exec)\s*\(.*\+" --include="*.go" | head -20

grep -rnE "(Query|QueryRow|Exec)\s*\(.*fmt\.Sprintf" --include="*.go" | head -20

grep -rnE "gorm.*Raw\s*\(.*Sprintf\|gorm.*Where\(.*\+" --include="*.go" | head -10

# 防护核查（? 占位符）

grep -rnE "(Query|QueryRow|Exec)\s*\(\s*\"[^\"]*\?" --include="*.go" | wc -l
```

```bash
# === 命令注入 ===

grep -rn "exec\.Command" --include="*.go" | head -20

grep -rnE "exec\.Command\(\s*\"(/bin/|bin/)?(sh|bash|cmd)" --include="*.go" | head -10   # shell 形态

grep -rnE "exec\.Command\(\s*\"[^\"]+\",\s*\"-c\"" --include="*.go" | head -10

# 用户输入进 sh -c

grep -rnE "exec\.Command\(\s*\"(sh|bash)\",\s*\"-c\",\s*(c\.|r\.|.*Param|.*Query)" --include="*.go" | head -10
```

```bash
# === 路径穿越 ===

grep -rnE "os\.(Open|ReadFile|WriteFile|Create)\s*\(.*(r\.|c\.|Query|FormValue|Param)" --include="*.go" | head -20

grep -rn "http\.ServeFile\|http\.FileServer\|http\.Dir(" --include="*.go" | head -10

# 防护核查

grep -rn "filepath\.Clean\|filepath\.Base\|filepath\.Join" --include="*.go" | head -20
```

```bash
# === SSRF ===

grep -rnE "http\.(Get|Post|Head)\s*\(\s*(r\.|c\.|.*Query|.*Param|.*FormValue)" --include="*.go" | head -20

grep -rn "http\.NewRequest\|client\.Do" --include="*.go" | grep -iE "query|param|form|user" | head -10
```

```bash
# === 危险初始化（init 中 exec/dl） ===

grep -rn "func init()" --include="*.go" -A 3 | grep -E "exec\.|os\.|http\." | head -10
```

```bash
# === CORS / 中间件配置 ===

grep -rn "AllowOrigins\|AllowAllOrigins\|cors\." --include="*.go" | head -10

grep -rn "SetCookie\|SameSite" --include="*.go" | head -10
```

# **第八部分 .NET / ASP.NET 专项审计**

## **8.1 .NET 高危漏洞总清单**

| **#** | **漏洞类型** | **Sink 关键词**                                              |
| ----- | ------------ | ------------------------------------------------------------ |
| 1     | SQL 注入     | SqlCommand（拼接）/ FromSqlRaw（危险）vs FromSqlInterpolated（安全） |
| 2     | 反序列化     | BinaryFormatter.Deserialize（高危）/ JsonConvert（TypeNameHandling.All 危险） |
| 3     | 命令执行     | Process.Start / ProcessStartInfo                             |
| 4     | 路径穿越     | File.Open/ReadAllText / Path.Combine（用户输入拼接）         |
| 5     | XXE          | XmlReader / XmlDocument.Load / XDocument.Load                |
| 6     | XSS          | @Html.Raw()                                                  |
| 7     | SSRF         | HttpClient / WebClient / HttpWebRequest                      |

## **8.2 .NET 全链路命令集**

```bash
# === 项目画像 ===

find . -name "*.csproj" -o -name "*.sln" | head -10

grep -E "Microsoft.AspNetCore|EntityFramework|Newtonsoft" *.csproj

find . -name "*.cs" | wc -l
```

```bash
# === 路由入口 ===

grep -rnE "\[(HttpGet|HttpPost|HttpPut|HttpDelete|Route)" --include="*.cs" | wc -l

grep -rnE "\[Route\(" --include="*.cs" | awk -F: '{print $1}' | sort -u | head -10
```

```bash
# === SQL 注入 ===

grep -rnE "new SqlCommand\s*\(\s*\"[^\"]*(\+|{0})" --include="*.cs" | head -20

grep -rn "FromSqlRaw\|ExecuteSqlRaw\|SqlQueryRaw" --include="*.cs" | head -10

grep -rnE "CommandText\s*\+=|CommandText\s*=\s*.*\+" --include="*.cs" | head -10

# string.Format 拼 SQL

grep -rnE "string\.Format\s*\(\s*\"[^\"]*(SELECT|INSERT|UPDATE|DELETE)" --include="*.cs" | head -10

# 防护核查（参数化）

grep -rn "FromSqlInterpolated\|AddWithValue\|SqlParameter" --include="*.cs" | wc -l
```

```bash
# === 反序列化 ===

grep -rn "BinaryFormatter\|new BinaryFormatter" --include="*.cs" | head -10

grep -rn "TypeNameHandling\|JavaScriptSerializer\|ObjectStateFormatter\|LosFormatter" --include="*.cs" | head -10

grep -rnE "JsonConvert\.DeserializeObject\s*\(\s*(Request|request|input)" --include="*.cs" | head -10
```

```bash
# === XXE ===

grep -rn "XmlDocument\|XDocument\.Load\|XmlReader\.Create\|XmlTextReader" --include="*.cs" | head -20

# 防护核查

grep -rn "DtdProcessing\|XmlResolver\s*=\s*null\|ProhibitDtd" --include="*.cs" | head -10
```

```bash
# === XSS / 危险输出 ===

grep -rn "Html\.Raw" --include="*.cshtml" | head -20

grep -rnE "Response\.Write\s*\(\s*(Request|Model)" --include="*.cs" --include="*.aspx" | head -10
```

```bash
# === 认证覆盖 ===

grep -rnE "\[Authorize\]" --include="*.cs" | wc -l

grep -rnE "\[AllowAnonymous\]" --include="*.cs" | wc -l

# 控制器无 Authorize 的（越权候选）

comm -23 <(grep -rln "Controller\b" --include="*.cs" | sort) \

     <(grep -rln "\[Authorize\]" --include="*.cs" | sort) | head -10
```

```bash
# === ViewState / MachineKey ===

grep -rn "machineKey\|viewStateEncryptionMode\|enableViewStateMac" --include="*.config" | head -10

find . -name "Web.config" | head -5

grep -rn "pages.*validateRequest.*false\|enableEventValidation.*false" --include="*.config" | head -5
```

```bash
# === SSRF ===

grep -rnE "new WebClient\|HttpWebRequest\.Create\|HttpClient\.Get" --include="*.cs" | grep -iE "request|query|user" | head -10
```

## **8.3 ASP.NET Core 安全速查**

| **特性**                           | **说明**     | **风险**              |
| ---------------------------------- | ------------ | --------------------- |
| [Authorize]                        | 要求认证     | 遗漏标注 → 未授权访问 |
| [AllowAnonymous]                   | 允许匿名     | 滥用 → 绕过认证       |
| Html.Raw()                         | 原样输出     | XSS                   |
| FromSqlRaw                         | Raw SQL      | SQL 注入              |
| FromSqlInterpolated                | 参数化 SQL   | 安全                  |
| BinaryFormatter                    | 二进制序列化 | 反序列化 RCE          |
| JsonConvert + TypeNameHandling.All | 类型多态     | 反序列化              |

# **第九部分 C/C++ 专项审计**

## **9.1 C/C++ 漏洞模式分类**

### **缓冲区溢出**

| **模式**                   | **说明**                      |
| -------------------------- | ----------------------------- |
| gets()                     | 无边界检查，必溢出            |
| strcpy/stpcpy/strcat       | 无长度限制                    |
| sprintf/vsprintf           | 无长度限制                    |
| scanf 家族                 | %s 无宽度限制                 |
| strncat/strncpy 尺寸参数错 | 传源长度而非目标大小          |
| sizeof 用在指针上          | sizeof(ptr) 而非 sizeof(*ptr) |
| strncpy 后未 NUL 终止      | 显式补 \0                     |
| off-by-one                 | 循环边界 <=                   |

### **整数溢出**

| **模式**          | **说明**           |
| ----------------- | ------------------ |
| 整数回绕          | a + b < a 判断缺失 |
| strlen 返回值截断 | cast 成 short      |
| 符号/无符号转换   | -1 变成 0xFFFFFFFF |
| 无符号负值判断    | if (u < 0) 永假    |

### **内存管理**

| **模式**            | **说明**            |
| ------------------- | ------------------- |
| UAF（释放后使用）   | free 后继续访问     |
| double free         | 二次释放            |
| 非堆内存 free       | free 栈/全局变量    |
| malloc 返回值未检查 | 空指针解引用        |
| 返回栈地址          | return 局部变量地址 |
| new[]/delete 不匹配 | new[] 配 delete     |

## **9.2 C/C++ 全链路命令集**

```bash
# === 危险函数全家桶（一把梭） ===

grep -rnE "\b(gets|strcpy|stpcpy|strcat|sprintf|vsprintf)\s*\(" --include="*.c" --include="*.cpp" | wc -l

grep -rnE "\b(gets|strcpy|strcat|sprintf)\s*\(" --include="*.c" --include="*.cpp" | head -30

# scanf 无宽度限制

grep -rnE "scanf\s*\(\s*\"[^\"]*%s" --include="*.c" | head -10

grep -rnE "(fscanf|sscanf|vscanf)\s*\(\s*\"[^\"]*%s" --include="*.c" | head -10

# 安全版本核查（有 _s / strncpy 带宽度才算有防护）

grep -rn "gets_s\|strcpy_s\|strcat_s\|sprintf_s\|scanf_s" --include="*.c" --include="*.cpp" | wc -l
```

```bash
# === 格式化字符串（%n 任意写） ===

grep -rnE "(printf|fprintf|sprintf|syslog|err)\s*\(\s*[a-zA-Z_][a-zA-Z0-9_.]*\s*[,)]" --include="*.c" --include="*.cpp" | grep -vE "\"|'%s'" | head -20

# 用户输入直接作格式串（最高危）

grep -rnE "printf\s*\(\s*(argv|buf|msg|input|user)" --include="*.c" | head -10
```

```bash
# === 整数溢出模式 ===

grep -rnE "\(short\)\s*strlen|\(int\)\s*sizeof" --include="*.c" --include="*.cpp" | head -10

grep -rnE "if\s*\(.*\bsizeof\s*\(" --include="*.c" | head -10  # sizeof(ptr) 混淆人工复核

# malloc 大小与运算

grep -rnE "malloc\s*\(\s*[a-zA-Z_][a-zA-Z0-9_ ]*[+\-*]" --include="*.c" --include="*.cpp" | head -10
```

```bash
# === 内存管理 ===

grep -rnE "\bfree\s*\(\s*[a-zA-Z_]" --include="*.c" --include="*.cpp" | wc -l

# free 后使用（粗定位，人工看上下文）

grep -rn "free(" --include="*.c" --include="*.cpp" -A 3 | grep -vE "free|return|^\-\-|else|{" | grep -E "\->|\[|malloc" | head -20

# malloc 返回值未检查

grep -rnE "=\s*malloc\s*\(" --include="*.c" --include="*.cpp" -A 2 | grep -vE "if|NULL|null" | head -10

# 返回栈地址

grep -rnE "return\s+&[a-zA-Z_][a-zA-Z0-9_]*\s*;" --include="*.c" --include="*.cpp" | grep -vE "static|global" | head -10
```

```bash
# === 特权与竞态 ===

grep -rn "setuid\|setgid\|seteuid\|setegid" --include="*.c" --include="*.cpp" | head -10

grep -rnE "access\s*\(.*open\s*\(" --include="*.c" | head -5   # TOCTOU

grep -rn "mktemp\|tmpnam\|tempnam" --include="*.c" --include="*.cpp" | head -5

grep -rnE "\bsignal\s*\(" --include="*.c" | head -5
```

```bash
# === 编译防护核查（看构建配置） ===

cat Makefile 2>/dev/null | grep -E "fstack-protector|FORTIFY|PIE|pie|RELRO|noexecstack"

find . -name "CMakeLists.txt" -exec grep -l "STACK_PROTECT\|fortify" {} \;

readelf -l $(find . -name "*.so" -o -type f -perm -u+x | head -1) 2>/dev/null | grep -E "GNU_STACK|GNU_RELRO"
```

# **第十部分 组件 CVE 速查（国内高频）**

> 用于 pom.xml / build.gradle / package.json / composer.json 的版本比对。命中即核查补丁版本。

## **10.1 Log4j**

| **CVE**                    | **影响版本**          | **说明**                            | **建议**     |
| -------------------------- | --------------------- | ----------------------------------- | ------------ |
| CVE-2021-44228 (Log4Shell) | log4j-core 2.0-2.14.1 | JNDI 注入 RCE                       | 升级 2.17.1+ |
| CVE-2021-45046             | log4j-core 2.15.0     | RCE                                 | 升级 2.17.1+ |
| CVE-2021-45105             | log4j-core 2.0-2.16.0 | DoS                                 | 升级 2.17.1+ |
| CVE-2019-17571             | log4j 1.2.x           | SocketServer 反序列化               | 迁移 2.17.1+ |
| CVE-2022-23302/23305/23307 | log4j 1.x             | JMSSink JNDI / JDBC SQLi / Chainsaw | 迁移 2.17.1+ |

## **10.2 Fastjson**

| **CVE**               | **影响版本** | **说明**        | **建议**             |
| --------------------- | ------------ | --------------- | -------------------- |
| CVE-2022-25845        | ≤1.2.80      | 反序列化 RCE    | 1.2.83+ 或 Fastjson2 |
| CVE-2020-8840 / 14061 | ≤1.2.68/67   | autoType 绕过   | 同上                 |
| CVE-2019-14439        | ≤1.2.58      | 反序列化        | 同上                 |
| CVE-2017-18349        | ≤1.2.47      | 无限制 autoType | 同上                 |

## **10.3 Spring**

| **CVE**                       | **影响版本**                             | **说明**                 | **建议**          |
| ----------------------------- | ---------------------------------------- | ------------------------ | ----------------- |
| CVE-2022-22965 (Spring4Shell) | spring-beans 5.3.0-5.3.17 / 5.2.0-5.2.19 | RCE                      | 5.3.18+ / 5.2.20+ |
| CVE-2016-1000027              | spring-web 4.x-5.0.5                     | HttpInvoker 反序列化 RCE | 5.0.6+            |

## **10.4 Struts2**

| **CVE/编号**               | **影响版本**                | **说明**                   |
| -------------------------- | --------------------------- | -------------------------- |
| S2-061 (CVE-2020-17530)    | ≤2.5.25                     | OGNL 双重求值 RCE          |
| S2-057 (CVE-2018-11776)    | 2.3.0-2.3.34 / 2.5.0-2.5.16 | 命名空间 OGNL RCE          |
| S2-045/046 (CVE-2017-5638) | 2.3.5-2.3.31 / 2.5.0-2.5.10 | Jakarta multipart RCE      |
| S2-052 (CVE-2017-9805)     | 2.5.0-2.5.12                | REST 插件 XStream 反序列化 |
| S2-048 (CVE-2017-9791)     | 2.3.x / 2.5.0-2.5.12        | Struts1 插件 RCE           |
| S2-032 (CVE-2016-3081)     | 2.3.20-2.3.28               | 动态方法调用 RCE           |
| S2-016 (CVE-2013-2251)     | 2.0.0-2.3.15                | redirect/OGNL RCE          |
| S2-001 (CVE-2007-4556)     | 2.0.0-2.0.8                 | 首个 OGNL RCE              |

## **10.5 Shiro**

| **CVE**                   | **影响版本** | **说明**                 | **建议** |
| ------------------------- | ------------ | ------------------------ | -------- |
| CVE-2016-4437 (SHIRO-550) | ≤1.2.4       | RememberMe 反序列化      | 1.7.1+   |
| CVE-2020-13933            | ≤1.5.3       | 认证绕过                 | 1.7.1+   |
| CVE-2020-11989            | ≤1.5.2       | 认证绕过                 | 1.7.1+   |
| CVE-2020-17510            | ≤1.6.0       | 认证绕过                 | 1.7.1+   |
| CVE-2020-17523            | ≤1.7.0       | 认证绕过（路径处理差异） | 1.7.1+   |
| CVE-2021-41303            | 1.8.0 及以下 | 认证绕过                 | 升级     |

## **10.6 Jackson / Commons**

| **CVE**        | **影响版本**                  | **说明**                                      |
| -------------- | ----------------------------- | --------------------------------------------- |
| CVE-2020-36518 | jackson-databind ≤2.12.6.1    | 深层嵌套 DoS                                  |
| CVE-2019-12384 | jackson-databind ≤2.9.9.1     | 反序列化                                      |
| —              | commons-collections 3.0-3.2.1 | InvokerTransformer Gadget（升级 3.2.2+/4.1+） |
| CVE-2019-10086 | commons-beanutils ≤1.9.3      | 反序列化（升级 1.9.4+）                       |
| CVE-2023-24998 | commons-fileupload ≤1.4       | DoS（升级 1.5+）                              |

## **10.7 组件扫描命令集**

```bash
# === Java：pom.xml 依赖全提取 ===

find . -name "pom.xml" -exec grep -H "artifactId\|version" {} \; | paste - - | head -40

# 直接命中高危组件

grep -rnE "(log4j-core|log4j|fastjson|struts2-core|shiro-core|shiro-web|jackson-databind|commons-collections|commons-beanutils|commons-fileupload|spring-web|spring-beans|xstream)" --include="pom.xml" -A 2 | grep -E "artifactId|version" | head -40

# 传递依赖（tree 模式）

mvn dependency:tree 2>/dev/null | grep -iE "log4j|fastjson|shiro|commons-collections" | head -20

gradle dependencies 2>/dev/null | grep -iE "log4j|fastjson|shiro|commons" | head -20
```

```bash
# === 版本区间判定（命中后人工比对 CVE 表） ===

grep -A 3 "fastjson" pom.xml | grep "version" | head -2

# fastjson <1.2.83 / log4j-core 2.0-2.17.0 / shiro <1.7.1 / struts2 <2.5.30 = 命中高危区间
```

```python
# === Node ===

cat package.json | python3 -c "import json,sys; d=json.load(sys.stdin); [print(k,v) for k,v in {**d.get('dependencies',{}),**d.get('devDependencies',{})}.items()]"

npm audit 2>/dev/null | head -30

# 老版本 Express/validator 等已知洞

grep -E "\"(express|lodash|validator|moment|node-serialize)" package.json
```

```bash
# === Python ===

pip list 2>/dev/null | head -30

pip-audit 2>/dev/null | head -20

cat requirements.txt | grep -iE "flask|django|requests|urllib3|pyyaml|pillow|jinja2"

# 高频老洞：pyyaml<5.4、pillow<9.0、urllib3<1.26.5
```

```bash
# === PHP ===

cat composer.json | grep -E "\"(laravel/framework|symfony/[a-z-]+|topthink/framework|yiisoft/yii2)"

composer show 2>/dev/null | head -20
```

```bash
# === Go ===

grep "require" go.mod -A 50 | head -60

govulncheck ./... 2>/dev/null | head -20
```

# **第十一部分 自动化工具链**

## **11.1 本地 Semgrep 规则库使用**

本地规则库位于 D:\study\auditcode\semgrep\rules：**3201 条规则 / 29 个语言目录 / 16 个来源**。已通过 --validate 校验（0 错误），全库纯 ASCII（中文 Windows GBK 兼容）。

```bash
# 全库扫描

semgrep scan --config D:\study\auditcode\semgrep\rules <目标代码目录>
```

```bash
# 只扫某语言（做项目时按语言取，速度快噪音少）

semgrep scan --config D:\study\auditcode\semgrep\rules\java <目标>

semgrep scan --config D:\study\auditcode\semgrep\rules\php <目标>

semgrep scan --config D:\study\auditcode\semgrep\rules\python <目标>

semgrep scan --config D:\study\auditcode\semgrep\rules\c <目标>
```

```bash
# JSON 输出（注意：-o 是输出文件；JSON 输出用 --json --output）

semgrep scan --config rules <目标> --json --output result.json
```

```bash
# 只保留高置信结果（CI 门禁）

semgrep scan --severity ERROR --severity WARNING --config rules <目标>
```

**输出解读**：

elttam-audit / android-security / 入口点枚举类规则的 INFO 级发现是**审计辅助数据**（入口点清单、危险 API 位置），不是漏洞——用于圈定人工深查范围

ERROR/WARNING 级发现逐条人工复核（semgrep 无跨文件数据流，确认 Source 可控性靠人工）

Timeout / 语法错误的 errors 是目标项目个别大文件的正常损耗

## **11.2 Semgrep 单规则调试（写新规则时）**

```bash
# 校验规则语法

semgrep scan --validate --config myrule.yaml <目标或空目录>
```

```bash
# 单规则跑测试样本

semgrep scan --config myrule.yaml sample/
```

```bash
# SARIF 输出给 VS Code SARIF Explorer 插件

semgrep scan --sarif --sarif-output=out.sarif --config rules <目标>
```

**写规则速查（实践沉淀）**：

匹配 taint 数据流用 mode: taint + pattern-sources / pattern-sinks，比字符串匹配误报少

排除常量：pattern-not: JSON.parseObject("...", ...)

裸表达式（$X.foo()）不是合法 pattern；必须完整语句（如 if ($X.startsWith($B))）

多语句否定用 pattern-not-inside + ... 块

规则文件保持纯 ASCII（弯引号/破折号在中文 Windows GBK 下会让 semgrep 崩溃）

## **11.3 跨语言速查命令总表**

```bash
# === Source 入口（四语言并查） ===

grep -rn "request\.getParameter\|@RequestParam\|@RequestBody" --include="*.java" | wc -l

grep -rn "\$_GET\|\$_POST\|\$_REQUEST" --include="*.php" -l | wc -l

grep -rn "req\.query\|req\.body\|req\.params" --include="*.js" -l | wc -l

grep -rn "request\.args\|request\.form\|request\.json" --include="*.py" -l | wc -l
```

```bash
# === 反序列化（四语言并查） ===

grep -rn "ObjectInputStream\|XMLDecoder\|fromXML" --include="*.java" | wc -l

grep -rn "unserialize\s*(" --include="*.php" | wc -l

grep -rn "pickle\.loads\|yaml\.load\b\|marshal\.loads" --include="*.py" | wc -l

grep -rn "node-serialize\|serialize\.unserialize" --include="*.js" | wc -l
```

```python
# === 命令执行（四语言并查） ===

grep -rn "Runtime\.getRuntime\|ProcessBuilder" --include="*.java" | wc -l

grep -rnE "\b(exec|system|passthru|shell_exec)\s*\(" --include="*.php" | wc -l

grep -rn "os\.system\|subprocess\.\|os\.popen" --include="*.py" | wc -l

grep -rnE "\.exec\(|execSync" --include="*.js" --include="*.ts" | wc -l
```

```bash
# === SQL 执行点（四语言并查） ===

grep -rn "executeQuery\|executeUpdate\|createQuery\|JdbcTemplate" --include="*.java" | wc -l

grep -rnE "(mysqli_query|->query|->exec)\s*\(" --include="*.php" | wc -l

grep -rn "cursor\.execute\|\.raw(" --include="*.py" | wc -l

grep -rnE "\.query\s*\(" --include="*.js" --include="*.ts" | wc -l
```

```bash
# === 硬编码密钥（全语言一把梭） ===

grep -rniE "(password|passwd|secret|api_?key|access_?key|token|private_key)\s*[:=]\s*['\"][^'\"]{6,}" --include="*.java" --include="*.php" --include="*.py" --include="*.js" --include="*.go" --include="*.cs" --include="*.properties" --include="*.yml" | head -30
```

```bash
# === 下载/上传功能定位 ===

grep -rniE "(download|export|getFile|sendFile|attachment)" --include="*.java" --include="*.php" --include="*.py" --include="*.js" -l | head -10

grep -rniE "(upload|import|batchImport)" --include="*.java" --include="*.php" --include="*.py" -l | head -10
```

```bash
# === 定时任务/后台入口（易遗漏的 Source） ===

grep -rn "@Scheduled\|@EnableScheduling" --include="*.java" | head -10

grep -rn "crontab\|cron\." --include="*.php" --include="*.py" -l | head -5

grep -rn "celery\|@task\|@app\.task" --include="*.py" | head -5
```

```bash
# === 消息队列消费者（Source 之二） ===

grep -rn "@RabbitListener\|@KafkaListener\|@JmsListener" --include="*.java" | head -10

grep -rn "on_message\|consume(" --include="*.py" --include="*.js" | head -10
```

## **11.4 依赖扫描工具对照**

| **工具**               | **语言生态**                | **用途**              |
| ---------------------- | --------------------------- | --------------------- |
| OWASP Dependency-Check | Java / .NET / Node / Python | 组件 CVE（NVD 库）    |
| semgrep / 本地规则库   | 全语言                      | 代码模式（Sink 检索） |
| npm audit / pip-audit  | Node / Python               | 官方 advisories       |
| govulncheck            | Go                          | 官方漏洞库            |
| mobsfscan              | Android                     | 移动端                |

**推荐组合**：本地规则库（代码层）+ Dependency-Check（组件层）+ 人工数据流追踪（确认层）。

# **第十二部分 报告与交付**

## **12.1 审计报告标准结构**

1. 封面（项目名/版本/日期/审计方）
2. 执行摘要（风险统计：C/H/M/L 数量 + Top3 风险一句话）
3. 审计范围与方法（模式、工具、覆盖率标记）
4. 风险统计表（严重等级 × CVSS × 数量）
5. 漏洞详情（每条含：编号/位置/代码引用/数据流链路/可利用性/PoC/修复建议）
6. 组件漏洞映射表（组件名/当前版本/安全版本/CVE）
7. 修复优先级与复测计划

附录：入口点清单、Sink 分布图、扫描原始结果

## **12.2 单条漏洞详情模板**

```text
[H-SQL-001] ORDER BY 注入
位置: UserDao.java:187（findUsers 方法）
数据流: GET /users?orderBy → User#getOrderBy → UserDao.findUsers →
    sql.append(" order by ").append(orderBy)
执行条件: isOracle() 分支为 true（目标环境 Oracle）
可利用性: 已确认可利用（PoC: orderBy=id;SELECT ...）
严重等级: H (CVSS 7.5)
修复建议: SORT_MAP 白名单映射 + 默认列兜底
复测方法: 提交 orderBy=payload 验证被拒绝，正常排序不受影响
```

## **12.3 质量保障红线**

**防幻觉**：每个漏洞必须引用真实代码位置 + 完整数据流链路；模式匹配命中不等于漏洞

**执行条件**：数据库分支、环境依赖必须标注可利用性四态之一

**证据链**：Source→Sink 每一跳都要有代码引用，缺环就标"疑似"

**禁止省略**：列表与表格完整输出，不用"等等/略"字样

**复核闭环**：修复建议必须给复测方法（改了怎么验）

# **第十三部分 跨平台命令对照（Windows 适配）**

> 正文章节命令为 Linux/Bash 风格。Windows 下三条路：**Git Bash 原样跑**（推荐，零成本）、**ripgrep 原生跑**（rg 已装，速度最快）、**PowerShell 原生跑**（无需任何额外工具）。本章给出对照规则与高频命令的 Windows 重写版。

## **13.1 运行环境三选一**

| **方式**            | **启动**                                              | **适用**                               | **说明**                                                     |
| ------------------- | ----------------------------------------------------- | -------------------------------------- | ------------------------------------------------------------ |
| **Git Bash**        | 项目文件夹右键 → "Git Bash Here"，或开始菜单 Git Bash | 正文章节全部命令**原样执行**           | 本机已装（C:\Program Files\Git\bin\bash.exe）；支持 grep/find/awk/comm/xargs 全套 |
| **ripgrep (rg)**    | 在 cmd/PowerShell 直接敲 rg                           | 文本检索类命令（占手册 80%）           | 本机已装；**默认递归**、默认正则、自动跳过 .gitignore、二进制检测，比 grep 快一个量级 |
| **PowerShell 原生** | cmd/PowerShell                                        | 结构化操作（文件清单、差集、循环核查） | 无需装任何东西；配合 rg 食用最佳                             |

**Git Bash 路径写法对照**（Windows 盘符要转）：

| **Windows**                | **Git Bash**                                   |
| -------------------------- | ---------------------------------------------- |
| D:\study\auditcode\semgrep | /d/study/auditcode/semgrep                     |
| C:\Users\方正\             | /c/Users/方正/                                 |
| D:\wangqing\代码审计项目   | /d/wangqing/代码审计项目（路径含空格要加引号） |

**PowerShell 中文编码提醒**（扫中文项目前先跑一次，防乱码）：

```powershell
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$OutputEncoding = [Text.Encoding]::UTF8

# Get-Content 读 UTF-8 文件要带 -Encoding UTF8；rg 无此问题
```

## **13.2 Linux → Windows 命令对照总表**

### **检索类（grep → ripgrep）**

| **Linux 写法**                     | **Windows rg 写法**                      | **说明**                      |
| ---------------------------------- | ---------------------------------------- | ----------------------------- |
| grep -rn "pat" --include="*.java"  | rg -n 'pat' -g '*.java'                  | rg 默认递归，-g 等价 include  |
| grep -rni "pat" --include="*.java" | rg -ni 'pat' -g '*.java'                 | -i 忽略大小写                 |
| grep -rl "pat" -l（只列文件）      | rg -l 'pat'                              |                               |
| grep -rc "pat"（计数）             | rg -c 'pat'                              |                               |
| grep -v "x"（取反）                | rg -v 'x'                                | 管道串联：rg 'a' \| rg -v 'b' |
| grep -E "a\|b"（正则）             | rg 'a\|b'                                | **rg 默认就是正则，无需 -E**  |
| 多文件类型                         | rg 'pat' -g '*.java' -g '*.xml'          | 多个 -g 是"或"关系            |
| 排除目录                           | rg 'pat' -g '!node_modules' -g '!target' | ! 前缀排除                    |
| $ 字面量（如 MyBatis ${}）         | rg '\$\{'                                | $ 是正则锚点，必须 \$ 转义    |

### **结构类（find/comm/wc → PowerShell）**

| **Linux 写法**                  | **Windows 写法**                                     | **说明**                               |
| ------------------------------- | ---------------------------------------------------- | -------------------------------------- |
| find . -name "*.xml"            | rg --files -g '*.xml'                                | 文件名检索用 rg 反而更快               |
| find . -name "A*" -o -name "B*" | rg --files -g 'A*' -g 'B*'                           |                                        |
| find . -name "*.java" \| wc -l  | (rg --files -g '*.java' \| Measure-Object).Count     |                                        |
| ls -la / cat f                  | Get-ChildItem / Get-Content f                        | PS 里 ls/cat 是别名                    |
| head -10                        | Select-Object -First 10                              | 管道尾部加：\| Select-Object -First 10 |
| awk -F: '{print $1}'            | ForEach-Object { ($_ -split ':')[0] }                |                                        |
| comm -23 A B（差集）            | Compare-Object $A $B \| Where SideIndicator -eq '<=' | 见 13.3 实例                           |
| wc -l                           | (Get-Content f).Count                                |                                        |

### **PowerShell 单双引号规则（写命令前必知）**

**单引号 `'...'`**：字面量，正则表达式一律用单引号（\$、\{ 不会被 PS 吃掉）

**双引号 `"..."`**：会插值，$var 和反引号会被 PowerShell 先解释——**正则一律别用双引号**

**★ Windows 专属大坑（实测踩过）**：PowerShell 5.1 向 rg 等原生程序传参时，**参数里嵌的双引号会被吞掉**，轻则正则变废、重则把后面的文件名拼进 pattern 直接报错（rg 'parseObject\("' 文件 → rg 收到的是 parseObject\( 文件 合并串）。**正则里需要匹配引号时，一律用十六进制转义：双引号写 `\x22`、单引号写 `\x27`**，参数串里就完全没有引号字符，任何环境都稳。例：

错：rg -v 'parseObject\("'（PS 5.1 下必坏）

对：rg -v 'parseObject\(\x22'

对：密码正则 \s*[:=]\s*[\x22\x27][^\x22\x27]{6,}

若装了 PowerShell 7（pwsh）则无此坑，但脚本/命令要兼容 5.1 就永远用 \x22

## **13.3 高频命令 Windows 原生版（ripgrep 为主）**

### **侦察定位（对应 1.5 节）**

```powershell
# === 技术栈识别 ===

rg -l 'spring-boot|struts2|shiro|mybatis' -g 'pom.xml'

rg --files -g 'pom.xml' -g 'build.gradle'            # 构建文件清单

(rg --files -g '*.java' | Measure-Object).Count         # Java 文件总数
```

```powershell
# === 入口点枚举（Spring） ===

rg -c '@RestController|@Controller' -g '*.java'         # 按文件计数

(rg -n '@RequestMapping\(' -g '*.java' | Measure-Object).Count  # 路由总数

rg -n 'extends HttpServlet' -g '*.java'             # Servlet 入口
```

```powershell
# === 配置与敏感信息（注意引号一律 \x22 转义） ===

rg -n 'jdbc:|mysql://|redis://|amqp://' -g '*.properties' -g '*.yml' -g '*.xml'

rg -ni '(password|secret|api_?key|token)\s*[:=]\s*[\x22\x27][^\x22\x27]{6,}' -g '*.properties' -g '*.yml' -g '*.java' -g '*.php' -g '*.py'

rg -n 'BEGIN (RSA )?PRIVATE KEY|AKIA[A-Z0-9]{16}'        # 云密钥/私钥泄露
```

```powershell
# === 认证配置定位 ===

rg --files -g 'ShiroConfig*' -g 'SecurityConfig*' -g 'WebSecurityConfig*'

rg -n 'permitAll|antMatchers' -g '*.java' | Select-Object -First 20
```

### **Java SQL 注入检索（对应 3.3 节）**

```powershell
# === 拼接型 SQL（execute + 拼接 双条件串联） ===

rg -n 'executeQuery|executeUpdate|execute\(' -g '*.java' | rg '\+|\.append|String\.format|MessageFormat'
```

```powershell
# === ORDER BY 拼接（P0） ===

rg -ni 'order by|group by' -g '*.java' | rg '\+|\.append|format' | rg -v 'ORDER BY \?'
```

```powershell
# === MyBatis ${}（XML mapper，排除 #{} 与 pom） ===

rg -n '\$\{' -g '*.xml' -g '!pom.xml' -g '!*.settings' | rg -v '\#\{'

rg -n '@(Select|Update|Insert|Delete).*\$\{' -g '*.java'     # 注解 SQL 的 ${}
```

```powershell
# === JdbcTemplate / Hibernate ===

rg -n 'queryForObject|JdbcTemplate' -g '*.java' | rg '\+|\.append|format'

rg -n 'createQuery|createNativeQuery' -g '*.java' | rg '\+|format'
```

```powershell
# === 防护覆盖率统计 ===

(rg -n 'prepareStatement\(' -g '*.java' | Measure-Object).Count  # 参数化调用数

(rg -n '\#\{' -g '*.xml' | Measure-Object).Count         # #{} 使用数（XML）
```

### **Java 反序列化 / XXE（对应 3.4-3.5 节）**

```powershell
# === Fastjson（排除常量输入降噪，\x22 = 双引号，见 13.2 大坑） ===

rg -n 'JSON\.parseObject|JSON\.parse\b|JSON\.parseArray' -g '*.java' | rg -v 'parseObject\(\x22'

rg -n 'setAutoTypeSupport|SupportAutoType|setSafeMode' -g '*.java'

rg -n 'fastjson' -g 'pom.xml' -A 2                # 版本确认（对照 CVE 表）
```

```powershell
# === 原生序列化 ===

rg -n 'ObjectInputStream|readObject\(|XMLDecoder' -g '*.java' | rg -v 'import'

rg -n 'new ObjectInputStream' -g '*.java' | rg -i 'request|getInputStream|cookie|header'
```

```powershell
# === XXE：Sink 定位 + 无防护文件清单（rg+PS 循环） ===

rg -n 'DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|new SAXReader|new SAXBuilder|XMLInputFactory\.newInstance' -g '*.java'

# 无防护候选：有 newInstance 但全文件无 setFeature/setProperty

rg -l 'DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance' -g '*.java' | ForEach-Object {

 if (-not (Select-String -Path $_ -Pattern 'setFeature|setProperty' -Quiet)) { "NO_PROTECTION: $_" }

}
```

### **无鉴权 Controller 差集（越权候选清单，rg+PowerShell 组合拳）**

```powershell
# 有 Controller 注解的文件

$ctrl = rg -l '@RestController|@Controller' -g '*.java'

# 有鉴权注解的文件

$auth = rg -l '@PreAuthorize|@Secured|@RolesAllowed|@RequiresPermissions' -g '*.java'

# 差集 = 有 Controller 但无鉴权（越权候选）

$ctrl | Where-Object { $auth -notcontains $_ }
```

### **四语言并查（对应 11.3 节，rg 版）**

```powershell
(rg -n 'request\.getParameter|@RequestParam|@RequestBody' -g '*.java' | Measure-Object).Count  # Java 参数入口命中数

rg -l '\$_GET|\$_POST|\$_REQUEST' -g '*.php' | Measure-Object

rg -l 'req\.(query|body|params)' -g '*.js' -g '!node_modules' | Measure-Object

rg -l 'request\.(args|form|json)' -g '*.py' | Measure-Object
```

```powershell
# 反序列化四语言

rg -n 'ObjectInputStream|XMLDecoder|fromXML' -g '*.java' | Measure-Object

rg -n 'unserialize\(' -g '*.php' | Measure-Object

rg -n 'pickle\.loads|yaml\.load\b|marshal\.loads' -g '*.py' | Measure-Object
```

```powershell
# 命令执行四语言

rg -n 'Runtime\.getRuntime|ProcessBuilder' -g '*.java' | Measure-Object

rg -n '\b(exec|system|passthru|shell_exec)\s*\(' -g '*.php' | Measure-Object

rg -n 'os\.system|subprocess\.|os\.popen' -g '*.py' | Measure-Object

rg -n '\.exec\(|execSync' -g '*.js' -g '!node_modules' | Measure-Object
```

### **组件扫描 / Log4Shell 判定（PowerShell 版）**

```powershell
rg -n -A 2 'log4j-core|fastjson|struts2-core|shiro-core|jackson-databind|commons-collections|commons-beanutils' -g 'pom.xml'

# 命中后对照第十部分 CVE 表判定版本区间

rg -n 'log4j2\.formatMsgNoLookups|noLookups' -g '*.properties' -g '*.yml' -g '*.java'  # Log4Shell 缓解配置

rg -n 'JndiLookup|\$\{jndi' -g '*.java' -g '*.properties'                 # JNDI 触点
```

### **纯 PowerShell 版本（无 rg 环境兜底）**

```powershell
# 递归检索（大仓库慢，小项目可用）

Get-ChildItem -Recurse -Filter *.java | Select-String -Pattern 'executeQuery|executeUpdate' | Select-String -Pattern '\+|\.append|String\.format'

# 文件清单

Get-ChildItem -Recurse -Include *.xml -File | Select-Object -First 20 -ExpandProperty FullName

# 计数

(Get-ChildItem -Recurse -Filter *.php | Measure-Object).Count
```

```powershell
# MyBatis ${}（注意 PS 单引号下 $ 不转义，Select-String 用正则 '\$\{'）

Get-ChildItem -Recurse -Filter *.xml | Select-String -Pattern '\$\{' | Where-Object { $_.Line -notmatch '#\{' }
```

## **13.4 自助转换五规则（任何命令自己转）**

| **规则**    | **Linux → Windows**                                          |
| ----------- | ------------------------------------------------------------ |
| 1. 检索类   | grep -rn "P" --include="*.x" → rg -n 'P' -g '*.x'（rg 免 -E 免递归开关） |
| 2. 管道串联 | \| grep -v "X" → \| rg -v 'X'（管道两边全是 rg 时注意正则要重写转义） |
| 3. 结构类   | find/wc/head/awk/comm → PowerShell cmdlet（见 13.2 表）      |
| 4. 引号     | 正则一律**单引号**；正则元字符 $ { } ( ) 需要转义时用 \      |
| 5. 排除     | grep -v '...' 降噪模式在 rg 里完全同名，直接平移             |

## **13.5 三种环境怎么选（实战建议）**

**日常审计**：PowerShell + rg 组合（rg 检索、PS 做差集/循环核查）——速度与 Linux 无差别

**整章命令批量执行**：开 Git Bash，把手册命令块原样贴入（路径记得 D:\ → /d/）

**写进交付文档给甲方**：用 rg 版命令（甲方 Windows 也能跑，且 rg 免安装的解释成本低于 Git Bash）

# **第十四部分 AI/LLM 应用安全审计**

> 本部分面向 LLM 应用（Agent、RAG、Copilot 类）的安全审计，与第二~九部分传统 Web 漏洞互补。核心思路：LLM 应用的漏洞成立公式不变——**不可信输入（Source：Prompt/文档/RAG 知识库/工具返回）→ 危险 Sink（工具调用/代码执行/外部检索/模型输出落库）→ 护栏（Sanitizer）缺失或失效**。区别在于多了一条"**模型输出**"这条天然不可信的中间数据流。

## **14.1 攻击面总览**

| **层次** | **攻击面**                              | **典型漏洞**                                         |
| -------- | --------------------------------------- | ---------------------------------------------------- |
| 提示层   | 系统提示词、用户输入、工具描述          | Prompt 注入、越狱、上下文污染                        |
| 工具层   | 函数调用、MCP 工具、插件                | 工具调用注入、参数劫持、权限逃逸（Agent 越权调 API） |
| 检索层   | RAG 知识库、外部文档、向量库            | RAG 投毒、间接 Prompt 注入（恶意文档注入指令）       |
| 供应链层 | 模型权重、微调数据、推理框架、GGUF 文件 | 模型投毒、恶意 safetensors、反序列化、量化文件后门   |
| 输出层   | 模型输出落库/回显/执行                  | 输出未过滤导致 XSS/SQLi、存储型注入、下游越权        |

**审计优先级**：凡模型输出被当作**代码/命令/SQL/模板**执行，或工具调用参数**未做白名单与权限校验**，均为高危。这与传统审计的"输出即 Sink"一脉相承。

## **14.2 Prompt 注入与越狱护栏**

**漏洞判定（三要素）**：

1. **Source 是否外部可控**：用户输入、外部文档、网页内容、RAG 检索结果是否进入 Prompt 拼接
2. **模型输出是否被信任**：输出是否进入工具调用、代码执行、SQL、文件写、回显
3. **护栏是否可绕过**：系统提示词是否与用户内容**同层拼接**、是否做了输入分隔（XML 标签分隔、角色隔离、越狱检测器）

**审计核查点**：

| **核查项**     | **危险模式**                          | **安全模式**                         |
| -------------- | ------------------------------------- | ------------------------------------ |
| 系统提示词隔离 | 用户输入直接拼进 system prompt        | 独立 role / 输入封装在 <user> 标签内 |
| 输出信任边界   | 模型输出直接 eval / exec / SQL / 模板 | 输出仅作展示，或白名单校验后使用     |
| 工具参数校验   | 工具参数直接透传模型输出              | 参数类型/枚举/范围白名单校验         |
| 越狱检测       | 无任何护栏/护栏与业务同层可被注入关闭 | 独立护栏层 + 输入输出双向检测        |

**核心认知**：**"把用户输入拼进系统提示词"是 LLM 版的 SQL 拼接**。间接 Prompt 注入（用户通过被检索的恶意文档注入指令）与存储型 XSS 同构——先入库、后被消费、污染上下文。

## **14.3 Agent 工具调用与 MCP 注入**

**审计骨架**：枚举工具注册 → 追工具调用参数来源（用户输入？模型输出？）→ 核查工具侧权限与输入校验 → 核查工具返回是否被回喂 Prompt（二次注入）。

**工具调用注入（Function Calling Injection）**：模型被诱导调用**本不该调用**的工具，或给合法工具传**危险参数**。核查：

- 工具清单是否**最小化**（只暴露必要工具，不暴露 eval/shell/http 通用工具）
- 工具描述是否**可被用户输入污染**（工具描述若从外部数据生成，即被注入面）
- 敏感操作（删库、转账、发邮件）是否有**二次确认/人工审批**（Human-in-the-loop）
- 工具返回内容是否**重新进入 Prompt**（形成注入循环）

**MCP 专项**（Model Context Protocol）：MCP 服务是 Agent 的能力扩展面，审计点：

| **项**     | **核查内容**                                 |
| ---------- | -------------------------------------------- |
| 工具暴露面 | MCP 服务器暴露的工具是否超出业务需要         |
| 参数校验   | MCP 工具入参是否做白名单/类型/长度校验       |
| 认证授权   | MCP 连接是否鉴权、工具调用是否校验调用方身份 |
| 数据回流   | MCP 返回数据是否被直接执行/回显（间接注入）  |

**命令检索（Agent 工具调用危险面）**：

```bash
# 工具注册（LangChain / LlamaIndex / OpenAI function calling）
grep -rnE "def (tool|tools)|@tool|StructuredTool|FunctionTool|Tool\(" --include="*.py" -l
grep -rn "functions\s*=\|function_call\|tool_choice\|tools\s*=" --include="*.py" | head -20
# MCP 连接
grep -rn "mcp|ModelContextProtocol|StdioServerParameters|stdio_client" --include="*.py" -l | head -10
# 危险工具暴露（eval/exec/shell/http 万能工具）
grep -rnE "(eval|exec|subprocess|os\.system|requests\.(get|post))" --include="*.py" | grep -iE "tool|agent" | head -20
```

## **14.4 RAG 检索增强投毒**

**攻击链**：攻击者向知识库/外部数据源投毒（恶意文档）→ 用户查询触发检索 → 恶意内容被当作上下文注入 Prompt → 模型被诱导执行指令或泄露数据。

**审计核查点**：

| **环节**   | **核查点**                                                   |
| ---------- | ------------------------------------------------------------ |
| 数据入库   | 外部文档/网页/用户上传内容是否**未经净化**直接向量化入库     |
| 检索召回   | 召回结果是否**混入系统/指令内容**、是否有权限隔离（越权召回他人私有文档） |
| 上下文拼接 | 召回片段是否与指令**同层拼接**、是否有分隔与角色标注         |
| 输出信任   | 召回内容触发模型输出后，输出是否被**当作指令/代码执行**      |

**核心认知**：RAG 投毒 = 存储型 Prompt 注入。审计时把"知识库入库"当作 Source、"上下文拼接"当作 Sink、"指令分隔与来源标注"当作 Sanitizer。

```bash
# 向量库 / 检索管线定位
grep -rn "FAISS|Chroma|Pinecone|Milvus|Weaviate|qdrant|vector_store|VectorStore" --include="*.py" -l | head -10
grep -rn "as_retriever|retriever|similarity_search|embedding" --include="*.py" | head -20
# 入库入口（用户上传/外部爬取 → 向量化）
grep -rnE "(add_documents|add_texts|upsert|insert).*(upload|url|fetch|request)" --include="*.py" | head -10
```

## **14.5 模型供应链与推理基础设施**

**模型文件投毒**：恶意 GGUF/safetensors/ONNX 文件被加载即触发。审计点：

| **格式**    | **风险**                                          | **核查**                                  |
| ----------- | ------------------------------------------------- | ----------------------------------------- |
| safetensors | 头部偏移可被篡改指向恶意代码（CVE-2024-50388 类） | 加载库版本、文件来源校验                  |
| GGUF        | 元数据/张量偏移可被构造触发 OOB                   | 推理框架（llama.cpp）版本、输入文件可信度 |
| pickle/.pt  | torch.load 默认 pickle，加载即 RCE                | 禁用 pickle、改用 safetensors             |
| ONNX        | 模型算子可触发反序列化/资源耗尽                   | onnxruntime 版本、模型来源                |
| 推理服务    | vLLM/TGI/Ollama 暴露未鉴权 API                    | 端口暴露、鉴权、模型下载源                |

```bash
# 模型加载点（pickle 反序列化是 RCE 高危）
grep -rn "torch\.load\|pickle\.load\|from_pretrained\|AutoModel\|safetensors\|gguf\|onnxruntime" --include="*.py" | head -20
# 推理服务框架依赖
grep -rnE "(vllm|transformers|llama_cpp|ollama|text-generation|sglang)" requirements.txt pyproject.toml 2>/dev/null
# 模型文件（重点 .pt/.pth/.ckpt 用 torch.load 加载的）
find . \( -name "*.pt" -o -name "*.pth" -o -name "*.ckpt" -o -name "*.bin" -o -name "*.safetensors" -o -name "*.gguf" \) -not -path "*/node_modules/*" | head -20
```

## **14.6 LLM 框架危险模式检索命令集**

```bash
# === LangChain / LangGraph ===
# 危险工具：PythonREPLTool / ShellTool / eval
grep -rnE "PythonREPL|PythonAstREPLTool|ShellTool|BashProcess|RequestsTool|TextRequestsTool" --include="*.py" | head -20
# 提示词模板拼接用户输入
grep -rnE "PromptTemplate|ChatPromptTemplate|f\"|\.format\(" --include="*.py" | grep -iE "query|question|input|user" | head -20
# 输出直接执行
grep -rnE "(eval|exec|subprocess|os\.system)\(.*(result|output|response|answer|content)" --include="*.py" | head -20
# Agent 执行器（零样本/结构化输出未校验）
grep -rn "create_react_agent|AgentExecutor|initialize_agent|create_openai_functions_agent" --include="*.py" | head -10
```

```bash
# === LlamaIndex ===
grep -rn "VectorStoreIndex|from_documents|SimpleDirectoryReader|load_index" --include="*.py" | head -20
grep -rn "FunctionTool|QueryEngineTool|load_tool" --include="*.py" | head -10
```

```bash
# === 语义搜索 / 输出落库（存储型注入下游） ===
# 模型输出直接拼 SQL / 回显 HTML（输出信任边界缺失）
grep -rnE "(execute|query|render|innerHTML|echo).*(result|output|response|content|llm)" --include="*.py" --include="*.js" --include="*.php" | head -20
```

```bash
# === 护栏缺失核查（无任何越狱/注入防护） ===
# 项目里既无"指令分隔"也无"越狱检测"关键词 → 护栏缺失候选
grep -rniE "jailbreak|guardrail|injection.?detect|prompt.?injection|moderation|content.?filter" --include="*.py" --include="*.js" | wc -l
```

# **第十五部分 数据流追踪工具链**

> 第二~九部分的 Grep 检索只能定位 Sink，**跨文件 Source→Sink 数据流闭环必须靠污点分析工具**。本部分给出三种工具的系统化用法，与第十一部分本地 Semgrep 规则库（3201 条）互补：**Semgrep taint 做快筛、CodeQL 做深度数据流、Joern 做图查询**。

## **15.1 工具选型对照**

| **工具**         | **定位**                   | **强项**                       | **弱点**                          | **上手成本** |
| ---------------- | -------------------------- | ------------------------------ | --------------------------------- | ------------ |
| Semgrep（taint） | 模式+污点快筛              | 规则易写、快、跨语言           | 跨文件深数据流弱（需 taint 模式） | 低           |
| CodeQL           | 深度数据流/污点/全局可达性 | 语义级、可查全局调用链、漏报少 | 需编译数据库、学习曲线陡          | 高           |
| Joern            | 代码属性图（CPG）图查询    | 灵活（图遍历）、C/Java 强      | 查询语言门槛、生态工具链需自己拼  | 中           |

**推荐组合**：Semgrep taint 第一轮圈定 → CodeQL 对高危 Sink 做数据流闭环确认 → Joern 对特定攻击面（如某 Controller 全部调用链）做图遍历。

## **15.2 Semgrep taint 模式实战**

```yaml
# 通用 taint 规则骨架：Source → Sink，自动处理跨文件传播
rules:
  - id: java-sql-injection-taint
    mode: taint
    languages: [java]
    message: 用户输入到达 SQL Sink，疑似注入
    severity: ERROR
    pattern-sources:
      - pattern: (HttpServletRequest $REQ).getParameter(...)
      - pattern: (HttpServletRequest $REQ).getHeader(...)
    pattern-sinks:
      - pattern: $STMT.executeQuery($QUERY)
      - pattern: $STMT.execute($QUERY)
    pattern-sanitizers:
      - pattern: org.apache.commons.lang3.StringEscapeUtils.escapeSql(...)
      - pattern: $PREP.prepareStatement(...)   # 参数化视为净化
```

**写 taint 规则的实战要点**（与 11.2 节沉淀互补）：

- **Source 要写全**：`getParameter`/`getHeader`/`getCookies`/`getInputStream`/`@RequestBody` 注解——漏一个 Source 就漏一批洞
- **Sanitizer 决定误报率**：把参数化绑定、白名单映射、转义函数都标成 sanitizer，否则误报爆炸
- **跨文件传播**：taint 模式默认支持，无需手写 `pattern-inside`
- **验证**：先 `--validate`，再用已知漏洞样本做回归（命中=规则有效，未命中=Source/Sink 写漏）

```bash
# 跑 taint 规则（与普通规则同命令，规则文件里 mode: taint 即可）
semgrep scan --config my_taint_rule.yaml <目标>
# 输出 SARIF 给 VS Code 数据流可视化
semgrep scan --config my_taint_rule.yaml --sarif --sarif-output=taint.sarif <目标>
```

## **15.3 CodeQL 查询模板**

```ql
/**
 * Java SQL 注入：用户输入 → 字符串拼接 → SQL 执行
 * @kind path-problem
 */
import java
import semmle.code.java.dataflow.FlowSources
import semmle.code.java.dataflow.TaintTracking
import DataFlow::PathGraph

class SqlInjectionConfig extends TaintTracking::Configuration {
  SqlInjectionConfig() { this = "SqlInjectionConfig" }
  override predicate isSource(DataFlow::Node src) {
    src instanceof RemoteFlowSource   // 任意远程输入（HTTP 参数/Header/Cookie）
  }
  override predicate isSink(DataFlow::Node sink) {
    exists(MethodCall mc |
      mc.getMethod().getName() in ["executeQuery", "executeUpdate", "execute"] and
      sink.asExpr() = mc.getArgument(0)
    )
  }
  override predicate isSanitizer(DataFlow::Node node) {
    node.getType().toString() = "int" or
    node.getType().toString() = "boolean"
  }
}

from SqlInjectionConfig cfg, DataFlow::PathNode src, DataFlow::PathNode sink
where cfg.hasFlowPath(src, sink)
select sink.getNode(), src, sink, "用户输入未净化到达 SQL Sink"
```

```bash
# 建库（Java 为例，需能编译项目）
codeql database create mydb --language=java --command="mvn compile"
# 跑查询
codeql database analyze mydb myquery.ql --format=sarif-latest --output=result.sarif
# 全局危险方法调用（零基础快筛）
codeql database analyze mydb codeql/java-queries --format=csv --output=all.csv
```

## **15.4 Joern 数据流查询**

```scala
// 找所有参数化拼接到达 Runtime.exec 的路径（Scala 查询）
importCode.cpg

def source = cpg.call.name("getParameter").argument
def sink   = cpg.call.name("exec").argument

sink.reachableByFlows(source).p
```

```bash
# 常用 Joern 查询（joern 或 joern-cli）
joern --script cpg.sc 2>/dev/null          # 导入 CPG 后交互查询
# 一行式：列出所有 SQL 执行点
joern --script "cpg.call.name(\"executeQuery\").l" 
```

# **第十六部分 审计易漏点反查表**

> 审计收尾前，用本章做"漏检自检"。与 12.3 质量红线互补：红线管"写得准不准"，本章管"查得全不全"。

## **16.1 Sink 分级清单**

按"命中即高危 vs 需确认数据流"分级，用于快速排优先级：

| **级别**          | **Sink 类型**                                                | **处理策略**                     |
| ----------------- | ------------------------------------------------------------ | -------------------------------- |
| **P0 无条件高危** | 反序列化（readObject/unserialize/pickle.loads）、代码执行（eval/exec/assert）、表达式注入（SpEL/OGNL）、JNDI lookup、XXE 解析 | 命中即深挖，不因"看似不可控"放过 |
| **P1 条件高危**   | SQL 拼接、命令拼接、文件上传写 Web 根、SSRF 私网、模板渲染字符串 | 需确认 Source 可控 + 防护缺失    |
| **P2 需场景判定** | XSS 输出点、路径拼接（有 canonical 校验则安全）、敏感信息硬编码 | 结合输出上下文/防护核查定性      |
| **P3 纵深加固**   | 弱加密算法、弱随机数、DEBUG 开关、注释泄露                   | 记录但通常非高危，作加固建议     |

## **16.2 高频遗漏场景反查**

以下是最常被漏检的场景，逐条核对：

1. **二次注入**：数据入库未净化 → 读出后拼 SQL（搜索 `while(rs.next)` + 拼接）
2. **定时任务/后台任务入口**：`@Scheduled`、cron、Celery 任务是易漏的 Source（见 11.3 节）
3. **消息队列消费者**：`@RabbitListener`/`@KafkaListener`/`on_message` 是易漏 Source
4. **异常处理分支**：`catch` 块里的二次操作、`finally` 里的资源释放路径
5. **过滤器/拦截器绕过**：路径规范化差异（`/a/../b`）、大小写、编码绕过鉴权
6. **多租户隔离**：`tenant_id` 是否在所有查询里强制、越权跨租户访问
7. **上传后的二次处理**：图片/文档上传后是否被解析（解析器触发 XXE/反序列化）
8. **API 文档/测试接口**：Swagger 暴露、debug 接口、`/actuator` 端点未鉴权
9. **默认凭证/后门**：框架默认密码、硬编码测试账号、临时后门
10. **依赖的间接风险**：传递依赖的 CVE（`mvn dependency:tree` / `npm audit` 看全）

## **16.3 加密/随机数/权限专项命令**

```bash
# === 弱加密算法（全语言） ===
grep -rnE "\b(DES|3DES|RC4|MD5|SHA1)\b" --include="*.java" --include="*.php" --include="*.py" --include="*.js" --include="*.cs" | grep -viE "import|comment|test" | head -30
grep -rn "Cipher\.getInstance\|MessageDigest\.getInstance" --include="*.java" | head -20
grep -rn "openssl_encrypt\|mcrypt_\|md5(\|sha1(" --include="*.php" | head -20
grep -rn "hashlib\.(md5|sha1)\|cryptography" --include="*.py" | head -20
```

```bash
# === 弱随机数（令牌/密钥/验证码可预测） ===
grep -rnE "java\.util\.Random|Math\.random" --include="*.java" | grep -iE "token|key|secret|code|nonce|session" | head -20
grep -rn "new Random(\|Math\.random" --include="*.java" | head -10   # 应改用 SecureRandom
grep -rn "random\.(random|randint|choice)" --include="*.py" | grep -iE "token|key|secret|code|password" | head -10  # 应改用 secrets 模块
grep -rn "Math\.random\|\.random()" --include="*.js" | grep -iE "token|code|otp" | head -10  # 应改用 crypto.randomBytes
```

```bash
# === 权限校验缺失（RBAC/越权候选） ===
# Java：Controller 无鉴权注解（配合 3.7 节差集法）
grep -rn "@PreAuthorize\|@Secured\|@RolesAllowed\|@RequiresPermissions" --include="*.java" | wc -l
# 资源归属校验缺失（findById(id) 无 userId 约束 = 水平越权）
grep -rnE "findById\(\s*[a-zA-Z]+\s*\)|getById\(\s*[a-zA-Z]+\s*\)" --include="*.java" | head -20
# .NET：Controller 无 [Authorize]
grep -rn "\[Authorize\]" --include="*.cs" | wc -l
# 前端隐藏 ≠ 后端鉴权（后端接口仍须校验）
grep -rnE "(admin|delete|remove|update).*(\(|@)" --include="*.py" --include="*.js" | grep -viE "test|mock" | head -20
```

```bash
# === 硬编码凭证复核（补充 1.5.3，含云服务密钥） ===
grep -rniE "(aws_access_key|azure_|google_api|aliyun|oss_access|secret_id|sk_live|sk_test)" --include="*.properties" --include="*.yml" --include="*.py" --include="*.js" --include="*.env" | head -20
grep -rn "BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY" --include="*" -l | head -10
```

