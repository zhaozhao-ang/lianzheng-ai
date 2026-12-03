# 30 秒演示：从 lockfile 到三个可核对回答

目标：不安装依赖、不执行安装脚本、不调用模型，用一份真实 lockfile 展示“答什么、凭什么、哪里不知道”。

## 0:00–0:05 启动

在项目目录执行：

```powershell
.\start.ps1
```

打开 <http://127.0.0.1:8765>。默认只监听本机，离线可用。

## 0:05–0:10 导入

1. 点右上角「＋ 导入项目」。
2. 项目名称填 `router`，快照名称填 `router@a3569f8b`。
3. 选择 `fixtures/public-projects/router/package-lock.json`，点「导入并分析」。

预期简报：**687 个组件，1 个已查，686 个未定，依赖图有缺口**。先说这句，再开始提问。

## 0:10–0:18 列举：装了几处、分别是什么版本

进入「证据问答」，输入：

> emoji-regex 在锁文件里装了几处？版本分别是什么？

预期结论：**4 处安装，2 个版本**——10.6.0 三处（widest-line / cliui / boxen），8.0.0 一处（根 `node_modules`）。依据里逐条列出四个安装位置，不合并。

## 0:18–0:24 覆盖：整张清单到底查了多少

输入：

> 这份锁文件的依赖关系完整吗？还有多少组件没有查询结论？

预期结论：**687 个组件，1 个已查，686 个未定；依赖图有缺口，16 条清单问题**。强调“未知查询不能当作没有风险”。

## 0:24–0:29 未收录：不知道就说不知道

输入：

> vue 在这个锁文件里装了吗？

预期结论：**当前清单中未收录组件「vue」**，没有它的安装位置、依赖路径或查询记录；不拿邻近组件顶替。

## 0:29–0:30 收束

一句话：

> 它只回答清单能证明的事。装了几处、从哪来、查过没有，都能回到原文；不知道的不会被说成安全。

## 不打开浏览器也能核对

```powershell
.\.venv\Scripts\python.exe scripts\evaluate_heldout_questions.py --fixture fixtures\heldout3-questions.json --output evaluation\heldout3-question-results.json
```

预期输出：8 题、122/122 协议检查、参考证据 11/11。题目在首次运行前写好，首跑记录在 `evaluation/heldout3-question-results-before-fix.json`；两套数字不要混用，评测口径见 [VALIDATION.md](VALIDATION.md)。
