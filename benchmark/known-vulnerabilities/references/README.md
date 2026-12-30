# InsecureShop Known Vulnerability Inventory — 公开参考资料

整理日期：2026-12-30。

本目录保存公开原始资料，供漏洞发现、交叉核对和研究背景使用。这些资料不是独立 Ground Truth；具体漏洞状态仍须由固定 APK、静态证据和真实动态证据支持。本次未修改 Agent 代码或现有 Ground Truth。

## 文件、来源与用途

### 1. `official-insecureshop-readme.md`

- **标题**：InsecureShop README
- **作者/维护方**：Optiv InsecureShop contributors
- **原始 URL**：https://raw.githubusercontent.com/optiv/InsecureShop/main/README.md
- **项目地址**：https://github.com/optiv/InsecureShop
- **发布日期**：源文件未注明
- **保存方式**：保留下载的原始 Markdown 正文，仅在文首增加 HTML 注释形式的来源信息。
- **用途**：官方项目说明、漏洞类别清单、使用方式及仓库迁移通知。

### 2. `introducing-insecureshop.md`

- **标题**：Introducing InsecureShop
- **作者**：Gaurang Bhatnagar
- **原始 URL**：https://offsec.space/posts/introducing-insecureshop/
- **发布日期**：2021-12-18T11:30:03+00:00
- **修改日期**：2021-12-18T11:30:03+00:00
- **保存方式**：由源页面 HTML 的 `post-content` 完整转换为 Markdown，保留正文、链接和图片，并将相对 URL 转为绝对 URL；文首附来源元数据。
- **用途**：了解项目背景、作者早期 Android WebView 研究，以及 InsecureShop v1.0 的官方漏洞分类。

### 3. `android-exploitation-part1.md`

- **标题**：InsecureShop — Android App Exploitation, pt. 1
- **作者**：Carlo Jae Avila（/path/to/pwn）
- **原始 URL**：https://path2pwn.carlojaeavila.dev/writeups/insecure-shop-android-pt1/
- **发布日期**：2022-04-06
- **保存方式**：由源页面 HTML 的 `post-lede` 和 `post-body` 完整转换为 Markdown，保留正文、代码、链接和图片，并将相对 URL 转为绝对 URL；文首附来源元数据。
- **用途**：第 1–7 类问题的公开利用与分析过程，包括日志、硬编码凭据、数据存储、SSL 校验、URL/Host 校验和 AWS Cognito 配置。

### 4. `android-exploitation-part2.md`

- **标题**：Insecure Shop: an intro to android app exploitation, pt.2
- **作者**：avilaaa（@avila-pwn-notes）
- **原始 URL**：https://hackmd.io/@avila-pwn-notes/rJLVhfhm5
- **原始 Markdown 下载端点**：https://hackmd.io/@avila-pwn-notes/rJLVhfhm5/download
- **发布日期**：2022-04-07T08:09:18.056Z（HackMD 页面 `createTime`）
- **修改日期**：2022-04-23T08:23:23.689Z（HackMD 页面 `updateTime`）
- **保存方式**：保留 HackMD 下载端点返回的原始 Markdown 正文，仅在文首增加 HTML 注释形式的来源信息。
- **用途**：第 8–14 类问题的公开利用与分析过程，包括 Broadcast Receiver、隐式 Intent、组件漏洞、Intent Redirection、WebView 配置和 Content Provider。

### 5. `android-webview-security-research.pdf`

- **标题**：Developing a framework for enhancing security testing of android applications
- **作者**：Adedeji Olaniyi Lamina、Moshood Folawiyo Yussuf、Toyosi Oyinloye、Pelumi Oladokun、Victor Kamalu Brown
- **用户指定原始 URL**：https://zenodo.org/records/14906360/files/WJARR-2024-2588.pdf?download=1
- **Zenodo 记录**：https://zenodo.org/records/14906360
- **DOI**：https://doi.org/10.5281/zenodo.14906360
- **实际文件下载 URL**：https://wjarr.com/sites/default/files/WJARR-2024-2588.pdf
- **发布日期**：2024-08-30
- **出版信息**：World Journal of Advanced Research and Reviews，23(2)，2585–2598
- **保存方式**：保存出版方提供的原始 PDF 字节，未重写 PDF 或其元数据。Zenodo 记录声明的大小为 1,237,435 字节、MD5 为 `e41523f0a242555102fd250b783cb8a7`；本地文件两项均完全匹配，因此与指定 Zenodo 文件具有相同内容。来源信息记录在本条目中。
- **用途**：Android 应用安全测试框架、静态/动态分析和测试方法背景。该论文不是 InsecureShop 官方漏洞清单。

## 下载失败与替代获取记录

1. 初次沙箱下载因配置的本地代理 `127.0.0.1:7890` 不可用而失败；直接连接时部分域名出现 DNS 解析失败。随后在获批的非沙箱网络中重试，四份文本资料均成功取得。
2. 用户指定的 Zenodo PDF URL 返回 **HTTP 403**，响应说明当前网络存在 unusual traffic；Zenodo API 的文件内容端点也返回 403。站点自助恢复入口随后要求 Anubis 浏览器验证，未将验证页面或错误页保存为 PDF。
3. 通过可访问的 Zenodo 元数据 API `https://zenodo.org/api/records/14906360` 取得官方文件大小和 MD5，再从论文出版方 WJARR 下载同名 PDF。下载结果与 Zenodo 声明的大小及 MD5 完全一致。
4. 所有五份目标资料最终均已取得。没有空文件、摘要替代正文或自行生成的伪装原文。

## 完整性校验

以下 SHA-256 针对本地保存文件；两个原始 Markdown 的校验值包含文首来源注释，PDF 的校验值对应未修改的原始 PDF。

| 文件 | 字节数 | SHA-256 |
|---|---:|---|
| `official-insecureshop-readme.md` | 5,312 | `16ce92d32d2bbdfc6b2c31949ce6ddec3475bbc4b30fe9248618099ae087cb24` |
| `introducing-insecureshop.md` | 3,903 | `4b9aa735adb3c7471bd24e500ce6249639ba2bf14c29ee369d879f9ae232a314` |
| `android-exploitation-part1.md` | 31,588 | `4755543c362f7d0aff538237ffe9e0e08e58c2a457857b64e50c0f87150c7d07` |
| `android-exploitation-part2.md` | 24,434 | `2834a222538a575fc8a8a8ae069bdfcac53b30b0b5e250bd58c5703e5397f050` |
| `android-webview-security-research.pdf` | 1,237,435 | `c560aa521ae2f7572b0f4f4d04e3a491dd297d2847bbdf2a9f48d618a5203b8d` |

## 可读性检查

- 四份 Markdown 均可按 UTF-8 完整读取，且非空。
- 官方 README 与 HackMD Part 2 的来源正文已逐字节比对，确认在来源注释后原样保留。
- PDF 具有有效 `%PDF-` 文件头和 `%%EOF` 文件尾；`file` 识别为 PDF 1.5、14 页；大小和 MD5 均与 Zenodo 记录一致。
