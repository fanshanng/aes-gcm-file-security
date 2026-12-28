# AES-GCM File Security

面向 Windows 10/11 的极简本地文件流式认证加密与全结构完整性验证工具（Python + PySide6 + `cryptography`）。

![主界面配置](docs/images/fig1-encrypt-config.png)

## 核心特性

- **现代认证加密与内存困难密钥派生**：采用 OpenSSL 后端的 `AES-256-GCM`（128 位完整认证标签）与 `scrypt` 256 位密钥派生；内置 `{32 MiB, 64 MiB, 128 MiB}` 三档不可变白名单，在执行高开销派生前拦截非法头部参数。
- **全文件结构完整性验证**：定宽 64 字节大端文件头 + 固定 **4 MiB** 流式分块 + 8 字节随机前缀与 32 位连续递增序号构成的唯一 12 字节 `Nonce` + 88 字节原始字节 `AAD` + 独立认证 `END` 结束汇总记录 + 严格零尾随字节（`EOF`）检查，全面检测改头、密文篡改、删块、重复、重排、跨文件拼接、前缀截断与尾部追加。
- **有界常数阶内存与安全原子发布**：流式分块读写支持 GB 级大文件（单文件上限 `16 GiB / 4,096 块`）；先写入目标同目录独占临时文件（`.aesgcm-tmp-*.part`），全文件校验与刷盘通过后才以拒覆盖原子改名发布，失败或中途取消自动清理未完成临时输出，绝不覆盖原文件或输出未验证部分明文。
- **极简非阻塞桌面界面**：基于 `PySide6` 与独立 `QThread` 工作线程，按加/解密模式自适应显隐控件，实时进度节流更新，支持中途安全取消与一键清空。

## 界面预览

| 加密完成 | 解密与完整性校验完成 |
|---|---|
| ![加密完成](docs/images/fig2-encrypt-success.png) | ![解密完成](docs/images/fig3-decrypt-success.png) |

| 篡改/错口令拦截 | 重名拒覆盖保护 |
|---|---|
| ![认证拦截](docs/images/fig4-auth-tamper-rejected.png) | ![拒覆盖保护](docs/images/fig5-output-exists-refused.png) |

## 快速开始

### 1. 创建虚拟环境并安装依赖

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
```

### 2. 启动桌面界面

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m aesgcm_security
```

### 3. 运行自动化测试套件（39 项用例）

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pytest -v
```

### 4. 打包独立 Windows 可执行程序（PyInstaller `onedir`）

```powershell
.\.venv\Scripts\python.exe scripts/build_exe.py
```

构建完成后可直接运行 `dist\aesgcm-file-security\aesgcm-file-security.exe`。

## V1 文件格式概览（`.agcm`）

更多协议细节参见 [docs/protocol-v1.md](docs/protocol-v1.md)。

```text
FILE = HEADER[64] || DATA[0] || ... || DATA[n-1] || END[n] || EOF   (0 <= n <= 4096)
```

- **`HEADER` (64 Bytes, Big-Endian)**：`magic="AGCMFILE"` (8B) | `version=1` (2B) | `header_len=64` (2B) | `suite_id=1` (2B) | `kdf_profile_id∈{1,2,3}` (2B) | `chunk_size=4194304` (4B) | `flags=0` (4B) | `salt` (32B) | `nonce_prefix` (8B)
- **`Record` (`DATA` / `END`)**：`16B Prefix` + `Ciphertext` + `16B GCM Tag`
- **`Nonce_i` (12 Bytes)**：`nonce_prefix[8] || U32_BE(i)`
- **`AAD_i` (88 Bytes)**：`"AGCM-AAD"[8] || RawHeader[64] || RawPrefix_i[16]`

## 性能与内存实测概览

![性能与内存缩放](docs/images/performance-scaling.png)

## 安全边界说明

1. **口令强度与无找回机制**：纯本地离线加密工具，不保存或上传口令；遗忘口令无法恢复文件，弱口令仍面临离线字典穷举风险。
2. **临时文件删除语义**：流式解密期间已通过单块验证的数据暂存于同目录临时文件；失败或取消时执行的常规文件删除（`unlink`）不等同于闪存介质物理安全擦除，处理高敏感数据时建议配合全盘加密（如 BitLocker）使用。
3. **离线无状态重放边界**：单文件认证无法在缺乏外部版本记录时识别攻击者将整个目标文件回滚替换为同一口令生成的旧版完整合法 `.agcm` 文件。
4. **未独立审计声明**：自研 V1 文件格式与实现代码仅供学习研究与本地工具实践使用，未经第三方独立密码学与代码安全审计。

## 开源许可

本项目源码采用 [MIT License](LICENSE) 发布；打包分发二进制程序时请同时遵守所依赖第三方组件（`cryptography` Apache-2.0/BSD、`PySide6` LGPL-3.0、`PyInstaller` Bootloader Exception）的对应许可证要求。
