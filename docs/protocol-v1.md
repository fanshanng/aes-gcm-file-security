# V1 二进制文件格式与安全协议规范（`.agcm`）

## 1. 总体布局

所有多字节整数均采用无符号大端序（Big-Endian）：

```text
FILE = HEADER[64] || DATA[0] || ... || DATA[n-1] || END[n] || EOF   (0 <= n <= 4096)
```

- 单块大小固定为 `4 MiB`（`4,194,304` 字节）；单文件最多 `4,096` 个 `DATA` 记录（最大明文 `16 GiB`）。
- 空文件（`0` 字节）不包含 `DATA` 记录，由 `64` 字节 `HEADER` 与 `48` 字节认证 `END` 记录组成（共 `112` 字节）。
- 任意输入明文长度 `F`（字节）对应的精确密文长度为：`S(F) = 112 + F + 32 * ceil(F / 4194304)`。

## 2. 64 字节定宽文件头（`HEADER`）

| 偏移 | 长度 | 字段 | 取值与校验规则 |
|---:|---:|---|---|
| `0` | `8` | `magic` | ASCII `"AGCMFILE"` |
| `8` | `2` | `version` | `U16 = 1`（未知版本立即拒绝） |
| `10` | `2` | `header_len` | `U16 = 64` |
| `12` | `2` | `suite_id` | `U16 = 1`（`AES-256-GCM + 128-bit Tag + scrypt`） |
| `14` | `2` | `kdf_profile_id` | `U16 ∈ {1, 2, 3}`（派生前白名单校验） |
| `16` | `4` | `chunk_size` | `U32 = 4,194,304` |
| `20` | `4` | `flags` | `U32 = 0`（非零拒绝） |
| `24` | `32` | `salt` | `32` 字节 CSPRNG 随机盐 |
| `56` | `8` | `nonce_prefix` | `8` 字节 CSPRNG 随机前缀 |

### `scrypt` 白名单档位

- `Profile 1`（默认）：`N = 32768 (2^15), r = 8, p = 1, dkLen = 32`（`32 MiB` 工作区）
- `Profile 2`：`N = 65536 (2^16), r = 8, p = 1, dkLen = 32`（`64 MiB` 工作区）
- `Profile 3`：`N = 131072 (2^17), r = 8, p = 1, dkLen = 32`（`128 MiB` 工作区）

## 3. 记录格式、Nonce 与 AAD 绑定

每条记录包含 `16` 字节前缀、`plain_len` 字节密文与 `16` 字节认证标签：

- `type` (`U8`)：`DATA = 1`，`END = 255`
- `record_flags` (`U8 = 0`)、`reserved16` (`U16 = 0`)
- `index` (`U32`)：必须严格等于本地单调递增序号 `expected_index`（`0..n-1` 为 `DATA`，`n` 为 `END`）
- `plain_len` (`U32`)：前序 `DATA` 块固定 `4,194,304`，末个 `DATA` 块为 `1..4,194,304`，`END` 固定为 `16`
- `reserved32` (`U32 = 0`)

第 `i` 条记录的 `AES-256-GCM` 参数：

- `Nonce_i = nonce_prefix[8] || U32_BE(i)`（12 字节）
- `AAD_i = "AGCM-AAD"[8] || RawHeader[64] || RawPrefix_i[16]`（88 字节）
- `END` 记录的 16 字节明文负载：`U64_BE(total_plaintext_bytes) || U64_BE(data_record_count)`，验证通过后强制检查底层流已到达真实 `EOF`（零尾随字节）。
