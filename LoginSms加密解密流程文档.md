# LoginSms 加密解密流程完整文档

## 目录
1. [概述](#概述)
2. [加密流程（loginEncrypt）](#加密流程loginencrypt)
3. [解密流程（decryptLoginTicket）](#解密流程decryptloginticket)
4. [关键代码](#关键代码)
5. [完整示例](#完整示例)

---

## 概述

H5 登录使用 `LoginSms` 接口，该接口的加密流程基于 PBKDF2 密钥派生 + AES-GCM 加密。

**核心思想：**
- 前端生成随机的 `rndkey`，用于后续所有接口的 AES 加密
- 前端把 `rndkey` 加密进 `A1` 票据中发给后端
- 后端解密 `A1` 得到 `rndkey`，并与 `session` 绑定存储
- 后续请求只需发送 `session`，后端就能查到对应的 `rndkey` 来解密

---

## 加密流程（loginEncrypt）

### 1. 调用入口

**文件：** `src/apis/modules/uc/index.js`

```javascript



export const LoginSms = async data => {
    const { value, code, salt, aeCode, channel, inviteeId, activityId } = data
    const { A1, rndkey } = loginEncrypt(value, code, salt)  // ← 调用加密

    try {
        const res = await post(`${baseUrl}/uc/v1/LoginSms`, {
            data: {
                salt,
                ticket: A1,        // ← 把 A1 发给后端
                // ... 还有其他参数
            },
        })

        return {
            rndkey,    // ← 把 rndkey 返回给调用方，前端会存入 localStorage
            ...res,
        }
    } catch (err) {
        return Promise.reject(err)
    }
}
```

**输入参数：**
- `value`：手机号（完整格式，如 `+8613800138000`）
- `code`：短信验证码（6位数字）
- `salt`：后端下发的盐值（从发送验证码接口获取）
- `aeCode`、`channel`、`inviteeId`、`activityId`：业务参数

**输出结果：**
- `A1`：加密票据（发给后端）
- `rndkey`：32位随机字符串（前端保留，用于后续接口加密）

---

### 2. 加密核心实现

**文件：** `src/utils/crypto.js`

```javascript
export const loginEncrypt = function (phone, code, salt) {
    console.log('loginEncrypt in=============')
    console.log('phone', phone)
    console.log('code', code)
    console.log('salt', salt)
    
    const count = 10000      // 迭代次数
    const length = 32 * 8    // 输出长度为32个字节（256 bits）
    
    // ===== 步骤 1: 推导 S1 =====
    // S1 = PBKDF2(验证码, 盐值, 10000次, 256bits)
    const S1 = SJCL.misc.pbkdf2(code, salt, count, length)
    console.log('S1 base64', SJCL.codec.base64.fromBits(S1))
    console.log('S1 hex', SJCL.codec.hex.fromBits(S1))
    
    // ===== 步骤 2: 拼接 phone + S1 的 hex =====
    const phoneHex = SJCL.codec.hex.fromBits(SJCL.codec.utf8String.toBits(phone))
    console.log('phone hex', phoneHex)
    const phoneS1 = `${phoneHex}${SJCL.codec.hex.fromBits(S1)}`  // 字符串拼接
    const S1PhoneBits = SJCL.codec.hex.toBits(phoneS1)
    
    // ===== 步骤 3: 推导 S2 =====
    // S2 = PBKDF2(phone+S1, 盐值, 10000次, 256bits)
    const S2 = SJCL.misc.pbkdf2(S1PhoneBits, salt, count, length)
    console.log('S2 base64', SJCL.codec.base64.fromBits(S2))
    
    // ===== 步骤 4: 生成明文数据（包含随机变量）=====
    const ts = new Date().getTime().toString()  // ⚠️ 当前时间戳（每次不同）
    const rndkey = getRndStr(32)                 // ⚠️ 随机32位字符串（每次不同）
    const data = `${phone} ${SJCL.codec.base64.fromBits(S1)} ${ts} ${rndkey}`
    console.log('data', data)
    
    // ===== 步骤 5: 用 S2 加密明文，生成 A1 =====
    const A1 = aesgcmEncrypt(data, S2, 'utf8String', 'bits')
    console.log('A1', A1)
    
    return {
        A1,
        rndkey,
    }
}
```

---

### 3. 使用的随机数和时间戳

#### 3.1 时间戳 `ts`

**文件：** `src/utils/crypto.js` 第 61 行

```javascript
const ts = new Date().getTime().toString()
```

- **作用：** 防重放攻击（每次登录时间戳不同）
- **特点：** 每次调用都不同，无法预测

#### 3.2 随机密钥 `rndkey`

**文件：** `src/utils/crypto.js` 第 63 行

```javascript
const rndkey = getRndStr(32)
```

**`getRndStr` 实现（文件：`src/utils/utils.js`）：**

```javascript
export const getRndStr = len => {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
    let str = ''
    for (let i = 0; i < len; i++) {
        const pos = Math.floor(Math.random() * chars.length)
        str += chars[pos]
    }
    return str
}
```

- **作用：** 生成后续所有接口加密用的 AES 密钥
- **特点：** 
  - 32 位长度
  - 每次随机生成（包含大小写字母和数字）
  - 无法预测或反推

---

### 4. 明文数据格式

**文件：** `src/utils/crypto.js` 第 65 行

```javascript
const data = `${phone} ${SJCL.codec.base64.fromBits(S1)} ${ts} ${rndkey}`
```

**格式：** 四个字段用空格分隔
- 字段 1：手机号（如 `+8613800138000`）
- 字段 2：S1 的 base64 编码
- 字段 3：时间戳（如 `1736900000000`）
- 字段 4：rndkey（32位随机字符串）

**示例：**
```
+8613800138000 ABC123...base64... 1736900000000 aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1v
```

---

### 5. AES-GCM 加密

**文件：** `src/utils/crypto.js` 第 13-38 行

```javascript
export const aesgcmEncrypt = function (dataStr, key, dataEncode = 'utf8String', keyEncode = 'utf8String', ad = '', tag = '') {
    let keyBit
    if (keyEncode === 'bits') {
        keyBit = key
    } else {
        keyBit = SJCL.codec[keyEncode].toBits(key)
    }
    const aes = new SJCL.cipher.aes(keyBit)
    const dataBit = SJCL.codec[dataEncode].toBits(dataStr)
    
    const iv = IV  // 计数器 CTR 的初始值，12位 utf8 字符串（固定值）
    console.log('iv', iv)
    const ivBit = SJCL.codec.utf8String.toBits(iv)
    const adBit = SJCL.codec.utf8String.toBits(ad)
    const tlen = tag.length * 4
    
    const cipherBit = SJCL.mode.gcm.encrypt(aes, dataBit, ivBit, adBit, tlen)
    const cipherByte = SJCL.codec.bytes.fromBits(cipherBit)
    const ivByte = stringToBytes(iv)
    
    // 最终格式：IV(12字节) + 密文
    const totalArr = Array.from(ivByte).concat(Array.from(cipherByte))
    const totalBit = SJCL.codec.bytes.toBits(totalArr)
    const totalBase64 = SJCL.codec.base64.fromBits(totalBit)
    
    return totalBase64
}
```

**关键点：**
- 密钥：`S2`（PBKDF2 派生）
- 明文：`"${phone} ${S1_base64} ${ts} ${rndkey}"`
- IV：固定 12 位字符串（文件开头定义 `const IV = getRndStr(12)`）
- 输出：base64 编码（IV + 密文）

---

## 解密流程（decryptLoginTicket）

### 为什么需要解密？

当你有历史的 `A1` 票据，想要还原出当时生成时使用的 `rndkey`。

### 能否只用 phone + code + salt 反推？

**❌ 不能！**

原因：
- 虽然 `phone + code + salt` 可以推导出**相同的 S1、S2（密钥）**
- 但 `A1` 中加密的明文包含了：
  - `ts`：当时的时间戳（你不知道是什么时候）
  - `rndkey`：当时随机生成的（你不知道具体值）
- 只用 `phone + code + salt` 再次调用 `loginEncrypt`，会生成**新的 A1' 和 rndkey'**，不是历史那个

### 必须提供的条件

**✅ 必须有：** `A1 + phone + code + salt`

- `A1`：当时加密生成的票据
- `phone`、`code`、`salt`：用于推导相同的密钥 S2
- 有了 S2 就能解密 A1，从明文中提取 rndkey

---

### 解密实现

**完整代码流程：**

```javascript
/**
 * 从 A1 中解密还原 rndkey
 * 
 * @param {string} A1 - 登录时生成的加密票据
 * @param {string} phone - 手机号（完整格式，如 +8613800138000）
 * @param {string} code - 短信验证码
 * @param {string} salt - 盐值
 * @returns {Object} { phone, S1_base64, timestamp, rndkey, decryptedData }
 */
export const decryptLoginTicket = function (A1, phone, code, salt) {
    const count = 10000      // 迭代次数（与加密一致）
    const length = 32 * 8    // 输出长度为32个字节（与加密一致）
    
    // ===== 步骤 1: 推导 S1（与加密流程完全相同）=====
    // S1 = PBKDF2(验证码, 盐值, 10000次, 256bits)
    const S1 = SJCL.misc.pbkdf2(code, salt, count, length)
    const S1_base64 = SJCL.codec.base64.fromBits(S1)
    const S1_hex = SJCL.codec.hex.fromBits(S1)
    
    // ===== 步骤 2: 拼接 phone + S1（与加密流程完全相同）=====
    const phoneHex = SJCL.codec.hex.fromBits(SJCL.codec.utf8String.toBits(phone))
    const phoneS1 = `${phoneHex}${S1_hex}`
    const S1PhoneBits = SJCL.codec.hex.toBits(phoneS1)
    
    // ===== 步骤 3: 推导 S2（与加密流程完全相同）=====
    // S2 = PBKDF2(phone+S1, 盐值, 10000次, 256bits)
    const S2 = SJCL.misc.pbkdf2(S1PhoneBits, salt, count, length)
    
    // ===== 步骤 4: 用 S2 解密 A1 =====
    const decryptedData = aesgcmDecrypt(A1, S2, 'bits')
    
    // ===== 步骤 5: 解析明文数据 =====
    // 格式: `${phone} ${S1_base64} ${timestamp} ${rndkey}`
    const parts = decryptedData.split(' ')
    
    if (parts.length !== 4) {
        throw new Error('解密后的数据格式不正确')
    }
    
    return {
        phone: parts[0],        // 手机号
        S1_base64: parts[1],    // S1 的 base64
        timestamp: parts[2],    // 时间戳
        rndkey: parts[3],       // ✅ 这就是我们要找的 rndkey！
        decryptedData: decryptedData
    }
}
```

**AES-GCM 解密核心：**

```javascript
export const aesgcmDecrypt = function (encryptedBase64, key, keyEncode = 'bits') {
    // 1. 解码 base64
    const totalBit = SJCL.codec.base64.toBits(encryptedBase64)
    const totalBytes = SJCL.codec.bytes.fromBits(totalBit)
    
    // 2. 提取 IV（前 12 字节）和密文（剩余部分）
    const ivBytes = totalBytes.slice(0, 12)
    const cipherBytes = totalBytes.slice(12)
    
    // 3. 转换为 bits
    const ivBit = SJCL.codec.bytes.toBits(ivBytes)
    const cipherBit = SJCL.codec.bytes.toBits(cipherBytes)
    
    // 4. 准备密钥
    let keyBit = (keyEncode === 'bits') ? key : SJCL.codec[keyEncode].toBits(key)
    
    // 5. 解密
    const aes = new SJCL.cipher.aes(keyBit)
    const adBit = SJCL.codec.utf8String.toBits('')  // 附加数据为空
    const tlen = 0  // tag 长度
    const decryptedBit = SJCL.mode.gcm.decrypt(aes, cipherBit, ivBit, adBit, tlen)
    
    // 6. 转换为字符串
    const decryptedStr = SJCL.codec.utf8String.fromBits(decryptedBit)
    
    return decryptedStr
}
```

---

## 关键代码

### 1. 加密入口

**文件路径：** `src/apis/modules/uc/index.js:134-159`

```javascript
export const LoginSms = async data => {
    const { value, code, salt, aeCode, channel, inviteeId, activityId } = data
    const { A1, rndkey } = loginEncrypt(value, code, salt)

    try {
        const res = await post(`${baseUrl}/uc/v1/LoginSms`, {
            data: {
                salt,
                id: value,
                ticket: A1,
                aeCode: aeCode,
                channel: channel,
                inviteeId,
                activityId,
            },
            encrypt: 0,
        })

        return {
            rndkey,
            ...res,
        }
    } catch (err) {
        return Promise.reject(err)
    }
}
```

---

### 2. 加密核心

**文件路径：** `src/utils/crypto.js:40-73`

```javascript
export const loginEncrypt = function (phone, code, salt) {
    const count = 10000 // 迭代次数
    const length = 32 * 8 // 输出长度为32个字节
    const S1 = SJCL.misc.pbkdf2(code, salt, count, length)
    
    const phoneHex = SJCL.codec.hex.fromBits(SJCL.codec.utf8String.toBits(phone))
    const phoneS1 = `${phoneHex}${SJCL.codec.hex.fromBits(S1)}`
    const S1PhoneBits = SJCL.codec.hex.toBits(phoneS1)

    const S2 = SJCL.misc.pbkdf2(S1PhoneBits, salt, count, length)

    const ts = new Date().getTime().toString()
    const rndkey = getRndStr(32)
    const data = `${phone} ${SJCL.codec.base64.fromBits(S1)} ${ts} ${rndkey}`
    const A1 = aesgcmEncrypt(data, S2, 'utf8String', 'bits')
    
    return {
        A1,
        rndkey,
    }
}
```

---

### 3. AES-GCM 加密

**文件路径：** `src/utils/crypto.js:13-38`

```javascript
export const aesgcmEncrypt = function (dataStr, key, dataEncode = 'utf8String', keyEncode = 'utf8String', ad = '', tag = '') {
    let keyBit
    if (keyEncode === 'bits') {
        keyBit = key
    } else {
        keyBit = SJCL.codec[keyEncode].toBits(key)
    }
    const aes = new SJCL.cipher.aes(keyBit)
    const dataBit = SJCL.codec[dataEncode].toBits(dataStr)
    const iv = IV // 计数器CTR的初始值，12位utf8字符串
    const ivBit = SJCL.codec.utf8String.toBits(iv)
    const adBit = SJCL.codec.utf8String.toBits(ad)
    const tlen = tag.length * 4
    const cipherBit = SJCL.mode.gcm.encrypt(aes, dataBit, ivBit, adBit, tlen)
    const cipherByte = SJCL.codec.bytes.fromBits(cipherBit)
    const ivByte = stringToBytes(iv)
    const totalArr = Array.from(ivByte).concat(Array.from(cipherByte))
    const totalBit = SJCL.codec.bytes.toBits(totalArr)
    const totalBase64 = SJCL.codec.base64.fromBits(totalBit)
    return totalBase64
}
```

---

### 4. 随机字符串生成

**文件路径：** `src/utils/utils.js`

```javascript
export const getRndStr = len => {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
    let str = ''
    for (let i = 0; i < len; i++) {
        const pos = Math.floor(Math.random() * chars.length)
        str += chars[pos]
    }
    return str
}
```

---

### 5. 登录成功后 rndkey 的存储

**文件路径：** `src/views/login/CAPTCHA.vue:422-429`

```javascript
this.setSession(
    Object.assign(
        { rndkey },
        data?.result ?? {}
    )
)
```

**文件路径：** `src/store/modules/user.js:114-120`

```javascript
updateSession(state, { uin = '', rndKey = '', session = '' } = {}) {
    state.uin = uin
    state.rndKey = rndKey
    state.session = session
    localStorage.setItem(UIN, uin)
    localStorage.setItem(SESSION, session)
    localStorage.setItem(RND_KEY, rndKey)  // ← rndKey 落地到 localStorage
},
```

**注意：** `RND_KEY` 常量值是 `'rndKey'`（不是 `'rndkey'`）

---

## 完整示例

### 场景 1：正常登录（生成新的 A1 和 rndkey）

```javascript
import { loginEncrypt } from './src/utils/crypto.js'

const phone = '+8613800138000'
const code = '123456'        // 用户输入的验证码
const salt = 'abc123def456'  // 后端返回的 salt

// 生成加密票据
const { A1, rndkey } = loginEncrypt(phone, code, salt)

console.log('生成的 A1:', A1)
console.log('生成的 rndkey:', rndkey)

// 发送给后端
await LoginSms({
    value: phone,
    code: code,
    salt: salt,
    // ...
})

// 前端保存 rndkey
localStorage.setItem('rndKey', rndkey)
```

---

### 场景 2：从历史 A1 中还原 rndkey

```javascript
import { decryptLoginTicket } from './decryptLoginTicket.js'

// 假设你从抓包或日志中获取了这些值
const A1 = 'xyz789...'       // 历史的加密票据
const phone = '+8613800138000'
const code = '123456'        // 当时输入的验证码
const salt = 'abc123def456'  // 当时后端返回的 salt

try {
    const result = decryptLoginTicket(A1, phone, code, salt)
    
    console.log('✅ 解密成功！')
    console.log('还原的 rndkey:', result.rndkey)
    console.log('当时的时间戳:', result.timestamp)
    console.log('手机号:', result.phone)
    
    // 现在你可以用这个 rndkey 了
    localStorage.setItem('rndKey', result.rndkey)
    
} catch (error) {
    console.error('❌ 解密失败:', error.message)
}
```

---

## 加密 vs 解密对比表

| 步骤 | 加密（loginEncrypt） | 解密（decryptLoginTicket） | 是否相同 |
|------|---------------------|---------------------------|---------|
| 1 | `S1 = PBKDF2(code, salt, ...)` | `S1 = PBKDF2(code, salt, ...)` | ✅ 完全相同 |
| 2 | `phoneS1 = phoneHex + S1_hex` | `phoneS1 = phoneHex + S1_hex` | ✅ 完全相同 |
| 3 | `S2 = PBKDF2(phoneS1, salt, ...)` | `S2 = PBKDF2(phoneS1, salt, ...)` | ✅ 完全相同 |
| 4 | 生成明文：`phone S1 ts rndkey` | - | - |
| 5 | `A1 = aesgcmEncrypt(明文, S2)` | `明文 = aesgcmDecrypt(A1, S2)` | ⬅️ 互逆 |
| 6 | 返回 `{ A1, rndkey }` | 从明文解析出 `rndkey` | ✅ 得到相同的 rndkey |

---

## 流程图

### 加密流程

```
输入: phone, code, salt
  ↓
[步骤1] PBKDF2(code, salt) → S1
  ↓
[步骤2] phoneHex + S1_hex → phoneS1
  ↓
[步骤3] PBKDF2(phoneS1, salt) → S2
  ↓
[步骤4] 生成随机 rndkey (32位)
        生成时间戳 ts
        拼接明文: "phone S1_base64 ts rndkey"
  ↓
[步骤5] AES-GCM 加密(明文, S2) → A1
  ↓
输出: { A1, rndkey }
  ↓
发送给后端: ticket=A1
保存到前端: localStorage.setItem('rndKey', rndkey)
```

### 解密流程

```
输入: A1, phone, code, salt
  ↓
[步骤1] PBKDF2(code, salt) → S1 (与加密相同)
  ↓
[步骤2] phoneHex + S1_hex → phoneS1 (与加密相同)
  ↓
[步骤3] PBKDF2(phoneS1, salt) → S2 (与加密相同)
  ↓
[步骤4] AES-GCM 解密(A1, S2) → 明文
  ↓
[步骤5] 解析明文: "phone S1_base64 ts rndkey"
        提取 parts[3] → rndkey
  ↓
输出: { phone, S1_base64, timestamp, rndkey }
```

---

## 关键参数说明

### 输入参数

| 参数 | 来源 | 示例 | 说明 |
|------|------|------|------|
| `phone` | 用户输入 | `+8613800138000` | 完整手机号（含区号） |
| `code` | 用户输入 | `123456` | 短信验证码（6位数字） |
| `salt` | 后端返回 | `abc123def456` | 从 `WebCodeSend` 接口获取 |
| `A1` | 前端生成或历史记录 | `base64字符串` | 仅解密时需要 |

### 中间变量

| 变量 | 生成方式 | 说明 |
|------|---------|------|
| `S1` | `PBKDF2(code, salt, 10000, 256bits)` | 第一级派生密钥 |
| `S2` | `PBKDF2(phoneHex+S1_hex, salt, 10000, 256bits)` | 第二级派生密钥（用于加密） |
| `ts` | `new Date().getTime().toString()` | 当前时间戳（毫秒）⚠️ 每次不同 |
| `rndkey` | `getRndStr(32)` | 32位随机字符串 ⚠️ 每次不同 |

### 输出结果

| 字段 | 值 | 用途 |
|------|---|------|
| `A1` | base64 加密票据 | 发给后端（`ticket: A1`） |
| `rndkey` | 32位随机字符串 | 前端保存到 `localStorage.rndKey`，后续接口用它加密 |

---

## 为什么不能只用 phone + code + salt 反推 A1

### 问题根源

**文件路径：** `src/utils/crypto.js:61-65`

```javascript
const ts = new Date().getTime().toString()  // ⚠️ 时间戳：每次不同
const rndkey = getRndStr(32)                 // ⚠️ 随机字符串：每次不同
const data = `${phone} ${SJCL.codec.base64.fromBits(S1)} ${ts} ${rndkey}`
const A1 = aesgcmEncrypt(data, S2, 'utf8String', 'bits')
```

### 对比说明

| 已知条件 | 能推导出什么 | 不能推导出什么 |
|---------|------------|--------------|
| `phone + code + salt` | `S1`、`S2`（密钥） | 历史的 `ts`、历史的 `rndkey`、历史的 `A1` |
| `phone + code + salt` **再调用一次** | **新的** `A1'`、`rndkey'` | **当时的** `A1`、`rndkey` |
| `A1 + phone + code + salt` | `S1`、`S2`、**当时的 rndkey**（解密得到） | ✅ 这个可以！ |

### 示例说明

```javascript
// 第一次登录（2024年1月1日 10:00:00）
const result1 = loginEncrypt('+8613800138000', '123456', 'salt123')
// result1.A1 = 'AAAA...'
// result1.rndkey = 'aB3dE5fG...'
// result1.ts = '1704067200000'

// 第二次登录（2024年1月2日 15:30:00）
const result2 = loginEncrypt('+8613800138000', '123456', 'salt123')
// result2.A1 = 'BBBB...'  ← 不同！
// result2.rndkey = 'xY9zA1bC...'  ← 不同！
// result2.ts = '1704174600000'  ← 不同！

// 虽然 phone、code、salt 相同，但因为 ts 和 rndkey 每次随机，所以 A1 不同
```

**只有用历史的 A1 才能还原当时的 rndkey：**

```javascript
// 用第一次的 A1 还原第一次的 rndkey
const restored = decryptLoginTicket('AAAA...', '+8613800138000', '123456', 'salt123')
// restored.rndkey = 'aB3dE5fG...'  ← 还原成功！
// restored.timestamp = '1704067200000'
```

---

## rndKey 的后续用途

### 1. 存储到 localStorage

**文件路径：** `src/store/modules/user.js:114-120`

```javascript
updateSession(state, { uin = '', rndKey = '', session = '' } = {}) {
    state.uin = uin
    state.rndKey = rndKey
    state.session = session
    localStorage.setItem(UIN, uin)
    localStorage.setItem(SESSION, session)
    localStorage.setItem(RND_KEY, rndKey)  // ← 保存 rndKey
},
```

### 2. 后续接口使用 rndKey 加密请求

**文件路径：** `@fs-http/lib/http/FSH5Http/encryptInterceptors/LOGINEncryptInterceptor.ts:18-30`

```javascript
// 登录加密拦截器
config.headers['Content-Type'] = 'text/enc;ver=1'
if (config.method === 'get') {
    config.data = true
} else {
    const configData: string = JSON.stringify(config.data)
    const rndKeyKey: string = tradeEncFlag ? 'rndKey2' : ... || 'rndKey'
    const currentRndKey: string | null = localStorage.getItem(rndKeyKey)  // ← 取出 rndKey
    config.data = await new AESCrypto().AESEncrypt(configData, currentRndKey || '')  // ← 用 rndKey 加密
}
```

### 3. 后续接口使用 rndKey 解密响应

**文件路径：** `@fs-http/lib/http/FSH5Http/decryptInterceptors/LOGINDecryptInterceptor.ts:13-30`

```javascript
const isEncryptContentType = response.headers['content-type']?.includes('text/enc')
if (typeof response.data === 'string' && isEncryptContentType) {
    const key = tradeEncFlag ? 'rndKey2' : ... || 'rndKey'
    const rndKey = getFromLocalStorage(key, '')  // ← 取出 rndKey
    let responseData = response.data
    responseData = await new AESCrypto().AESDecrypt(responseData, rndKey)  // ← 用 rndKey 解密
    responseData = JSON.parse(responseData)
    response.data = responseData
}
```

---

## FAQ

### Q1: rndKey 会发给后端吗？

**A:** 不会直接发。rndKey 只在**登录握手时通过 A1 加密传输一次**，后续请求不再传输。后端通过 `session` 查找到对应的 rndKey。

### Q2: 后端怎么知道用哪个 rndKey 解密？

**A:** 
1. 登录时，后端解密 `A1` 得到 `rndkey`
2. 后端建立映射：`session → rndkey`
3. 后续请求只带 `session`（在请求头 `X-session`、`Access-Token` 等）
4. 后端用 `session` 查表得到对应的 `rndkey`，用它解密请求体

### Q3: 能否只用 phone + code + salt 推出历史的 rndKey？

**A:** ❌ 不能。因为：
- `ts`（时间戳）每次不同
- `rndkey` 每次随机生成
- 只有**加密后的 A1** 里保存了当时的 `ts` 和 `rndkey`
- 必须用 `A1 + phone + code + salt` 才能解密还原

### Q4: 为什么要用两层 PBKDF2（S1 → S2）？

**A:** 增强安全性：
- **S1**：从验证码派生，确保验证码参与密钥生成
- **S2**：再混合手机号，确保密钥与用户身份绑定
- 两层派生使得暴力破解难度指数级增加（10000 × 10000 次迭代）

### Q5: IV 是固定的吗？安全吗？

**A:** 
- **文件路径：** `src/utils/crypto.js:4`
- `const IV = getRndStr(12)` 是在**模块加载时生成一次**
- 在同一个页面会话期间，所有加密操作用同一个 IV
- 理论上每次加密应该用不同的 IV，但你们的实现是固定的（可能需要优化）

---

## 安全注意事项

1. **短信验证码是关键**：没有正确的 code，无法解密 A1
2. **rndKey 不应泄露**：它是后续所有接口的加密密钥
3. **session 不应泄露**：它能让别人用你的 rndKey
4. **解密工具仅用于调试**：不应用于绕过正常认证流程
5. **生产环境建议**：
   - 每次加密使用不同的 IV（而不是固定值）
   - 考虑定期轮换 rndKey
   - 对 A1 添加时间戳验证，防止重放攻击

---

## 相关文件索引

| 文件路径 | 作用 |
|---------|------|
| `src/apis/modules/uc/index.js:134-159` | `LoginSms` 接口入口 |
| `src/utils/crypto.js:40-73` | `loginEncrypt` 加密实现 |
| `src/utils/crypto.js:13-38` | `aesgcmEncrypt` AES-GCM 加密 |
| `src/utils/utils.js` | `getRndStr` 随机字符串生成 |
| `src/views/login/CAPTCHA.vue:384-429` | 登录页调用 `LoginSms` |
| `src/store/modules/user.js:114-120` | `updateSession` 存储 rndKey |
| `@fs-http/lib/http/FSH5Http/encryptInterceptors/LOGINEncryptInterceptor.ts` | 后续接口使用 rndKey 加密 |
| `@fs-http/lib/http/FSH5Http/decryptInterceptors/LOGINDecryptInterceptor.ts` | 后续接口使用 rndKey 解密 |
| `decryptLoginTicket.js` | A1 解密工具（本文档配套） |

---

## 总结

### 加密流程总结

1. **用户输入**：手机号 + 验证码
2. **后端下发**：salt
3. **前端生成**：
   - 随机 `rndkey`（32位）
   - 当前时间戳 `ts`
   - 推导 `S1`、`S2`（密钥）
   - 加密 A1（包含 rndkey）
4. **发送给后端**：`ticket: A1`
5. **前端保存**：`localStorage.rndKey = rndkey`
6. **后续接口**：用 `rndKey` 加密/解密所有 v1+ 接口

### 解密流程总结

1. **必须条件**：`A1 + phone + code + salt`
2. **推导密钥**：用相同算法得到 `S1`、`S2`
3. **解密 A1**：用 `S2` 解密得到明文
4. **提取 rndkey**：从明文的第 4 个字段取出

### 为什么需要 A1

- ❌ **不能**只用 `phone + code + salt` 反推历史的 rndkey
- ✅ **必须**有当时的 `A1` 才能还原当时的 rndkey
- 原因：`rndkey` 和 `ts` 是每次随机生成的，只存在于 `A1` 的密文中
