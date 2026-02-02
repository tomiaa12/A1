/**
 * 登录票据解密工具
 * 用于从 A1 中解密还原 rndkey
 * 
 * 使用方法:
 * const { decryptLoginTicket } = require('./decryptLoginTicket.js')
 * 
 * const result = decryptLoginTicket(A1, phone, code, salt)
 * console.log('rndkey:', result.rndkey)
 */

import SJCL from './sjcl.js'

/**
 * AES-GCM 解密
 * @param {string} encryptedBase64 - 加密后的 base64 字符串（A1）
 * @param {*} key - 密钥 S2（bits 格式）
 * @param {string} keyEncode - 密钥编码方式，默认 'bits'
 * @returns {string} 解密后的明文字符串
 */
const aesgcmDecrypt = function (encryptedBase64, key, keyEncode = 'bits') {
    // 1. 解码 base64 得到总的 bits
    const totalBit = SJCL.codec.base64.toBits(encryptedBase64)
    const totalBytes = SJCL.codec.bytes.fromBits(totalBit)
    
    // 2. 提取 IV（前 12 字节）和密文（剩余部分）
    const ivBytes = totalBytes.slice(0, 12)
    const cipherBytes = totalBytes.slice(12)
    
    // 3. 转换为 bits
    const ivBit = SJCL.codec.bytes.toBits(ivBytes)
    const cipherBit = SJCL.codec.bytes.toBits(cipherBytes)
    
    // 4. 准备密钥
    let keyBit
    if (keyEncode === 'bits') {
        keyBit = key
    } else {
        keyBit = SJCL.codec[keyEncode].toBits(key)
    }
    
    // 5. 创建 AES 实例并解密
    const aes = new SJCL.cipher.aes(keyBit)
    const adBit = SJCL.codec.utf8String.toBits('') // 附加数据为空
    const tlen = 0 // tag 长度
    
    const decryptedBit = SJCL.mode.gcm.decrypt(aes, cipherBit, ivBit, adBit, tlen)
    
    // 6. 转换为 UTF8 字符串
    const decryptedStr = SJCL.codec.utf8String.fromBits(decryptedBit)
    
    return decryptedStr
}

/**
 * 从 A1 中解密还原 rndkey
 * 
 * 完全按照 src/utils/crypto.js 中 loginEncrypt 的逻辑反向推导
 * 
 * loginEncrypt 加密流程：
 * 1. S1 = PBKDF2(code, salt, 10000, 256bits)
 * 2. phoneS1 = phoneHex + S1_hex
 * 3. S2 = PBKDF2(phoneS1_bits, salt, 10000, 256bits)
 * 4. data = `${phone} ${S1_base64} ${ts} ${rndkey}`
 * 5. A1 = aesgcmEncrypt(data, S2, 'utf8String', 'bits')
 * 
 * decryptLoginTicket 解密流程：
 * 1. S1 = PBKDF2(code, salt, 10000, 256bits)  ← 同加密
 * 2. phoneS1 = phoneHex + S1_hex              ← 同加密
 * 3. S2 = PBKDF2(phoneS1_bits, salt, 10000, 256bits)  ← 同加密
 * 4. data = aesgcmDecrypt(A1, S2)             ← 解密 A1
 * 5. 从 data 中提取 rndkey                     ← 解析明文
 * 
 * @param {string} A1 - 登录时生成的加密票据
 * @param {string} phone - 手机号（完整格式，如 +8613800138000）
 * @param {string} code - 短信验证码
 * @param {string} salt - 盐值
 * @returns {Object} { phone, S1_base64, timestamp, rndkey, decryptedData }
 */
export const decryptLoginTicket = function (A1, phone, code, salt) {
    console.log('========== 开始解密登录票据 ==========')
    console.log('A1:', A1)
    console.log('phone:', phone)
    console.log('code:', code)
    console.log('salt:', salt)
    console.log('=====================================')
    
    // 参数验证
    if (!A1 || typeof A1 !== 'string') {
        return { error: 'A1 参数无效或为空' }
    }
    if (!phone || typeof phone !== 'string') {
        return { error: 'phone 参数无效或为空' }
    }
    if (!code || typeof code !== 'string') {
        return { error: 'code 参数无效或为空' }
    }
    if (!salt || typeof salt !== 'string') {
        return { error: 'salt 参数无效或为空' }
    }
    
    // 完全按照 loginEncrypt 的参数
    const count = 10000 // 迭代次数（与加密一致）
    const length = 32 * 8 // 输出长度为32个字节（与加密一致）
    
    try {
        // 步骤 1: 推导 S1 (与 loginEncrypt 的第 47 行一致)
        console.log('\n[步骤 1] 推导 S1...')
        console.log('  - PBKDF2(code, salt, 10000, 256bits)')
        const S1 = SJCL.misc.pbkdf2(code, salt, count, length)
        const S1_base64 = SJCL.codec.base64.fromBits(S1)
        const S1_hex = SJCL.codec.hex.fromBits(S1)
        console.log('  ✓ S1 (base64):', S1_base64)
        console.log('  ✓ S1 (hex):', S1_hex)
        
        // 步骤 2: 拼接 phone + S1 的 hex（与 loginEncrypt 的第 53-56 行一致）
        console.log('\n[步骤 2] 拼接 phone + S1...')
        const phoneHex = SJCL.codec.hex.fromBits(SJCL.codec.utf8String.toBits(phone))
        console.log('  ✓ phone (hex):', phoneHex)
        
        const phoneS1 = `${phoneHex}${SJCL.codec.hex.fromBits(S1)}`
        const S1PhoneBits = SJCL.codec.hex.toBits(phoneS1)
        console.log('  ✓ phoneS1 (hex):', phoneS1.substring(0, 60) + '...')
        
        // 步骤 3: 推导 S2（与 loginEncrypt 的第 58 行一致）
        console.log('\n[步骤 3] 推导 S2...')
        console.log('  - PBKDF2(S1PhoneBits, salt, 10000, 256bits)')
        const S2 = SJCL.misc.pbkdf2(S1PhoneBits, salt, count, length)
        const S2_base64 = SJCL.codec.base64.fromBits(S2)
        console.log('  ✓ S2 (base64):', S2_base64)
        
        // 步骤 4: 用 S2 解密 A1（逆向 loginEncrypt 的第 67 行）
        console.log('\n[步骤 4] 用 S2 解密 A1...')
        console.log('  - aesgcmDecrypt(A1, S2, \'bits\')')
        const decryptedData = aesgcmDecrypt(A1, S2, 'bits')
        console.log('  ✓ 解密后的完整数据:', decryptedData)
        
        // 步骤 5: 解析明文数据（对应 loginEncrypt 的第 65 行格式）
        // 格式: `${phone} ${SJCL.codec.base64.fromBits(S1)} ${ts} ${rndkey}`
        console.log('\n[步骤 5] 解析数据...')
        const parts = decryptedData.split(' ')
        
        if (parts.length !== 4) {
            return { error: `A1 解密后的数据格式不正确，可能是 A1、code 或 salt 错误` }
        }
        
        const result = {
            error: null,              // 成功时 error 为 null
            phone: parts[0],          // 手机号
            S1_base64: parts[1],      // S1 的 base64
            timestamp: parts[2],      // 时间戳
            rndkey: parts[3],         // 这就是我们要找的 rndkey！
            decryptedData: decryptedData
        }
        
        console.log('\n========== 解密成功 ✅ ==========')
        console.log('📱 手机号:', result.phone)
        console.log('⏰ 时间戳:', result.timestamp)
        console.log('🔑 rndkey:', result.rndkey)
        console.log('📄 S1 (base64):', result.S1_base64)
        console.log('📦 完整数据:', result.decryptedData)
        console.log('=====================================\n')
        
        // 验证：提取出的 S1_base64 应该与我们推导的 S1 一致
        if (result.S1_base64 === S1_base64) {
            console.log('✅ 验证通过：提取的 S1 与推导的 S1 一致')
        } else {
            console.warn('⚠️  警告：提取的 S1 与推导的 S1 不一致')
            console.warn('  提取的:', result.S1_base64)
            console.warn('  推导的:', S1_base64)
        }
        
        return result
        
    } catch (error) {
        console.error('\n========== 解密失败 ❌ ==========')
        console.error('错误信息:', error.message)
        console.error('错误堆栈:', error.stack)
        console.error('=====================================\n')
        
        // 根据错误信息判断哪个参数有问题
        let errorMsg = 'A1 解密失败，请检查 A1、code 或 salt 是否正确'
        if (error.message.includes('ccm: tag doesn\'t match')) {
            errorMsg = 'A1 解密失败：密钥错误，可能是 code 或 salt 不正确'
        } else if (error.message.includes('codec')) {
            errorMsg = 'A1 格式错误，请检查 A1 参数'
        }
        
        return { 
            error: errorMsg,
            errorDetail: error.message
        }
    }
}

/**
 * 使用示例
 */
export const example = () => {
    console.log(`
使用示例:
---------

import { decryptLoginTicket } from './decryptLoginTicket.js'

// 准备数据
const A1 = 'xxx...'  // 从 LoginSms 请求中获取的 ticket
const phone = '+8613800138000'
const code = '123456'  // 短信验证码
const salt = 'abc123'  // 从后端获取的 salt

try {
    const result = decryptLoginTicket(A1, phone, code, salt)
    
    console.log('✅ 解密成功！')
    console.log('rndkey:', result.rndkey)
    console.log('timestamp:', result.timestamp)
    console.log('完整数据:', result.decryptedData)
    
    // 现在你可以用 result.rndkey 了
    localStorage.setItem('rndKey', result.rndkey)
    
} catch (error) {
    console.error('❌ 解密失败:', error.message)
}

注意事项:
---------
1. 必须提供正确的短信验证码 (code)，否则无法解密
2. phone 格式必须与加密时一致（包括区号）
3. salt 必须与加密时使用的 salt 相同
4. 此工具仅用于调试和验证，不应用于绕过正常认证流程
    `)
}
