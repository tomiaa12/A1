import SJCL from 'sjcl'
console.log(SJCL,"SJCL");
// 必须先设置全局对象，因为 codecBytes 和 hkdf 依赖它
window.sjcl = SJCL

import('sjcl/core/codecBytes')
import('sjcl/core/hkdf')

export default SJCL
