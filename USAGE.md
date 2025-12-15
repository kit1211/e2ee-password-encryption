# คู่มือการใช้งาน E2EE Password Encryption

## 📖 ภาพรวม

ระบบนี้แสดงวิธีการทำ End-to-End Encryption (E2EE) สำหรับ password authentication โดยใช้:
- **RSA-OAEP** สำหรับ asymmetric encryption
- **SHA-256** สำหรับ hash algorithm
- **AM E2EEA** library จาก i-Sprint

## 🎯 Use Case

ใช้ในกรณีที่ต้องการส่ง password จาก client ไป server อย่างปลอดภัย โดยที่:
1. Server ไม่สามารถเห็น password จริงๆ ในระหว่างการส่ง
2. ป้องกัน man-in-the-middle attacks
3. ป้องกัน replay attacks ด้วย server random

## 🔄 Flow การทำงานทั้งหมด

### 1. Pre-Authentication (Server)

```bash
bun src/preAuth.ts
```

**Server ทำอะไร:**
1. Generate RSA keypair (2048 bits)
2. Extract public key components (modulus, exponent)
3. Generate random session ID (UUID)
4. Generate server random (32 bytes)
5. บันทึกข้อมูลลง `session.json`

**Output ตัวอย่าง:**
```json
{
  "e2eeSid": "007728b8-b437-427a-ba65-bae7693b13e6",
  "pubKey": "aacf892248c913d7f6da0a89....,010001",
  "serverRandom": "1151a1303be9890dc8fcbe72...",
  "oaepHashAlgo": "SHA-256",
  "privateKey": "MII..."
}
```

### 2. Client-Side Encryption

```bash
bun src/encryptClient.ts "yourPassword"
```

**Client ทำอะไร:**
1. โหลด session data (จำลองการรับจาก server API)
2. สร้าง PIN block จาก password:
   - Format: `[0xC1][LENGTH][PASSWORD_BYTES][0xFF padding...]`
3. สร้าง message: `[0x01][PIN_BLOCK][SERVER_RANDOM]`
4. Encrypt ด้วย RSA-OAEP + random label
5. Format output: `"e2eeSid,label:encryptedHex"`

**Output ตัวอย่าง:**
```
007728b8-b437-427a-ba65-bae7693b13e6,077598783E1C1CCD65191998AFFA6029:647AAB97E77C62...
```

### 3. Server-Side Decryption & Verification

```bash
bun src/verifyServer.ts "encrypted_password_string"
```

**Server ทำอะไร:**
1. Parse encrypted password format
2. ตรวจสอบ e2eeSid ตรงกับ session หรือไม่
3. Decrypt ด้วย private key
4. Verify server random (ป้องกัน tampering)
5. Extract password จาก PIN block
6. ใช้ plain password เพื่อ verify กับ database

**Output ตัวอย่าง:**
```
🔓 Plain Password:
   yourPassword
```

## 🧪 ทดสอบระบบ

### ทดสอบแบบอัตโนมัติ (Demo)

```bash
bun src/app.ts
```

จะแสดง flow ทั้งหมดพร้อม visualization และ verification

### ทดสอบแบบ Manual

```bash
# Step 1: Generate session
bun src/preAuth.ts

# Step 2: Encrypt password
bun src/encryptClient.ts "myPassword123"

# Step 3: Copy encrypted password และ verify
bun src/verifyServer.ts "paste_encrypted_password_here"
```

## 📊 ตัวอย่างการทดสอบ

### Test Case 1: Password ธรรมดา
```bash
$ bun src/encryptClient.ts "password123"
# Output: encrypted string

$ bun src/verifyServer.ts "<encrypted_string>"
# Output: password123 ✅
```

### Test Case 2: Special Characters
```bash
$ bun src/encryptClient.ts "P@ssw0rd!#$%"
# Output: encrypted string

$ bun src/verifyServer.ts "<encrypted_string>"
# Output: P@ssw0rd!#$% ✅
```

### Test Case 3: ภาษาไทย (UTF-8)
```bash
$ bun src/encryptClient.ts "รหัสผ่านภาษาไทย"
# Output: encrypted string

$ bun src/verifyServer.ts "<encrypted_string>"
# Output: รหัสผ่านภาษาไทย ✅
```

### Test Case 4: Password ยาว
```bash
$ bun src/encryptClient.ts "VeryLongPasswordWith123!@#$%SpecialCharacters"
# Output: encrypted string

$ bun src/verifyServer.ts "<encrypted_string>"
# Output: VeryLongPasswordWith123!@#$%SpecialCharacters ✅
```

## 🔐 รายละเอียดทางเทคนิค

### Encrypted Password Format

```
<e2eeSid>,<label>:<encryptedHex>
│         │       │
│         │       └─ RSA-OAEP encrypted message (hex)
│         └───────── Random label for OAEP (32 hex chars)
└─────────────────── Session ID (UUID)
```

### Decrypted Message Structure

```
Byte Array: [0x01] [PIN_BLOCK] [SERVER_RANDOM]
             │      │           │
             │      │           └─ 32 bytes - server random (verify integrity)
             │      └───────────── Variable - PIN block with password
             └──────────────────── 1 byte - message type
```

### PIN Block Structure

```
Byte Array: [0xC1] [LENGTH] [PASSWORD_BYTES...] [0xFF padding...]
             │      │        │                   │
             │      │        │                   └─ Padding to multiple of 8
             │      │        └───────────────────── UTF-8 encoded password
             │      └────────────────────────────── Password length (1 byte)
             └───────────────────────────────────── PIN block header
```

## 🛡️ Security Features

1. **RSA-OAEP Encryption**
   - ใช้ OAEP padding แทน PKCS#1 v1.5 (ปลอดภัยกว่า)
   - Random label ต่อครั้ง (ทำให้ encrypt password เดียวกันได้ output ต่างกัน)

2. **Server Random**
   - Generate ใหม่ทุก session
   - ถูก encrypt ไปพร้อมกับ password
   - ตรวจสอบตอน decrypt เพื่อ verify integrity

3. **Session-based**
   - แต่ละ session มี RSA keypair ใหม่
   - Private key เก็บเฉพาะฝั่ง server
   - Session มี expiration time (แนะนำ 5-10 นาที)

4. **UTF-8 Support**
   - รองรับ password ทุกภาษา
   - ใช้ TextEncoder/TextDecoder

## 💡 Integration กับระบบจริง

### Backend API (Express/Fastify/Bun)

```typescript
// POST /api/pre-auth
async function preAuth(req: Request) {
  // Run preAuth.ts logic
  // Return session data (excluding privateKey)
  return {
    e2eeSid: "...",
    pubKey: "...",
    serverRandom: "...",
    oaepHashAlgo: "SHA-256"
  };
}

// POST /api/login
async function login(req: Request) {
  const { username, password: encryptedPassword } = await req.json();
  
  // Run verifyServer.ts logic
  const plainPassword = await decryptPassword(encryptedPassword);
  
  // Verify with database
  const user = await db.getUserByUsername(username);
  const isValid = await bcrypt.compare(plainPassword, user.passwordHash);
  
  if (isValid) {
    return { token: generateJWT(user) };
  } else {
    throw new Error("Invalid credentials");
  }
}
```

### Frontend (React/Vue/Vanilla JS)

```javascript
// 1. Get pre-auth data
const preAuthResponse = await fetch('/api/pre-auth', { method: 'POST' });
const { e2eeSid, pubKey, serverRandom, oaepHashAlgo } = await preAuthResponse.json();

// 2. Encrypt password
import ame2eea from './ame2eea.js';
const encryptedPassword = ame2eea.encryptPinForAM(
  e2eeSid,
  pubKey,
  serverRandom,
  password,
  oaepHashAlgo
);

// 3. Login
const loginResponse = await fetch('/api/login', {
  method: 'POST',
  body: JSON.stringify({ username, password: encryptedPassword })
});
```

## 🐛 Troubleshooting

### Error: "session.json not found"
```bash
# Solution: Run preAuth.ts first
bun src/preAuth.ts
```

### Error: "E2EE Session ID mismatch"
```bash
# Solution: Generate new session
bun src/preAuth.ts
# Then encrypt again
bun src/encryptClient.ts "password"
```

### Error: "Server random mismatch"
```bash
# Cause: Session data ไม่ตรงกัน หรือ encrypted password ถูก modify
# Solution: Generate session ใหม่และ encrypt ใหม่
```

## 📚 เพิ่มเติม

- **ame2eea.js**: Library จาก i-Sprint สำหรับ AccessMatrix E2EE
- **Web Crypto API**: Built-in browser/Bun API สำหรับ cryptographic operations
- **RSA-OAEP**: Optimal Asymmetric Encryption Padding
- **SHA-256**: Secure Hash Algorithm 256-bit

## ⚠️ ข้อควรระวัง

**Script นี้เป็นตัวอย่างสำหรับการทดสอบเท่านั้น**

สำหรับ production:
1. ใช้ database/Redis แทน `session.json`
2. ตั้งค่า session timeout
3. ใช้ HTTPS
4. Implement rate limiting
5. เก็บ password เป็น hash (bcrypt/argon2)
6. Validate input ทุกครั้ง
7. ใช้ secure random number generator
8. Implement proper error handling และ logging

