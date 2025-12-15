# E2EE Password Encryption Demo

ระบบ End-to-End Encryption (E2EE) สำหรับ password authentication โดยใช้ RSA-OAEP encryption

## 📁 โครงสร้างไฟล์

```
src/
├── lib/
│   └── ame2eea.js          # AM E2EEA encryption library
├── preAuth.ts              # Generate RSA keypair และ session data
├── encryptClient.ts        # Encrypt password (client-side)
├── verifyServer.ts         # Decrypt และ verify password (server-side)
└── app.ts                  # Demo script ทั้งหมด
```

## 🚀 วิธีใช้งาน

### วิธีที่ 1: ทดสอบทั้งหมดอัตโนมัติ

```bash
bun src/app.ts
```

### วิธีที่ 2: ทดสอบแบบ step-by-step

#### Step 1: Generate RSA keypair และ session data

```bash
bun src/preAuth.ts
```

Output: สร้างไฟล์ `session.json` ที่มี:
- `e2eeSid` - E2EE Session ID
- `pubKey` - Public key (modulus,exponent)
- `serverRandom` - Server random (hex string)
- `oaepHashAlgo` - Hash algorithm (SHA-256)
- `privateKey` - Private key (base64 PKCS8)

#### Step 2: Encrypt password (Client-side)

```bash
bun src/encryptClient.ts "mypassword123"
```

Output: Encrypted password ในรูปแบบ `"e2eeSid,label:encryptedHex"`

#### Step 3: Verify password (Server-side)

```bash
bun src/verifyServer.ts "<encrypted_password>"
```

Output: Decrypted plain password

## 🔐 การทำงาน

```
┌─────────────────────────────────────────────────────────────────┐
│                    E2EE Authentication Flow                      │
└─────────────────────────────────────────────────────────────────┘

1. PRE-AUTHENTICATION (Server)
   ├── Generate RSA-2048 keypair
   ├── Generate server random (32 bytes)
   ├── Create session ID (UUID)
   └── Return: { e2eeSid, pubKey, serverRandom, oaepHashAlgo }

2. CLIENT-SIDE ENCRYPTION
   ├── Get session data from server
   ├── Encrypt password with public key (RSA-OAEP)
   │   ├── Format: [0x01][PIN_BLOCK][SERVER_RANDOM]
   │   │   └── PIN_BLOCK: [0xC1][LENGTH][PASSWORD_BYTES][PADDING]
   │   └── Add random label for OAEP
   └── Return: "e2eeSid,label:encryptedHex"

3. SERVER-SIDE DECRYPTION
   ├── Parse encrypted password format
   ├── Decrypt with private key (RSA-OAEP)
   ├── Verify server random (prevent replay attacks)
   ├── Extract password from PIN block
   └── Verify with stored password hash
```

## 🔧 Technical Details

### Encryption Algorithm
- **RSA Key Size**: 2048 bits
- **Padding**: RSA-OAEP
- **Hash Algorithm**: SHA-256
- **Random Label**: 16 bytes (generated per encryption)

### Message Format

**Encrypted Password**: `"<e2eeSid>,<label>:<encryptedHex>"`

**Decrypted Message**: `[0x01][PIN_BLOCK][SERVER_RANDOM]`
- Byte 0: Message type (0x01)
- PIN Block: Variable length
- Server Random: 32 bytes

**PIN Block**: `[0xC1][LENGTH][PASSWORD_BYTES][0xFF padding...]`
- Byte 0: PIN block header (0xC1)
- Byte 1: Password length
- Bytes 2+: Password bytes
- Padding: 0xFF until length is multiple of 8

### Security Features

1. **End-to-End Encryption**: Password ถูก encrypt ก่อนส่งผ่าน network
2. **Server Random**: ป้องกัน replay attacks
3. **Session-based**: แต่ละ session มี keypair ใหม่
4. **Random Label**: เพิ่ม randomness ให้กับ OAEP padding

## 📝 ตัวอย่างการใช้งาน

```bash
# 1. Generate session
$ bun src/preAuth.ts
🔐 กำลัง generate RSA keypair...
✅ RSA keypair generated
...
✅ บันทึก session.json เรียบร้อย

# 2. Encrypt password
$ bun src/encryptClient.ts "mySecretPassword"
📖 กำลังโหลด session data...
✅ Session loaded
🔒 กำลัง encrypt password...
✅ Encryption successful!

📦 Encrypted Password:
abc123...,def456...:789abc...

# 3. Verify password
$ bun src/verifyServer.ts "abc123...,def456...:789abc..."
📖 กำลังโหลด session data...
✅ Session loaded
...
✅ Password extracted and server random verified

🔓 Plain Password:
   mySecretPassword
```

## 🛠️ Requirements

- Bun runtime (v1.0+)
- TypeScript support (built-in with Bun)

## 📚 Dependencies

ใช้ built-in APIs ของ Bun เท่านั้น:
- Web Crypto API (`crypto.subtle`)
- Bun file I/O (`Bun.file`, `Bun.write`)
- ไม่ต้องติดตั้ง external packages

## 🔒 Security Notes

⚠️ **สำหรับการทดสอบเท่านั้น** - ใน production ควร:

1. ใช้ Redis/Database แทน `session.json`
2. ตั้งค่า session expiration time
3. ใช้ HTTPS สำหรับ API communication
4. Validate และ sanitize input ทุกครั้ง
5. เก็บ password เป็น hash (bcrypt/argon2) แทน plain text
6. ใช้ rate limiting และ brute-force protection

## 📄 License

Based on AM E2EEA library by i-Sprint
