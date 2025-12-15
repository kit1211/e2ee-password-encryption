/**
 * Verify Server Script
 * Decrypt encrypted password และ verify ด้วย Web Crypto API
 */

interface SessionData {
    e2eeSid: string;
    pubKey: string;
    serverRandom: string;
    oaepHashAlgo: string;
    privateKey: string;
}

/**
 * แปลง hex string เป็น Uint8Array
 */
function hexToBytes(hex: string): Uint8Array {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
    }
    return bytes;
}

/**
 * แปลง base64 string เป็น ArrayBuffer
 */
function base64ToArrayBuffer(base64: string): ArrayBuffer {
    const binaryString = atob(base64);
    const bytes = new Uint8Array(binaryString.length);
    for (let i = 0; i < binaryString.length; i++) {
        bytes[i] = binaryString.charCodeAt(i);
    }
    return bytes.buffer;
}

/**
 * Load session data from file
 */
async function loadSession(): Promise<SessionData> {
    const file = Bun.file("session.json");
    if (!(await file.exists())) {
        throw new Error("session.json not found. Please run 'bun src/preAuth.ts' first.");
    }
    return await file.json();
}

/**
 * Import private key from base64 PKCS8 format
 */
async function importPrivateKey(privateKeyBase64: string): Promise<CryptoKey> {
    const privateKeyBuffer = base64ToArrayBuffer(privateKeyBase64);

    return await crypto.subtle.importKey(
        "pkcs8",
        privateKeyBuffer,
        {
            name: "RSA-OAEP",
            hash: "SHA-256",
        },
        true,
        ["decrypt"]
    );
}

/**
 * Parse encrypted password format: "e2eeSid,label:encryptedHex"
 */
function parseEncryptedPassword(encryptedPassword: string): {
    e2eeSid: string;
    label: string;
    encryptedHex: string;
} {
    const parts = encryptedPassword.split(",");
    if (parts.length < 2) {
        throw new Error("Invalid encrypted password format");
    }

    const e2eeSid = parts[0]!;
    const encryptedPart = parts[1]!;

    const [label, encryptedHex] = encryptedPart.split(":");
    if (!label || !encryptedHex) {
        throw new Error("Invalid encrypted data format");
    }

    return { e2eeSid, label, encryptedHex };
}

/**
 * Decrypt RSA-OAEP encrypted data
 */
async function decryptOAEP(
    encryptedHex: string,
    labelHex: string,
    privateKey: CryptoKey
): Promise<Uint8Array> {
    const encryptedBytes = hexToBytes(encryptedHex);
    const labelBytes = hexToBytes(labelHex);

    // Ensure we have proper ArrayBuffer for Web Crypto API
    const labelBuffer = labelBytes.buffer.slice(labelBytes.byteOffset, labelBytes.byteOffset + labelBytes.byteLength) as ArrayBuffer;
    const encryptedBuffer = encryptedBytes.buffer.slice(encryptedBytes.byteOffset, encryptedBytes.byteOffset + encryptedBytes.byteLength) as ArrayBuffer;

    const decrypted = await crypto.subtle.decrypt(
        {
            name: "RSA-OAEP",
            label: labelBuffer,
        },
        privateKey,
        encryptedBuffer
    );

    return new Uint8Array(decrypted);
}

/**
 * Extract password from decrypted message
 * Format: [0x01][PIN_BLOCK][SERVER_RANDOM]
 * PIN_BLOCK format: [0xC1][LENGTH][PIN_BYTES...][0xFF padding...]
 */
function extractPassword(
    decrypted: Uint8Array,
    expectedServerRandom: string
): string {
    console.log(`   Decrypted data length: ${decrypted.length} bytes`);

    // Check message format
    if (decrypted[0] !== 0x01) {
        throw new Error(`Invalid message format. Expected 0x01, got 0x${decrypted[0]!.toString(16)}`);
    }
    console.log("   ✓ Message format valid (0x01)");

    // Extract components
    const serverRandomLength = 32; // 32 bytes
    const pinBlockEnd = decrypted.length - serverRandomLength;

    if (pinBlockEnd < 1) {
        throw new Error("Decrypted message too short");
    }

    const pinBlock = decrypted.slice(1, pinBlockEnd);
    const serverRandomBytes = decrypted.slice(pinBlockEnd);

    console.log(`   PIN block length: ${pinBlock.length} bytes`);
    console.log(`   Server random length: ${serverRandomBytes.length} bytes`);

    // Verify server random
    const receivedServerRandom = Array.from(serverRandomBytes)
        .map((b) => b!.toString(16).padStart(2, "0"))
        .join("");

    console.log(`   Expected server random: ${expectedServerRandom.substring(0, 32)}...`);
    console.log(`   Received server random: ${receivedServerRandom.substring(0, 32)}...`);

    if (receivedServerRandom !== expectedServerRandom) {
        throw new Error("Server random mismatch! Possible tampering detected.");
    }
    console.log("   ✓ Server random verified");

    // Parse PIN block: [0xC1][LENGTH][PIN_BYTES...]
    if (pinBlock[0] !== 0xc1) {
        throw new Error(`Invalid PIN block header. Expected 0xC1, got 0x${pinBlock[0]!.toString(16)}`);
    }
    console.log("   ✓ PIN block header valid (0xC1)");

    const pinLength = pinBlock[1]!;
    console.log(`   PIN length: ${pinLength} bytes`);

    if (pinLength > pinBlock.length - 2) {
        throw new Error("Invalid PIN length");
    }

    const pinBytes = pinBlock.slice(2, 2 + pinLength);

    // Convert bytes to string
    const password = new TextDecoder().decode(pinBytes);

    console.log("   ✓ Password extracted successfully");

    return password;
}

/**
 * Main function: Decrypt and verify password
 */
async function verifyPassword(encryptedPassword: string): Promise<void> {
    console.log("📖 กำลังโหลด session data...");

    // Load session
    const session = await loadSession();
    console.log("✅ Session loaded");

    console.log("\n🔓 กำลัง decrypt password...");

    // Parse encrypted password
    let e2eeSid: string, label: string, encryptedHex: string;
    try {
        ({ e2eeSid, label, encryptedHex } = parseEncryptedPassword(encryptedPassword));
    } catch (error) {
        console.error("\n❌ Invalid encrypted password format!");
        console.error("   Expected format: \"<e2eeSid>,<label>:<encryptedHex>\"");
        console.error("   Example: \"uuid-here,32hexchars:512hexchars...\"");
        throw new Error("Invalid encrypted password format. Please check the input.");
    }

    console.log(`   E2EE SID: ${e2eeSid}`);
    console.log(`   Label: ${label.substring(0, 32)}...`);
    console.log(`   Encrypted data: ${encryptedHex.substring(0, 32)}...`);

    // Verify e2eeSid
    if (e2eeSid !== session.e2eeSid) {
        throw new Error("E2EE Session ID mismatch!");
    }
    console.log("   ✓ E2EE Session ID verified");

    // Import private key
    console.log("\n🔑 กำลัง import private key...");
    const privateKey = await importPrivateKey(session.privateKey);
    console.log("✅ Private key imported");

    // Decrypt
    console.log("\n🔐 กำลัง decrypt RSA-OAEP...");
    const decrypted = await decryptOAEP(encryptedHex, label, privateKey);
    console.log("✅ Decryption successful");

    // Extract password
    console.log("\n📝 กำลัง extract password...");
    const password = extractPassword(decrypted, session.serverRandom);

    console.log("\n✨ Verification Complete!");
    console.log("\n🔓 Plain Password:");
    console.log(`   ${password}`);
}

/**
 * Main
 */
async function main(): Promise<void> {
    const encryptedPassword = process.argv[2];

    if (!encryptedPassword) {
        console.error("❌ Error: Encrypted password required");
        console.log("\nUsage: bun src/verifyServer.ts <encrypted_password>");
        console.log('Example: bun src/verifyServer.ts "uuid,label:encryptedHex"');
        process.exit(1);
    }

    try {
        await verifyPassword(encryptedPassword);
    } catch (error) {
        console.error("\n❌ Verification failed:", error);
        process.exit(1);
    }
}

// Run
main();

