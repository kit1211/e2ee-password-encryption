/**
 * Pre-Authentication Script
 * Generate RSA keypair, server random, และ session data สำหรับ E2EE
 */

import { randomUUID } from "crypto";

interface SessionData {
    e2eeSid: string;
    pubKey: string;
    serverRandom: string;
    oaepHashAlgo: string;
    privateKey: string;
}

/**
 * แปลง ArrayBuffer เป็น hex string
 */
function arrayBufferToHex(buffer: ArrayBuffer): string {
    return Array.from(new Uint8Array(buffer))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
}

/**
 * แปลง ArrayBuffer เป็น base64 string
 */
function arrayBufferToBase64(buffer: ArrayBuffer): string {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]!);
    }
    return btoa(binary);
}

/**
 * Extract modulus และ exponent จาก RSA public key
 */
async function extractPublicKeyComponents(publicKey: CryptoKey): Promise<{ modulus: string; exponent: string }> {
    // Export public key เป็น SPKI format
    const exported = await crypto.subtle.exportKey("spki", publicKey);
    const exportedBytes = new Uint8Array(exported);

    // Parse SPKI structure เพื่อหา modulus และ exponent
    // SPKI structure: SEQUENCE { algorithm, publicKey BIT STRING }
    // RSA Public Key: SEQUENCE { modulus INTEGER, exponent INTEGER }

    // ค้นหา BIT STRING ที่เก็บ public key
    let offset = 0;

    // Skip SEQUENCE tag และ length
    if (exportedBytes[offset] === 0x30) {
        offset++;
        let length: number = exportedBytes[offset]!;
        if (length & 0x80) {
            const numBytes = length & 0x7f;
            offset += numBytes + 1;
        } else {
            offset++;
        }
    }

    // Skip algorithm identifier SEQUENCE
    if (exportedBytes[offset] === 0x30) {
        offset++;
        let length: number = exportedBytes[offset]!;
        if (length & 0x80) {
            const numBytes = length & 0x7f;
            offset += numBytes + 1;
        } else {
            offset++;
        }
        offset += length;
    }

    // BIT STRING tag
    if (exportedBytes[offset] === 0x03) {
        offset++;
        let length: number = exportedBytes[offset]!;
        if (length & 0x80) {
            const numBytes = length & 0x7f;
            let len = 0;
            for (let i = 0; i < numBytes; i++) {
                len = (len << 8) | exportedBytes[offset + 1 + i]!;
            }
            offset += numBytes + 1;
            length = len;
        } else {
            offset++;
        }

        // Skip unused bits (always 0 for RSA)
        offset++;
    }

    // ตอนนี้ offset ชี้ไปที่ RSA Public Key SEQUENCE
    // SEQUENCE { modulus INTEGER, exponent INTEGER }

    if (exportedBytes[offset] !== 0x30) {
        throw new Error("Invalid RSA public key structure");
    }
    offset++;

    // Skip SEQUENCE length
    let seqLength: number = exportedBytes[offset]!;
    if (seqLength & 0x80) {
        const numBytes = seqLength & 0x7f;
        offset += numBytes + 1;
    } else {
        offset++;
    }

    // Read modulus INTEGER
    if (exportedBytes[offset] !== 0x02) {
        throw new Error("Expected INTEGER tag for modulus");
    }
    offset++;

    let modulusLength: number = exportedBytes[offset]!;
    if (modulusLength & 0x80) {
        const numBytes = modulusLength & 0x7f;
        let len = 0;
        for (let i = 0; i < numBytes; i++) {
            len = (len << 8) | exportedBytes[offset + 1 + i]!;
        }
        offset += numBytes + 1;
        modulusLength = len;
    } else {
        offset++;
    }

    // Skip leading zero if present (for positive numbers)
    const modulusOffset = exportedBytes[offset] === 0x00 ? offset + 1 : offset;
    const actualModulusLength: number = exportedBytes[offset] === 0x00 ? modulusLength - 1 : modulusLength;

    const modulusBytes = exportedBytes.slice(modulusOffset, modulusOffset + actualModulusLength);
    const modulus = Array.from(modulusBytes)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");

    offset += modulusLength;

    // Read exponent INTEGER
    if (exportedBytes[offset] !== 0x02) {
        throw new Error("Expected INTEGER tag for exponent");
    }
    offset++;

    let exponentLength: number = exportedBytes[offset]!;
    if (exponentLength & 0x80) {
        const numBytes = exponentLength & 0x7f;
        let len = 0;
        for (let i = 0; i < numBytes; i++) {
            len = (len << 8) | exportedBytes[offset + 1 + i]!;
        }
        offset += numBytes + 1;
        exponentLength = len;
    } else {
        offset++;
    }

    const exponentBytes = exportedBytes.slice(offset, offset + exponentLength);
    const exponent = Array.from(exponentBytes)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");

    return { modulus, exponent };
}

/**
 * Generate server random (32 bytes)
 */
function generateServerRandom(): string {
    const randomBytes = new Uint8Array(32);
    crypto.getRandomValues(randomBytes);
    return Array.from(randomBytes)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
}

/**
 * Main function: Generate pre-authentication data
 */
async function preAuth(): Promise<void> {
    console.log("🔐 กำลัง generate RSA keypair...");

    // Generate RSA-2048 keypair
    const keypair = await crypto.subtle.generateKey(
        {
            name: "RSA-OAEP",
            modulusLength: 2048,
            publicExponent: new Uint8Array([0x01, 0x00, 0x01]), // 65537
            hash: "SHA-256",
        },
        true,
        ["encrypt", "decrypt"]
    );

    console.log("✅ RSA keypair generated");

    // Extract modulus และ exponent
    console.log("🔍 กำลัง extract public key components...");
    const { modulus, exponent } = await extractPublicKeyComponents(keypair.publicKey);
    const pubKey = `${modulus},${exponent}`;

    console.log(`✅ Modulus length: ${modulus.length / 2} bytes`);
    console.log(`✅ Exponent: ${exponent}`);

    // Generate server random
    console.log("🎲 กำลัง generate server random...");
    const serverRandom = generateServerRandom();
    console.log(`✅ Server random: ${serverRandom.substring(0, 16)}...`);

    // Generate e2eeSid
    const e2eeSid = randomUUID();
    console.log(`✅ E2EE Session ID: ${e2eeSid}`);

    // Export private key
    console.log("🔑 กำลัง export private key...");
    const privateKeyBuffer = await crypto.subtle.exportKey("pkcs8", keypair.privateKey);
    const privateKeyBase64 = arrayBufferToBase64(privateKeyBuffer);
    console.log("✅ Private key exported");

    // Create session data
    const sessionData: SessionData = {
        e2eeSid,
        pubKey,
        serverRandom,
        oaepHashAlgo: "SHA-256",
        privateKey: privateKeyBase64,
    };

    // Save to file
    console.log("💾 กำลังบันทึก session data...");
    await Bun.write("session.json", JSON.stringify(sessionData, null, 2));
    console.log("✅ บันทึก session.json เรียบร้อย");

    console.log("\n📋 Session Data:");
    console.log(`   E2EE SID: ${sessionData.e2eeSid}`);
    console.log(`   Public Key: ${pubKey.substring(0, 50)}...`);
    console.log(`   Server Random: ${serverRandom.substring(0, 32)}...`);
    console.log(`   Hash Algorithm: ${sessionData.oaepHashAlgo}`);
    console.log("\n✨ Pre-authentication complete!");
}

// Run
preAuth().catch((error) => {
    console.error("❌ Error:", error);
    process.exit(1);
});

