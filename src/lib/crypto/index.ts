/**
 * E2EE (End-to-End Encryption for Authentication)
 * Main encryption functions for password protection
 * Converted from ame2eea namespace in ame2eea.js
 */

import type { ByteArray, HexString, HashAlgorithm, EncryptionResult } from './types';
import { str2bin, hexDecode } from './utils';
import { oaep } from './rsa';

/**
 * Normalize hash algorithm name to standard format
 */
function hashStandard(algo?: string): HashAlgorithm {
    if (typeof algo === 'undefined' || algo === '' || algo == null) {
        return 'SHA-1';
    }

    switch (algo) {
        case 'SHA1':
            return 'SHA-1';
        case 'SHA2-224':
        case 'SHA224':
            return 'SHA-224';
        case 'SHA2-256':
        case 'SHA256':
            return 'SHA-256';
        case 'SHA2-384':
        case 'SHA384':
            return 'SHA-384';
        case 'SHA2-512':
        case 'SHA512':
            return 'SHA-512';
        default:
            return algo as HashAlgorithm;
    }
}

/**
 * Create PIN block structure
 * Format: [0xC1][LENGTH][PIN_BYTES...][0xFF padding to 8-byte boundary]
 */
function createPINBlock(pin: ByteArray): ByteArray {
    const block: ByteArray = [];
    let index = 0;

    block[0] = 0xc1; // PIN block header
    index++;

    block[1] = pin.length; // PIN length
    index++;

    // Add PIN bytes
    for (let i = 0; i < pin.length; i++, index++) {
        block[index] = pin[i]!;
    }

    // Pad to 8-byte boundary with 0xFF
    while (index % 8) {
        block[index] = 0xff;
        index++;
    }

    return block;
}

/**
 * Format PIN message for encryption
 * Format: [0x01][PIN_BLOCK][SERVER_RANDOM]
 */
function formatPINMessage(pin: string, serverRandom: HexString): ByteArray {
    const message: ByteArray = [];
    let index = 0;

    message[0] = 0x01; // Message type
    index++;

    const pinBytes = str2bin(pin);
    const pinBlock = createPINBlock(pinBytes);
    const serverRandomBytes = hexDecode(serverRandom);

    return message.concat(pinBlock, serverRandomBytes);
}

/**
 * Format encryption result
 * @param e2eeSid E2EE session ID
 * @param encryptedPassword Encrypted password (label:ciphertext)
 * @param changePinData Optional change PIN data (for password change)
 * @returns Formatted result string
 */
function formatEncryptionResult(
    e2eeSid: string,
    encryptedPassword: string,
    changePinData: string
): EncryptionResult {
    let result = e2eeSid + ',' + encryptedPassword;
    if (changePinData.length > 0) {
        result = result + ',' + changePinData;
    }
    return result;
}

/**
 * Encrypt PIN/password
 * @param publicKey Public key in format "modulus,exponent" (hex strings)
 * @param serverRandom Server random (hex string)
 * @param pin PIN/password to encrypt
 * @param oaepHashAlgo OAEP hash algorithm (default: SHA-1)
 * @returns Encrypted result in format "label:ciphertext"
 */
export function encryptPin(
    publicKey: string,
    serverRandom: HexString,
    pin: string,
    oaepHashAlgo?: string
): string {
    const hashAlgo = hashStandard(oaepHashAlgo);
    const [modulus, exponent] = publicKey.split(',', 2);

    const message = formatPINMessage(pin, serverRandom);

    try {
        const encrypted = oaep.encryptAndGenLabel(modulus!, exponent!, message, hashAlgo);
        return encrypted;
    } catch (err) {
        console.error('Exception when encrypting using RSA-OAEP, msg=' + err);
        throw err;
    }
}

/**
 * Encrypt PIN for change password operation
 * @param publicKey Public key in format "modulus,exponent" (hex strings)
 * @param serverRandom Server random (hex string)
 * @param oldPin Current PIN/password
 * @param newPin New PIN/password
 * @param oaepHashAlgo OAEP hash algorithm (default: SHA-1)
 * @returns Encrypted result in format "label:ciphertext"
*/
export function encryptChangePin(
    publicKey: string,
    serverRandom: HexString,
    oldPin: string,
    newPin: string,
    oaepHashAlgo?: string
): string {
    const hashAlgo = hashStandard(oaepHashAlgo);
    const [modulus, exponent] = publicKey.split(',', 2);

    // Format message for change password: [0x02][OLD_PIN_BLOCK][NEW_PIN_BLOCK][SERVER_RANDOM]
    const message: ByteArray = [];
    message[0] = 0x02; // Change password message type

    const oldPinBytes = str2bin(oldPin);
    const oldPinBlock = createPINBlock(oldPinBytes);

    const newPinBytes = str2bin(newPin);
    const newPinBlock = createPINBlock(newPinBytes);

    const serverRandomBytes = hexDecode(serverRandom);

    const fullMessage = message.concat(oldPinBlock, newPinBlock, serverRandomBytes);

    try {
        const encrypted = oaep.encryptAndGenLabel(modulus!, exponent!, fullMessage, hashAlgo);
        return encrypted;
    } catch (err) {
        console.error('Exception when encrypting using RSA-OAEP, msg=' + err);
        throw err;
    }
}

/**
 * Encrypt PIN for AccessMatrix authentication
 * Main function used by the application
 * 
 * @param e2eeSid E2EE session ID
 * @param publicKey Public key in format "modulus,exponent" (hex strings)
 * @param serverRandom Server random (hex string)
 * @param pin PIN/password to encrypt
 * @param oaepHashAlgo OAEP hash algorithm (default: SHA-1)
 * @returns Encrypted result in format "e2eeSid,label:ciphertext"
 */
export function encryptPinForAM(
    e2eeSid: string,
    publicKey: string,
    serverRandom: HexString,
    pin: string,
    oaepHashAlgo?: string
): EncryptionResult {
    const encrypted = encryptPin(publicKey, serverRandom, pin, oaepHashAlgo);
    return formatEncryptionResult(e2eeSid, encrypted, '');
}

/**
 * Encrypt change PIN for AccessMatrix
 * Used for password change operation
 * 
 * @param e2eeSid E2EE session ID
 * @param publicKey Public key in format "modulus,exponent" (hex strings)
 * @param serverRandom Server random (hex string)
 * @param oldPin Current PIN/password
 * @param newPin New PIN/password
 * @param oaepHashAlgo OAEP hash algorithm (default: SHA-1)
 * @returns Encrypted result with both old and new passwords
*/
export function encryptChangePinForAM(
    e2eeSid: string,
    publicKey: string,
    serverRandom: HexString,
    oldPin: string,
    newPin: string,
    oaepHashAlgo?: string
): EncryptionResult {
    const encryptedNew = encryptPin(publicKey, serverRandom, newPin, oaepHashAlgo);
    const encryptedChange = encryptChangePin(publicKey, serverRandom, oldPin, newPin, oaepHashAlgo);
    return formatEncryptionResult(e2eeSid, encryptedNew, encryptedChange);
}

