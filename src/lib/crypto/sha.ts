/**
 * SHA hashing functions wrapper
 * Uses jssha library for SHA-1, SHA-224, SHA-256, SHA-384, SHA-512
 */

import jsSHA from 'jssha';
import type { ByteArray, HexString } from './types';

/**
 * Convert byte array to hex string
 */
function byteArrayToHex(bytes: ByteArray): HexString {
    return bytes.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Convert hex string to byte array
 */
function hexToByteArray(hex: HexString): ByteArray {
    const bytes: ByteArray = [];
    for (let i = 0; i < hex.length; i += 2) {
        bytes.push(parseInt(hex.substring(i, i + 2), 16));
    }
    return bytes;
}

/**
 * SHA-1 hash function
 * @param data Byte array to hash
 * @returns SHA-1 hash as byte array (20 bytes)
 */
export function sha1(data: ByteArray): ByteArray {
    const hexInput = byteArrayToHex(data);
    const shaObj = new jsSHA('SHA-1', 'HEX');
    shaObj.update(hexInput);
    const hash = shaObj.getHash('HEX');
    return hexToByteArray(hash);
}

/**
 * SHA-224 hash function
 * @param data Byte array to hash
 * @returns SHA-224 hash as byte array (28 bytes)
 */
export function sha224(data: ByteArray): ByteArray {
    const hexInput = byteArrayToHex(data);
    const shaObj = new jsSHA('SHA-224', 'HEX');
    shaObj.update(hexInput);
    const hash = shaObj.getHash('HEX');
    return hexToByteArray(hash);
}

/**
 * SHA-256 hash function
 * @param data Byte array to hash
 * @returns SHA-256 hash as byte array (32 bytes)
 */
export function sha256(data: ByteArray): ByteArray {
    const hexInput = byteArrayToHex(data);
    const shaObj = new jsSHA('SHA-256', 'HEX');
    shaObj.update(hexInput);
    const hash = shaObj.getHash('HEX');
    return hexToByteArray(hash);
}

/**
 * SHA-384 hash function
 * @param data Byte array to hash
 * @returns SHA-384 hash as byte array (48 bytes)
 */
export function sha384(data: ByteArray): ByteArray {
    const hexInput = byteArrayToHex(data);
    const shaObj = new jsSHA('SHA-384', 'HEX');
    shaObj.update(hexInput);
    const hash = shaObj.getHash('HEX');
    return hexToByteArray(hash);
}

/**
 * SHA-512 hash function
 * @param data Byte array to hash
 * @returns SHA-512 hash as byte array (64 bytes)
 */
export function sha512(data: ByteArray): ByteArray {
    const hexInput = byteArrayToHex(data);
    const shaObj = new jsSHA('SHA-512', 'HEX');
    shaObj.update(hexInput);
    const hash = shaObj.getHash('HEX');
    return hexToByteArray(hash);
}

