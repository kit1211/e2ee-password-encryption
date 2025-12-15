/**
 * Utility functions for cryptographic operations
 * Converted from amUtil namespace in ame2eea.js
 */

import type { ByteArray, HexString } from './types';
import { BigInteger } from './biginteger';

/**
 * Convert string to byte array (UTF-8 encoded)
 */
export function str2bin(str: string): ByteArray {
    const bin: ByteArray = [];
    const encoded = unescape(encodeURIComponent(str));
    for (let i = 0; i < encoded.length; i++) {
        bin[i] = encoded.charCodeAt(i) & 255;
    }
    return bin;
}

/**
 * Convert byte array to string (UTF-8 decoded)
 */
export function bin2str(bin: ByteArray): string {
    let str = '';
    for (let i = 0; i < bin.length; i++) {
        str = str + String.fromCharCode(bin[i]!);
    }
    return decodeURIComponent(escape(str));
}

/**
 * Decode hex string to byte array
 */
export function hexDecode(hex: HexString): ByteArray {
    let wrt = 0;
    let rd = 0;
    const tmp: ByteArray = [0];
    const space = ' ';
    let ch = 0;

    while (rd < hex.length) {
        if (hex.charCodeAt(rd) === space.charCodeAt(0)) {
            ++rd;
            continue;
        }
        ch = (hexToNib(hex.charCodeAt(rd)) << 4) + hexToNib(hex.charCodeAt(rd + 1));
        if (wrt >= tmp.length) {
            tmp.push(ch);
        } else {
            tmp[wrt] = ch;
        }
        ++wrt;
        rd += 2;
    }
    return tmp;
}

/**
 * Convert hex character to nibble (4 bits)
 */
function hexToNib(h: number): number {
    if (h >= 65 && h <= 70) {
        return h - 55;
    }
    if (h >= 97 && h <= 102) {
        return h - 87;
    } else {
        return h - 48;
    }
}

/**
 * Encode byte array to hex string
 */
export function hexEncode(data: ByteArray): HexString {
    const ctr = 0;
    const result: string[] = [];
    for (let i = 0; i < data.length; i++) {
        result[i] = addHex(data[i]!);
    }
    return result.join('');
}

/**
 * Convert byte to hex string
 */
function addHex(val: number): string {
    let x = (val >>> 4) & 15;
    if (x > 9) {
        x += 55;
    } else {
        x += 48;
    }
    let s = String.fromCharCode(x);
    x = val & 15;
    if (x > 9) {
        x += 55;
    } else {
        x += 48;
    }
    s = s + String.fromCharCode(x);
    return s;
}

/**
 * Parse BigInteger from string
 */
export function parseBigInt(str: string, radix: number): BigInteger {
    return new BigInteger(str, radix);
}

/**
 * XOR two byte arrays
 */
export function xor(a: ByteArray, b: ByteArray): ByteArray {
    const result: ByteArray = [];
    if (a.length !== b.length) {
        throw new Error('XOR failure: two binaries have different lengths');
    }
    for (let i = 0; i < a.length; i++) {
        result[i] = a[i]! ^ b[i]!;
    }
    return result;
}

/**
 * Generate random byte array
 */
export function generateRandom(length: number): ByteArray {
    const a: ByteArray = [];
    for (let i = 0; i < length; i++) {
        a[i] = Math.floor(256 * Math.random());
    }
    return a;
}

/**
 * Zero-pad string to specified length
 */
export function zeroPad(str: string, length: number): string {
    let result = str;
    while (result.length < length) {
        result = '0' + result;
    }
    return result;
}

/**
 * Convert integer to byte array
 */
export function int2bin(num: number, length: number): ByteArray {
    const bin: ByteArray = [];
    for (let i = length - 1; i >= 0; i--) {
        bin[length - 1 - i] = (num >>> (i * 8)) & 255;
    }
    return bin;
}

/**
 * PKCS#7 Type 1 padding
 */
export function pkcs7Type1(data: ByteArray, blockSize: number): ByteArray {
    let padLength = 0;
    if (data.length < blockSize) {
        padLength = blockSize - data.length;
    } else {
        padLength = blockSize - (data.length % blockSize);
    }
    const padding: ByteArray = [];
    for (let i = 1; i <= padLength; i++) {
        padding[i - 1] = padLength & 255;
    }
    return data.concat(padding);
}

/**
 * Get PKCS#7 padding count
 */
export function pkcs7GetPaddingCount(data: ByteArray, blockSize: number): number {
    const padByte = data[data.length - 1]!;
    if (padByte > data.length || padByte === 0) {
        throw new Error('pad block corrupted');
    }
    for (let i = 1; i <= padByte; i++) {
        if (data[data.length - i]! !== padByte) {
            throw new Error('pad block corrupted');
        }
    }
    return padByte;
}

/**
 * Secure random number generator using ARC4
 */
export class SecureRandom {
    private rng_state: Arcfour | null = null;
    private rng_pool: number[] | null = null;
    private rng_pptr = 0;
    private readonly rng_psize = 256;

    constructor() {
        this.initRNG();
    }

    private initRNG(): void {
        if (this.rng_pool == null) {
            this.rng_pool = [];
            this.rng_pptr = 0;

            // Initialize pool with random values
            while (this.rng_pptr < this.rng_psize) {
                const t = Math.floor(65536 * Math.random());
                this.rng_pool[this.rng_pptr++] = t >>> 8;
                this.rng_pool[this.rng_pptr++] = t & 255;
            }
            this.rng_pptr = 0;
            this.rng_seed_time();
        }
    }

    private rng_seed_int(x: number): void {
        if (this.rng_pool) {
            let idx = this.rng_pptr++;
            this.rng_pool[idx] = (this.rng_pool[idx] ?? 0) ^ (x & 255);
            idx = this.rng_pptr++;
            this.rng_pool[idx] = (this.rng_pool[idx] ?? 0) ^ ((x >> 8) & 255);
            idx = this.rng_pptr++;
            this.rng_pool[idx] = (this.rng_pool[idx] ?? 0) ^ ((x >> 16) & 255);
            idx = this.rng_pptr++;
            this.rng_pool[idx] = (this.rng_pool[idx] ?? 0) ^ ((x >> 24) & 255);
        }
        if (this.rng_pptr >= this.rng_psize) {
            this.rng_pptr -= this.rng_psize;
        }
    }

    private rng_seed_time(): void {
        this.rng_seed_int(new Date().getTime());
    }

    private rng_get_byte(): number {
        if (this.rng_state == null) {
            this.rng_seed_time();
            this.rng_state = new Arcfour();
            this.rng_state.init(this.rng_pool!);
            for (this.rng_pptr = 0; this.rng_pptr < this.rng_pool!.length; ++this.rng_pptr) {
                this.rng_pool![this.rng_pptr] = 0;
            }
            this.rng_pptr = 0;
        }
        return this.rng_state.next();
    }

    nextBytes(ba: number[]): void {
        for (let i = 0; i < ba.length; ++i) {
            let byte = this.rng_get_byte();
            // Ensure first byte doesn't have high bit set
            while (i === 0 && (byte & 128) !== 0) {
                byte = this.rng_get_byte();
            }
            ba[i] = byte;
        }
    }
}

/**
 * ARC4 (Arcfour) stream cipher for random number generation
 */
class Arcfour {
    private i = 0;
    private j = 0;
    private S: number[] = [];

    init(key: number[]): void {
        let i: number, j: number, t: number;
        for (i = 0; i < 256; ++i) {
            this.S[i] = i;
        }
        j = 0;
        for (i = 0; i < 256; ++i) {
            j = (j + this.S[i]! + key[i % key.length]!) & 255;
            t = this.S[i]!;
            this.S[i] = this.S[j]!;
            this.S[j] = t;
        }
        this.i = 0;
        this.j = 0;
    }

    next(): number {
        let t: number;
        this.i = (this.i + 1) & 255;
        this.j = (this.j + this.S[this.i]!) & 255;
        t = this.S[this.i]!;
        this.S[this.i] = this.S[this.j]!;
        this.S[this.j] = t;
        return this.S[(t + this.S[this.i]!) & 255]!;
    }
}

