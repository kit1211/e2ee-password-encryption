/**
 * BigInteger implementation สำหรับ RSA operations
 * 
 * ไลบรารีสำหรับจัดการตัวเลขขนาดใหญ่ (arbitrary-precision integer) 
 * ใช้สำหรับการเข้ารหัส RSA โดยเก็บตัวเลขเป็น array ของ digits ในระบบ radix พิเศษ
 * 
 * ดัดแปลงจาก Tom Wu's RSA implementation
 * Copyright (c) 2003-2005 Tom Wu
 * All Rights Reserved.
 * BSD License - ดู license ต้นฉบับใน ame2eea.js
 */

// ค่าคงที่ระดับ module
let dbits: number;                          // จำนวน bits ต่อหนึ่ง digit (28 bits)
const BI_FP = 52;                           // Floating point exponent bias
const canary = 244837814094590;             // ตัวเลขสำหรับตรวจสอบความสามารถของ browser
const j_lm = (canary & 16777215) === 15715070;

/**
 * คลาส BigInteger - แทนตัวเลขจำนวนเต็มขนาดใหญ่ที่มีความแม่นยำไม่จำกัด
 * 
 * โครงสร้างภายใน:
 * - เก็บ digits ในฐาน 2^DB (โดยที่ DB = 28 bits ต่อ digit)
 * - Array indices [0..t-1] เก็บค่า digits
 * - s = เครื่องหมาย (-1 สำหรับลบ, 0 สำหรับศูนย์หรือบวก)
 * - t = จำนวน digits ที่ใช้งาน
 */
export class BigInteger {
    [index: number]: number;    // Array แบบ dynamic สำหรับเก็บ digits
    t: number = 0;              // จำนวน digits (ความยาว)
    s: number = 0;              // เครื่องหมาย: -1=ลบ, 0=ศูนย์หรือบวก

    // ค่าคงที่ของระบบ digit (initialize ใน constructor จาก prototype)
    DB!: number;    // Digit bits (28)
    DM!: number;    // Digit mask (2^28 - 1)
    DV!: number;    // Digit value (2^28)
    FV!: number;    // Float value (2^52)
    F1!: number;    // Float shift 1 (52 - 28 = 24)
    F2!: number;    // Float shift 2 (2*28 - 52 = 4)

    // ค่าคงที่ static แทนเลข 0 และ 1
    static ZERO: BigInteger;
    static ONE: BigInteger;

    constructor(value?: any, radix?: any, c?: any) {
        // กำหนดค่าคงที่ของระบบ digit
        this.DB = dbits;
        this.DM = (1 << dbits) - 1;
        this.DV = 1 << dbits;
        this.FV = Math.pow(2, BI_FP);
        this.F1 = BI_FP - dbits;
        this.F2 = 2 * dbits - BI_FP;

        if (value != null) {
            if (typeof value === 'number') {
                this.fromNumber(value, radix, c);
            } else {
                // byte array หรือ string
                if (radix == null && typeof value !== 'string') {
                    this.fromString(value, 256); // byte array
                } else {
                    this.fromString(value, radix);
                }
            }
        }
    }

    // am (add-multiply) - คำนวณ w[j..j+n] += this[i..i+n] * x + carry
    // ใช้ am3 (Karatsuba) สำหรับ 28-bit digits
    am(startIdx: number, multiplier: number, dest: BigInteger | number[], destIdx: number, carry: number, count: number): number {
        // แยก multiplier เป็น 2 ส่วน (14 bits ล่าง + 14 bits บน = 28 bits รวม)
        const multiplierLow = multiplier & 16383;
        const multiplierHigh = multiplier >> 14;
        
        while (--count >= 0) {
            const digitLow = (this[startIdx] ?? 0) & 16383;
            const digitHigh = (this[startIdx++] ?? 0) >> 14;
            const crossProduct = multiplierHigh * digitLow + digitHigh * multiplierLow;
            const product = multiplierLow * digitLow + ((crossProduct & 16383) << 14) + (dest as any)[destIdx] + carry;
            carry = (product >> 28) + (crossProduct >> 14) + multiplierHigh * digitHigh;
            (dest as any)[destIdx++] = product & 268435455; // 28 bits mask
        }
        return carry;
    }

    // คัดลอกค่าไปยัง BigInteger อื่น
    copyTo(result: BigInteger): void {
        for (let i = this.t - 1; i >= 0; --i) {
            result[i] = this[i]!;
        }
        result.t = this.t;
        result.s = this.s;
    }

    // แปลง integer ธรรมดาเป็น BigInteger
    fromInt(value: number): void {
        this.t = 1;
        this.s = value < 0 ? -1 : 0;
        if (value > 0) {
            this[0] = value;
        } else if (value < -1) {
            this[0] = value + this.DV;
        } else {
            this.t = 0;
        }
    }

    // แปลง string หรือ byte array เป็น BigInteger
    // รองรับหลายฐาน: 2, 4, 8, 16, 32, 256
    fromString(input: string | number[], radix?: number): void {
        // กำหนด bits ต่อ character ตามฐาน
        let bitsPerChar: number;
        if (radix === 16) {
            bitsPerChar = 4;
        } else if (radix === 8) {
            bitsPerChar = 3;
        } else if (radix === 256) {
            bitsPerChar = 8;  // byte array
        } else if (radix === 2) {
            bitsPerChar = 1;
        } else if (radix === 32) {
            bitsPerChar = 5;
        } else if (radix === 4) {
            bitsPerChar = 2;
        } else {
            this.fromRadix(input as string, radix);
            return;
        }

        this.t = 0;
        this.s = 0;
        let pos = typeof input === 'string' ? input.length : input.length;
        let isNegative = false;
        let shiftAmount = 0;  // bits ที่ shift ไปแล้ว

        // อ่านจากขวาไปซ้าย (little-endian)
        while (--pos >= 0) {
            let digitValue: number;
            
            if (bitsPerChar === 8) {
                digitValue = typeof input === 'string' 
                    ? input.charCodeAt(pos) & 255 
                    : (input[pos] ?? 0) & 255;
            } else {
                digitValue = intAt(input as string, pos);
            }

            if (digitValue < 0) {
                if (typeof input === 'string' && input.charAt(pos) === '-') {
                    isNegative = true;
                }
                continue;
            }
            
            isNegative = false;
            
            // เพิ่ม digit
            if (shiftAmount === 0) {
                this[this.t++] = digitValue;
            } else if (shiftAmount + bitsPerChar > this.DB) {
                // ข้าม digit boundary
                const prevIdx = this.t - 1;
                this[prevIdx] = (this[prevIdx] ?? 0) | ((digitValue & ((1 << (this.DB - shiftAmount)) - 1)) << shiftAmount);
                this[this.t++] = digitValue >> (this.DB - shiftAmount);
            } else {
                const prevIdx = this.t - 1;
                this[prevIdx] = (this[prevIdx] ?? 0) | (digitValue << shiftAmount);
            }
            
            shiftAmount += bitsPerChar;
            if (shiftAmount >= this.DB) {
                shiftAmount -= this.DB;
            }
        }

        // byte array: ตรวจสอบ sign bit
        if (bitsPerChar === 8 && ((input as any)[0] & 128) !== 0) {
            this.s = -1;
            if (shiftAmount > 0) {
                const lastIdx = this.t - 1;
                this[lastIdx] = (this[lastIdx] ?? 0) | (((1 << (this.DB - shiftAmount)) - 1) << shiftAmount);
            }
        }
        
        this.clamp();
        
        if (isNegative) {
            BigInteger.ZERO.subTo(this, this);
        }
    }

    // ลบ leading zeros (normalization)
    clamp(): void {
        const signMask = this.s & this.DM;
        while (this.t > 0 && this[this.t - 1] === signMask) {
            --this.t;
        }
    }

    // Digit left shift - เลื่อนทั้ง digits ซ้าย (เทียบเท่าคูณด้วย radix^n)
    dlShiftTo(digitCount: number, result: BigInteger): void {
        let i: number;
        for (i = this.t - 1; i >= 0; --i) {
            result[i + digitCount] = this[i]!;
        }
        for (i = digitCount - 1; i >= 0; --i) {
            result[i] = 0;
        }
        result.t = this.t + digitCount;
        result.s = this.s;
    }

    // Digit right shift - เลื่อนทั้ง digits ขวา (เทียบเท่าหารด้วย radix^n)
    drShiftTo(digitCount: number, result: BigInteger): void {
        for (let i = digitCount; i < this.t; ++i) {
            result[i - digitCount] = this[i]!;
        }
        result.t = Math.max(this.t - digitCount, 0);
        result.s = this.s;
    }

    // Bit left shift - เลื่อน bits ซ้าย n positions
    lShiftTo(bitCount: number, result: BigInteger): void {
        const bitsInDigit = bitCount % this.DB;
        const complementBits = this.DB - bitsInDigit;
        const bitMask = (1 << complementBits) - 1;
        const digitShift = Math.floor(bitCount / this.DB);
        let carry = (this.s << bitsInDigit) & this.DM;
        let i: number;

        for (i = this.t - 1; i >= 0; --i) {
            result[i + digitShift + 1] = (this[i]! >> complementBits) | carry;
            carry = (this[i]! & bitMask) << bitsInDigit;
        }
        for (i = digitShift - 1; i >= 0; --i) {
            result[i] = 0;
        }
        result[digitShift] = carry;
        result.t = this.t + digitShift + 1;
        result.s = this.s;
        result.clamp();
    }

    // Bit right shift - เลื่อน bits ขวา n positions
    rShiftTo(bitCount: number, result: BigInteger): void {
        result.s = this.s;
        const digitShift = Math.floor(bitCount / this.DB);
        if (digitShift >= this.t) {
            result.t = 0;
            return;
        }
        const bitsInDigit = bitCount % this.DB;
        const complementBits = this.DB - bitsInDigit;
        const bitMask = (1 << bitsInDigit) - 1;
        result[0] = (this[digitShift] ?? 0) >> bitsInDigit;

        for (let i = digitShift + 1; i < this.t; ++i) {
            const destIdx = i - digitShift - 1;
            result[destIdx] = (result[destIdx] ?? 0) | (((this[i] ?? 0) & bitMask) << complementBits);
            result[i - digitShift] = (this[i] ?? 0) >> bitsInDigit;
        }
        if (bitsInDigit > 0) {
            const lastIdx = this.t - digitShift - 1;
            result[lastIdx] = (result[lastIdx] ?? 0) | ((this.s & bitMask) << complementBits);
        }
        result.t = this.t - digitShift;
        result.clamp();
    }

    // การลบ: result = this - other
    subTo(other: BigInteger, result: BigInteger): void {
        let pos = 0;
        let borrow = 0;
        const minLength = Math.min(other.t, this.t);

        // ลบ digits ที่ทั้งสองตัวมี
        while (pos < minLength) {
            borrow += this[pos]! - other[pos]!;
            result[pos++] = borrow & this.DM;
            borrow >>= this.DB;  // propagate borrow
        }

        if (other.t < this.t) {
            // this ยาวกว่า other
            borrow -= other.s;
            while (pos < this.t) {
                borrow += this[pos]!;
                result[pos++] = borrow & this.DM;
                borrow >>= this.DB;
            }
            borrow += this.s;
        } else {
            // other ยาวกว่าหรือเท่ากับ this
            borrow += this.s;
            while (pos < other.t) {
                borrow -= other[pos]!;
                result[pos++] = borrow & this.DM;
                borrow >>= this.DB;
            }
            borrow -= other.s;
        }

        result.s = borrow < 0 ? -1 : 0;
        if (borrow < -1) {
            result[pos++] = this.DV + borrow;
        } else if (borrow > 0) {
            result[pos++] = borrow;
        }
        result.t = pos;
        result.clamp();
    }

    // การคูณ: result = this * other
    multiplyTo(other: BigInteger, result: BigInteger): void {
        const absThis = this.abs();
        const absOther = other.abs();
        let i = absThis.t;
        result.t = i + absOther.t;

        // เคลียร์ result
        while (--i >= 0) {
            result[i] = 0;
        }
        
        // คูณแต่ละ digit
        for (i = 0; i < absOther.t; ++i) {
            result[i + absThis.t] = absThis.am(0, absOther[i]!, result, i, 0, absThis.t);
        }
        
        result.s = 0;
        result.clamp();
        
        // ถ้าเครื่องหมายต่างกัน ผลลัพธ์เป็นลบ
        if (this.s !== other.s) {
            BigInteger.ZERO.subTo(result, result);
        }
    }

    // การยกกำลัง 2: result = this^2 (optimized)
    squareTo(result: BigInteger): void {
        const absValue = this.abs();
        let i = (result.t = 2 * absValue.t);

        while (--i >= 0) {
            result[i] = 0;
        }
        
        for (i = 0; i < absValue.t - 1; ++i) {
            const carry = absValue.am(i, absValue[i] ?? 0, result, 2 * i, 0, 1);
            const resultIdx = i + absValue.t;
            result[resultIdx] = (result[resultIdx] ?? 0) + absValue.am(i + 1, 2 * (absValue[i] ?? 0), result, 2 * i + 1, carry, absValue.t - i - 1);
            
            // จัดการ overflow
            if (result[resultIdx] >= absValue.DV) {
                result[resultIdx] -= absValue.DV;
                result[resultIdx + 1] = 1;
            }
        }
        
        if (result.t > 0) {
            const lastIdx = result.t - 1;
            result[lastIdx] = (result[lastIdx] ?? 0) + absValue.am(i, absValue[i] ?? 0, result, 2 * i, 0, 1);
        }
        
        result.s = 0;
        result.clamp();
    }
    
    divRemTo(m: BigInteger, q: BigInteger | null, r: BigInteger | null): void {
        const pm = m.abs();
        if (pm.t <= 0) {
            return;
        }
        const pt = this.abs();
        if (pt.t < pm.t) {
            if (q != null) {
                q.fromInt(0);
            }
            if (r != null) {
                this.copyTo(r);
            }
            return;
        }
        if (r == null) {
            r = nbi();
        }

        const y = nbi();
        const ts = this.s;
        const ms = m.s;
        const nsh = this.DB - nbits(pm[pm.t - 1]!);

        if (nsh > 0) {
            pm.lShiftTo(nsh, y);
            pt.lShiftTo(nsh, r);
        } else {
            pm.copyTo(y);
            pt.copyTo(r);
        }

        const ys = y.t;
        const y0 = y[ys - 1]!;
        if (y0 === 0) {
            return;
        }

        const yt = y0 * (1 << this.F1) + (ys > 1 ? y[ys - 2]! >> this.F2 : 0);
        const d1 = this.FV / yt;
        const d2 = (1 << this.F1) / yt;
        const e = 1 << this.F2;
        let i = r.t;
        let j = i - ys;
        const t = q == null ? nbi() : q;

        y.dlShiftTo(j, t);
        if (r.compareTo(t) >= 0) {
            r[r.t++] = 1;
            r.subTo(t, r);
        }

        BigInteger.ONE.dlShiftTo(ys, t);
        t.subTo(y, y);
        while (y.t < ys) {
            y[y.t++] = 0;
        }

        while (--j >= 0) {
            let qd = (r[--i] ?? 0) === y0 ? this.DM : Math.floor((r[i] ?? 0) * d1 + ((r[i - 1] ?? 0) + e) * d2);
            const newVal = (r[i] ?? 0) + y.am(0, qd, r, j, 0, ys);
            r[i] = newVal;
            if (newVal < qd) {
                y.dlShiftTo(j, t);
                r.subTo(t, r);
                while ((r[i] ?? 0) < --qd) {
                    r.subTo(t, r);
                }
            }
        }

        if (q != null) {
            r.drShiftTo(ys, q);
            if (ts !== ms) {
                BigInteger.ZERO.subTo(q, q);
            }
        }

        r.t = ys;
        r.clamp();
        if (nsh > 0) {
            r.rShiftTo(nsh, r);
        }
        if (ts < 0) {
            BigInteger.ZERO.subTo(r, r);
        }
    }

    invDigit(): number {
        if (this.t < 1) {
            return 0;
        }
        const x = this[0]!;
        if ((x & 1) === 0) {
            return 0;
        }
        let y = x & 3;
        y = (y * (2 - (x & 15) * y)) & 15;
        y = (y * (2 - (x & 255) * y)) & 255;
        y = (y * (2 - (((x & 65535) * y) & 65535))) & 65535;
        y = (y * (2 - ((x * y) % this.DV))) % this.DV;
        return y > 0 ? this.DV - y : -y;
    }

    isEven(): boolean {
        return (this.t > 0 ? this[0]! & 1 : this.s) === 0;
    }

    exp(e: number, z: Classic | Montgomery): BigInteger {
        if (e > 4294967295 || e < 1) {
            return BigInteger.ONE;
        }
        let r = nbi();
        let r2 = nbi();
        const g = z.convert(this);
        let i = nbits(e) - 1;

        g.copyTo(r);
        while (--i >= 0) {
            z.sqrTo(r, r2);
            if ((e & (1 << i)) > 0) {
                z.mulTo(r2, g, r);
            } else {
                const t = r;
                r = r2;
                r2 = t;
            }
        }
        return z.revert(r);
    }

    toString(b?: number): string {
        if (this.s < 0) {
            return '-' + this.negate().toString(b);
        }
        let k: number;
        if (b === 16) {
            k = 4;
        } else if (b === 8) {
            k = 3;
        } else if (b === 2) {
            k = 1;
        } else if (b === 32) {
            k = 5;
        } else if (b === 4) {
            k = 2;
        } else {
            return this.toRadix(b);
        }

        const km = (1 << k) - 1;
        let d: number;
        let m = false;
        let r = '';
        let i = this.t;
        let p = this.DB - ((i * this.DB) % k);

        if (i-- > 0) {
            if (p < this.DB && (d = this[i]! >> p) > 0) {
                m = true;
                r = int2char(d);
            }
            while (i >= 0) {
                if (p < k) {
                    d = (this[i]! & ((1 << p) - 1)) << (k - p);
                    d |= this[--i]! >> (p += this.DB - k);
                } else {
                    d = (this[i]! >> (p -= k)) & km;
                    if (p <= 0) {
                        p += this.DB;
                        --i;
                    }
                }
                if (d > 0) {
                    m = true;
                }
                if (m) {
                    r += int2char(d);
                }
            }
        }
        return m ? r : '0';
    }

    negate(): BigInteger {
        const r = nbi();
        BigInteger.ZERO.subTo(this, r);
        return r;
    }

    abs(): BigInteger {
        return this.s < 0 ? this.negate() : this;
    }

    compareTo(a: BigInteger): number {
        let r = this.s - a.s;
        if (r !== 0) {
            return r;
        }
        let i = this.t;
        r = i - a.t;
        if (r !== 0) {
            return r;
        }
        while (--i >= 0) {
            if ((r = this[i]! - a[i]!) !== 0) {
                return r;
            }
        }
        return 0;
    }

    bitLength(): number {
        if (this.t <= 0) {
            return 0;
        }
        return this.DB * (this.t - 1) + nbits(this[this.t - 1]! ^ (this.s & this.DM));
    }

    mod(a: BigInteger): BigInteger {
        const r = nbi();
        this.abs().divRemTo(a, null, r);
        if (this.s < 0 && r.compareTo(BigInteger.ZERO) > 0) {
            a.subTo(r, r);
        }
        return r;
    }

    modPowInt(e: number, m: BigInteger): BigInteger {
        let z: Classic | Montgomery;
        if (e < 256 || m.isEven()) {
            z = new Classic(m);
        } else {
            z = new Montgomery(m);
        }
        return this.exp(e, z);
    }

    // Placeholder methods (implemented in original code but not used in our context)
    fromNumber(a: number, b?: any, c?: any): void {
        // Simplified - not used in OAEP encryption
        this.fromInt(a);
    }

    fromRadix(s: string, b?: any): void {
        // Not used in our encryption flow
        this.fromInt(0);
    }

    toRadix(b?: any): string {
        // Not used in our encryption flow
        return this.toString(10);
    }
}

// Initialize BigInteger constants
dbits = 28;
BigInteger.prototype.DB = dbits;
BigInteger.prototype.DM = (1 << dbits) - 1;
BigInteger.prototype.DV = 1 << dbits;
BigInteger.prototype.FV = Math.pow(2, BI_FP);
BigInteger.prototype.F1 = BI_FP - dbits;
BigInteger.prototype.F2 = 2 * dbits - BI_FP;

// Helper functions
export function nbi(): BigInteger {
    return new BigInteger(null);
}

export function nbv(i: number): BigInteger {
    const r = nbi();
    r.fromInt(i);
    return r;
}

function nbits(x: number): number {
    let r = 1;
    let t: number;
    if ((t = x >>> 16) !== 0) {
        x = t;
        r += 16;
    }
    if ((t = x >> 8) !== 0) {
        x = t;
        r += 8;
    }
    if ((t = x >> 4) !== 0) {
        x = t;
        r += 4;
    }
    if ((t = x >> 2) !== 0) {
        x = t;
        r += 2;
    }
    if ((t = x >> 1) !== 0) {
        x = t;
        r += 1;
    }
    return r;
}

// Character conversion
const BI_RM = '0123456789abcdefghijklmnopqrstuvwxyz';
const BI_RC: number[] = [];
let rr: number;
let vv: number;

rr = '0'.charCodeAt(0);
for (vv = 0; vv <= 9; ++vv) {
    BI_RC[rr++] = vv;
}
rr = 'a'.charCodeAt(0);
for (vv = 10; vv < 36; ++vv) {
    BI_RC[rr++] = vv;
}
rr = 'A'.charCodeAt(0);
for (vv = 10; vv < 36; ++vv) {
    BI_RC[rr++] = vv;
}

function int2char(n: number): string {
    return BI_RM.charAt(n);
}

function intAt(s: string, i: number): number {
    const c = BI_RC[s.charCodeAt(i)];
    return c == null ? -1 : c;
}

// Classic reduction context
export class Classic {
    m: BigInteger;

    constructor(m: BigInteger) {
        this.m = m;
    }

    convert(x: BigInteger): BigInteger {
        if (x.s < 0 || x.compareTo(this.m) >= 0) {
            return x.mod(this.m);
        } else {
            return x;
        }
    }

    revert(x: BigInteger): BigInteger {
        return x;
    }

    reduce(x: BigInteger): void {
        x.divRemTo(this.m, null, x);
    }

    mulTo(x: BigInteger, y: BigInteger, r: BigInteger): void {
        x.multiplyTo(y, r);
        this.reduce(r);
    }

    sqrTo(x: BigInteger, r: BigInteger): void {
        x.squareTo(r);
        this.reduce(r);
    }
}

// Montgomery reduction context
export class Montgomery {
    m: BigInteger;
    mp: number;
    mpl: number;
    mph: number;
    um: number;
    mt2: number;

    constructor(m: BigInteger) {
        this.m = m;
        this.mp = m.invDigit();
        this.mpl = this.mp & 32767;
        this.mph = this.mp >> 15;
        this.um = (1 << (m.DB - 15)) - 1;
        this.mt2 = 2 * m.t;
    }

    convert(x: BigInteger): BigInteger {
        const r = nbi();
        x.abs().dlShiftTo(this.m.t, r);
        r.divRemTo(this.m, null, r);
        if (x.s < 0 && r.compareTo(BigInteger.ZERO) > 0) {
            this.m.subTo(r, r);
        }
        return r;
    }

    revert(x: BigInteger): BigInteger {
        const r = nbi();
        x.copyTo(r);
        this.reduce(r);
        return r;
    }

    reduce(x: BigInteger): void {
        while (x.t <= this.mt2) {
            x[x.t++] = 0;
        }
        for (let i = 0; i < this.m.t; ++i) {
            let j = (x[i] ?? 0) & 32767;
            const u0 = (j * this.mpl + (((j * this.mph + ((x[i] ?? 0) >> 15) * this.mpl) & this.um) << 15)) & x.DM;
            j = i + this.m.t;
            x[j] = (x[j] ?? 0) + this.m.am(0, u0, x, i, 0, this.m.t);
            while ((x[j] ?? 0) >= x.DV) {
                x[j] = (x[j] ?? 0) - x.DV;
                x[++j] = (x[j] ?? 0) + 1;
            }
        }
        x.clamp();
        x.drShiftTo(this.m.t, x);
        if (x.compareTo(this.m) >= 0) {
            x.subTo(this.m, x);
        }
    }

    mulTo(x: BigInteger, y: BigInteger, r: BigInteger): void {
        x.multiplyTo(y, r);
        this.reduce(r);
    }

    sqrTo(x: BigInteger, r: BigInteger): void {
        x.squareTo(r);
        this.reduce(r);
    }
}

// Initialize static constants
BigInteger.ZERO = nbv(0);
BigInteger.ONE = nbv(1);

