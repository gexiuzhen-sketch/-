/**
 * 加密工具模块
 *
 * 提供密码哈希、字段加密/解密、安全随机数等加密原语。
 * 生产环境中应结合 KMS 使用。
 */

import { randomBytes, createCipheriv, createDecipheriv, timingSafeEqual } from "crypto";

// ─── 常量 ───

const FIELD_ENCRYPTION_ALGORITHM = "aes-256-gcm";
const IV_LENGTH = 12; // GCM 推荐 12 字节
const AUTH_TAG_LENGTH = 16;

// ─── 密码哈希 ───

/**
 * Argon2id 密码哈希配置
 *
 * 使用前需安装 argon2 包：npm install argon2
 * Argon2id 是目前推荐的密码哈希算法，兼具抗 GPU 和抗侧信道攻击能力
 */
export interface PasswordHashOptions {
  memoryCost: number; // KB
  timeCost: number;
  parallelism: number;
}

const DEFAULT_HASH_OPTIONS: PasswordHashOptions = {
  memoryCost: 65536, // 64 MB
  timeCost: 3,
  parallelism: 4,
};

/**
 * 对密码进行哈希处理
 *
 * 使用示例:
 *   import argon2 from 'argon2';
 *   const hash = await argon2.hash(password, {
 *     type: argon2.argon2id,
 *     memoryCost: options.memoryCost,
 *     timeCost: options.timeCost,
 *     parallelism: options.parallelism,
 *   });
 */
export function getPasswordHashConfig(
  options: Partial<PasswordHashOptions> = {}
): PasswordHashOptions {
  return { ...DEFAULT_HASH_OPTIONS, ...options };
}

// ─── 字段级加密 ───

/**
 * 使用 AES-256-GCM 加密敏感字段
 *
 * @param plaintext - 要加密的明文
 * @param key - 32 字节加密密钥 (Buffer)
 * @returns base64 编码的密文 (格式: iv:authTag:ciphertext)
 */
export function encryptField(plaintext: string, key: Buffer): string {
  if (key.length !== 32) {
    throw new Error("加密密钥必须为 32 字节");
  }

  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(FIELD_ENCRYPTION_ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });

  const encrypted = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);

  const authTag = cipher.getAuthTag();

  // 格式: iv(base64):authTag(base64):ciphertext(base64)
  return [
    iv.toString("base64"),
    authTag.toString("base64"),
    encrypted.toString("base64"),
  ].join(":");
}

/**
 * 使用 AES-256-GCM 解密字段
 *
 * @param encryptedData - encryptField 返回的加密数据
 * @param key - 32 字节加密密钥 (Buffer)
 * @returns 解密后的明文
 */
export function decryptField(encryptedData: string, key: Buffer): string {
  if (key.length !== 32) {
    throw new Error("加密密钥必须为 32 字节");
  }

  const parts = encryptedData.split(":");
  if (parts.length !== 3) {
    throw new Error("加密数据格式无效");
  }

  const iv = Buffer.from(parts[0], "base64");
  const authTag = Buffer.from(parts[1], "base64");
  const ciphertext = Buffer.from(parts[2], "base64");

  const decipher = createDecipheriv(FIELD_ENCRYPTION_ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]);

  return decrypted.toString("utf8");
}

// ─── 安全工具函数 ───

/**
 * 生成加密安全的随机字符串
 */
export function generateSecureToken(length: number = 32): string {
  return randomBytes(length).toString("hex");
}

/**
 * 生成加密安全的随机数字 PIN
 */
export function generatePin(digits: number = 6): string {
  const max = Math.pow(10, digits);
  let pin: number;
  do {
    // 使用 randomBytes 生成均匀分布的随机数
    const buf = randomBytes(4);
    pin = buf.readUInt32BE(0) % max;
  } while (pin < Math.pow(10, digits - 1)); // 确保位数正确
  return pin.toString();
}

/**
 * 时序安全的字符串比较，防止时序攻击
 */
export function secureCompare(a: string, b: string): boolean {
  if (a.length !== b.length) {
    // 长度不同时仍执行比较以保持恒定时间
    const bufA = Buffer.from(a);
    const bufB = Buffer.from(a); // 故意用 a 使长度一致
    timingSafeEqual(bufA, bufB);
    return false;
  }
  return timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

/**
 * 从 base64 编码的环境变量加载加密密钥
 */
export function loadEncryptionKeyFromEnv(envVar: string = "FIELD_ENCRYPTION_KEY"): Buffer {
  const raw = process.env[envVar];
  if (!raw) {
    throw new Error(`环境变量 ${envVar} 未设置。字段加密需要 32 字节密钥。`);
  }
  const key = Buffer.from(raw, "base64");
  if (key.length !== 32) {
    throw new Error(`环境变量 ${envVar} 解码后不是 32 字节。请提供有效的 AES-256 密钥。`);
  }
  return key;
}
