/**
 * OpenClaw Security Configuration
 *
 * 集中管理所有安全相关配置项。
 * 生产环境中，敏感值应通过环境变量或密钥管理服务注入。
 */

export interface SecurityConfig {
  auth: AuthConfig;
  rateLimit: RateLimitConfig;
  encryption: EncryptionConfig;
  cors: CorsConfig;
  csp: CspConfig;
  session: SessionConfig;
}

interface AuthConfig {
  /** Access Token 过期时间 (秒) */
  accessTokenTTL: number;
  /** Refresh Token 过期时间 (秒) */
  refreshTokenTTL: number;
  /** JWT 签名算法 */
  jwtAlgorithm: "RS256" | "ES256";
  /** 密码最小长度 */
  passwordMinLength: number;
  /** 登录失败锁定阈值 */
  maxLoginAttempts: number;
  /** 锁定持续时间 (秒) */
  lockoutDuration: number;
  /** 儿童账户最大会话时长 (秒) */
  childSessionMaxDuration: number;
}

interface RateLimitConfig {
  /** 全局限流: 每分钟每IP最大请求数 */
  globalPerMinute: number;
  /** 用户限流: 每分钟每用户最大请求数 */
  userPerMinute: number;
  /** 登录接口限流: 每分钟每IP最大请求数 */
  loginPerMinute: number;
  /** AI 对话接口限流: 每分钟每用户最大请求数 */
  aiChatPerMinute: number;
}

interface EncryptionConfig {
  /** 密码哈希算法 */
  passwordHashAlgorithm: "argon2id";
  /** Argon2 内存消耗 (KB) */
  argon2MemoryCost: number;
  /** Argon2 时间消耗 */
  argon2TimeCost: number;
  /** Argon2 并行度 */
  argon2Parallelism: number;
  /** 字段级加密算法 */
  fieldEncryptionAlgorithm: "aes-256-gcm";
}

interface CorsConfig {
  /** 允许的来源域名 */
  allowedOrigins: string[];
  /** 允许的 HTTP 方法 */
  allowedMethods: string[];
  /** 允许的请求头 */
  allowedHeaders: string[];
  /** 是否允许发送凭证 */
  credentials: boolean;
  /** 预检请求缓存时间 (秒) */
  maxAge: number;
}

interface CspConfig {
  /** 默认来源策略 */
  defaultSrc: string[];
  /** 脚本来源策略 */
  scriptSrc: string[];
  /** 样式来源策略 */
  styleSrc: string[];
  /** 图片来源策略 */
  imgSrc: string[];
  /** 连接来源策略 */
  connectSrc: string[];
  /** 是否启用 frame-ancestors 限制 */
  frameAncestors: string[];
}

interface SessionConfig {
  /** Cookie 名称 */
  cookieName: string;
  /** 是否仅 HTTPS */
  secure: boolean;
  /** HttpOnly 标志 */
  httpOnly: boolean;
  /** SameSite 策略 */
  sameSite: "strict" | "lax" | "none";
}

// ─── 环境变量读取辅助 ───

function envOrDefault(key: string, defaultValue: string): string {
  return process.env[key] ?? defaultValue;
}

function envIntOrDefault(key: string, defaultValue: number): number {
  const raw = process.env[key];
  if (raw === undefined) return defaultValue;
  const parsed = parseInt(raw, 10);
  return Number.isNaN(parsed) ? defaultValue : parsed;
}

// ─── 默认安全配置 ───

export const securityConfig: SecurityConfig = {
  auth: {
    accessTokenTTL: envIntOrDefault("AUTH_ACCESS_TOKEN_TTL", 900), // 15 分钟
    refreshTokenTTL: envIntOrDefault("AUTH_REFRESH_TOKEN_TTL", 604800), // 7 天
    jwtAlgorithm: "RS256",
    passwordMinLength: 12,
    maxLoginAttempts: 5,
    lockoutDuration: 900, // 15 分钟
    childSessionMaxDuration: 7200, // 2 小时
  },

  rateLimit: {
    globalPerMinute: envIntOrDefault("RATE_LIMIT_GLOBAL", 1000),
    userPerMinute: envIntOrDefault("RATE_LIMIT_USER", 100),
    loginPerMinute: envIntOrDefault("RATE_LIMIT_LOGIN", 5),
    aiChatPerMinute: envIntOrDefault("RATE_LIMIT_AI_CHAT", 20),
  },

  encryption: {
    passwordHashAlgorithm: "argon2id",
    argon2MemoryCost: 65536, // 64 MB
    argon2TimeCost: 3,
    argon2Parallelism: 4,
    fieldEncryptionAlgorithm: "aes-256-gcm",
  },

  cors: {
    allowedOrigins: envOrDefault("CORS_ORIGINS", "").split(",").filter(Boolean),
    allowedMethods: ["GET", "POST", "PUT", "DELETE", "PATCH"],
    allowedHeaders: ["Content-Type", "Authorization", "X-Request-ID", "X-Signature"],
    credentials: true,
    maxAge: 86400, // 24 小时
  },

  csp: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'", "'unsafe-inline'"], // 按需收紧
    imgSrc: ["'self'", "data:", "blob:"],
    connectSrc: ["'self'"],
    frameAncestors: ["'none'"],
  },

  session: {
    cookieName: "__openclaw_session",
    secure: process.env.NODE_ENV === "production",
    httpOnly: true,
    sameSite: "strict",
  },
};
