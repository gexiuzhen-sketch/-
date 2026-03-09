/**
 * 限流中间件
 *
 * 基于滑动窗口算法的多层限流策略，防止 API 滥用和暴力破解。
 * 生产环境中应使用 Redis 作为后端存储。
 */

// ─── 类型定义 ───

export interface RateLimitEntry {
  count: number;
  windowStart: number;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfter?: number; // 秒
}

export interface RateLimiterOptions {
  /** 窗口大小 (毫秒) */
  windowMs: number;
  /** 窗口内最大请求数 */
  maxRequests: number;
  /** 限流标识提取函数 */
  keyGenerator: (request: { ip: string; userId?: string }) => string;
}

// ─── 内存存储 (开发环境) ───

/**
 * 基于内存的限流存储。
 * 仅适用于单进程开发环境。生产环境请使用 RedisRateLimitStore。
 */
export class MemoryRateLimitStore {
  private store = new Map<string, RateLimitEntry>();
  private cleanupInterval: ReturnType<typeof setInterval>;

  constructor(cleanupIntervalMs: number = 60_000) {
    // 定期清理过期条目，防止内存泄漏
    this.cleanupInterval = setInterval(() => this.cleanup(), cleanupIntervalMs);
  }

  get(key: string): RateLimitEntry | undefined {
    return this.store.get(key);
  }

  set(key: string, entry: RateLimitEntry): void {
    this.store.set(key, entry);
  }

  delete(key: string): void {
    this.store.delete(key);
  }

  private cleanup(): void {
    const now = Date.now();
    for (const [key, entry] of this.store) {
      // 清理 2 倍窗口时间之前的条目
      if (now - entry.windowStart > 120_000) {
        this.store.delete(key);
      }
    }
  }

  destroy(): void {
    clearInterval(this.cleanupInterval);
    this.store.clear();
  }
}

// ─── 限流器 ───

export class RateLimiter {
  private store: MemoryRateLimitStore;
  private options: RateLimiterOptions;

  constructor(options: RateLimiterOptions, store?: MemoryRateLimitStore) {
    this.options = options;
    this.store = store ?? new MemoryRateLimitStore();
  }

  /**
   * 检查请求是否在限流范围内
   */
  check(request: { ip: string; userId?: string }): RateLimitResult {
    const key = this.options.keyGenerator(request);
    const now = Date.now();
    const entry = this.store.get(key);

    // 新窗口
    if (!entry || now - entry.windowStart >= this.options.windowMs) {
      this.store.set(key, { count: 1, windowStart: now });
      return { allowed: true, remaining: this.options.maxRequests - 1 };
    }

    // 在当前窗口内
    if (entry.count < this.options.maxRequests) {
      entry.count++;
      this.store.set(key, entry);
      return { allowed: true, remaining: this.options.maxRequests - entry.count };
    }

    // 超出限制
    const retryAfter = Math.ceil(
      (entry.windowStart + this.options.windowMs - now) / 1000
    );
    return { allowed: false, remaining: 0, retryAfter };
  }
}

// ─── 预定义限流器 ───

/** 全局限流: 1000 请求/分钟/IP */
export function createGlobalRateLimiter(): RateLimiter {
  return new RateLimiter({
    windowMs: 60_000,
    maxRequests: 1000,
    keyGenerator: (req) => `global:${req.ip}`,
  });
}

/** 登录接口限流: 5 请求/分钟/IP */
export function createLoginRateLimiter(): RateLimiter {
  return new RateLimiter({
    windowMs: 60_000,
    maxRequests: 5,
    keyGenerator: (req) => `login:${req.ip}`,
  });
}

/** AI 对话限流: 20 请求/分钟/用户 */
export function createAiChatRateLimiter(): RateLimiter {
  return new RateLimiter({
    windowMs: 60_000,
    maxRequests: 20,
    keyGenerator: (req) => `ai:${req.userId ?? req.ip}`,
  });
}
