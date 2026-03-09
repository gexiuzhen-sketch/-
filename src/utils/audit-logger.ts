/**
 * 安全审计日志模块
 *
 * 记录所有安全相关事件，用于合规审计和异常检测。
 * 严格遵循日志脱敏规则：禁止记录密码、Token、完整 PII。
 */

// ─── 类型定义 ───

export enum AuditEventType {
  // 认证事件
  LOGIN_SUCCESS = "auth.login.success",
  LOGIN_FAILURE = "auth.login.failure",
  LOGOUT = "auth.logout",
  TOKEN_REFRESH = "auth.token.refresh",
  PASSWORD_CHANGE = "auth.password.change",
  ACCOUNT_LOCKED = "auth.account.locked",

  // 授权事件
  ACCESS_DENIED = "authz.access.denied",
  PRIVILEGE_ESCALATION = "authz.privilege.escalation",

  // 数据事件
  DATA_ACCESS = "data.access",
  DATA_EXPORT = "data.export",
  DATA_DELETE = "data.delete",
  CHILD_DATA_ACCESS = "data.child.access",

  // AI 助理事件
  AI_CHAT_REQUEST = "ai.chat.request",
  AI_CONTENT_FILTERED = "ai.content.filtered",
  AI_PROMPT_INJECTION = "ai.prompt.injection",

  // 系统事件
  RATE_LIMIT_HIT = "system.ratelimit.hit",
  SUSPICIOUS_ACTIVITY = "system.suspicious",
  CONFIG_CHANGE = "system.config.change",
}

export enum AuditSeverity {
  INFO = "info",
  WARN = "warn",
  ERROR = "error",
  CRITICAL = "critical",
}

export interface AuditEvent {
  timestamp: string;
  eventType: AuditEventType;
  severity: AuditSeverity;
  /** 操作者 ID (已脱敏) */
  actorId?: string;
  /** 操作者 IP */
  actorIp?: string;
  /** 被操作的资源 */
  resource?: string;
  /** 操作结果 */
  outcome: "success" | "failure";
  /** 额外上下文 (已脱敏) */
  metadata?: Record<string, unknown>;
  /** 请求 ID，用于关联追踪 */
  requestId?: string;
}

// ─── 数据脱敏 ───

const SENSITIVE_FIELDS = new Set([
  "password",
  "token",
  "accessToken",
  "refreshToken",
  "secret",
  "apiKey",
  "authorization",
  "cookie",
  "creditCard",
  "ssn",
  "idCard",
]);

/**
 * 脱敏处理：移除或遮蔽敏感字段
 */
export function redactSensitiveData(
  data: Record<string, unknown>
): Record<string, unknown> {
  const redacted: Record<string, unknown> = {};

  for (const [key, value] of Object.entries(data)) {
    if (SENSITIVE_FIELDS.has(key.toLowerCase())) {
      redacted[key] = "[REDACTED]";
    } else if (typeof value === "object" && value !== null && !Array.isArray(value)) {
      redacted[key] = redactSensitiveData(value as Record<string, unknown>);
    } else if (key === "email" && typeof value === "string") {
      // 邮箱部分脱敏: u***@example.com
      const [local, domain] = value.split("@");
      redacted[key] = local ? `${local[0]}***@${domain}` : "[REDACTED]";
    } else if (key === "phone" && typeof value === "string") {
      // 手机号脱敏: 138****1234
      redacted[key] = value.length > 7
        ? `${value.slice(0, 3)}****${value.slice(-4)}`
        : "[REDACTED]";
    } else {
      redacted[key] = value;
    }
  }

  return redacted;
}

// ─── 审计日志记录器 ───

export class AuditLogger {
  private logFn: (entry: string) => void;

  constructor(logFn?: (entry: string) => void) {
    // 默认输出到 stdout (结构化 JSON)，生产环境应替换为持久化方案
    this.logFn = logFn ?? ((entry) => process.stdout.write(entry + "\n"));
  }

  /**
   * 记录审计事件
   */
  log(event: Omit<AuditEvent, "timestamp">): void {
    const entry: AuditEvent = {
      ...event,
      timestamp: new Date().toISOString(),
      metadata: event.metadata
        ? redactSensitiveData(event.metadata as Record<string, unknown>)
        : undefined,
    };

    this.logFn(JSON.stringify(entry));
  }

  /** 便捷方法：记录登录成功 */
  logLoginSuccess(actorId: string, ip: string, requestId?: string): void {
    this.log({
      eventType: AuditEventType.LOGIN_SUCCESS,
      severity: AuditSeverity.INFO,
      actorId,
      actorIp: ip,
      outcome: "success",
      requestId,
    });
  }

  /** 便捷方法：记录登录失败 */
  logLoginFailure(identifier: string, ip: string, reason: string, requestId?: string): void {
    this.log({
      eventType: AuditEventType.LOGIN_FAILURE,
      severity: AuditSeverity.WARN,
      actorIp: ip,
      outcome: "failure",
      metadata: { identifier: identifier.slice(0, 3) + "***", reason },
      requestId,
    });
  }

  /** 便捷方法：记录限流触发 */
  logRateLimitHit(ip: string, endpoint: string, requestId?: string): void {
    this.log({
      eventType: AuditEventType.RATE_LIMIT_HIT,
      severity: AuditSeverity.WARN,
      actorIp: ip,
      resource: endpoint,
      outcome: "failure",
      requestId,
    });
  }

  /** 便捷方法：记录 AI 内容过滤 */
  logAiContentFiltered(actorId: string, reason: string, requestId?: string): void {
    this.log({
      eventType: AuditEventType.AI_CONTENT_FILTERED,
      severity: AuditSeverity.WARN,
      actorId,
      outcome: "failure",
      metadata: { reason },
      requestId,
    });
  }

  /** 便捷方法：记录疑似 Prompt 注入 */
  logPromptInjection(actorId: string, ip: string, requestId?: string): void {
    this.log({
      eventType: AuditEventType.AI_PROMPT_INJECTION,
      severity: AuditSeverity.CRITICAL,
      actorId,
      actorIp: ip,
      outcome: "failure",
      requestId,
    });
  }
}

/** 全局审计日志实例 */
export const auditLogger = new AuditLogger();
