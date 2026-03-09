/**
 * 输入校验与净化工具
 *
 * 所有用户输入在进入业务逻辑前必须经过此模块处理。
 * 遵循白名单策略：只允许明确合法的内容通过。
 */

// ─── HTML 实体编码 ───

const HTML_ESCAPE_MAP: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#x27;",
  "/": "&#x2F;",
  "`": "&#96;",
};

/**
 * HTML 转义，防止 XSS
 */
export function escapeHtml(input: string): string {
  return input.replace(/[&<>"'`/]/g, (char) => HTML_ESCAPE_MAP[char] ?? char);
}

// ─── SQL 注入防护提示 ───

/**
 * 检测输入中是否包含常见 SQL 注入模式。
 * 注意：这不是防御 SQL 注入的主要手段。
 * 主要防御应使用参数化查询 (Prepared Statements)。
 * 此函数仅作为额外的防御层。
 */
export function containsSqlInjectionPattern(input: string): boolean {
  const patterns = [
    /(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|UNION)\b.*\b(FROM|INTO|TABLE|SET|WHERE|ALL)\b)/i,
    /(--|#|\/\*|\*\/)/,
    /(\b(OR|AND)\b\s+\d+\s*=\s*\d+)/i,
    /(;\s*(DROP|DELETE|UPDATE|INSERT))/i,
  ];
  return patterns.some((pattern) => pattern.test(input));
}

// ─── 通用输入净化 ───

/**
 * 去除控制字符（保留换行和制表符）
 */
export function stripControlChars(input: string): string {
  // eslint-disable-next-line no-control-regex
  return input.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "");
}

/**
 * 限制字符串长度，防止超大输入导致资源消耗
 */
export function truncate(input: string, maxLength: number): string {
  if (input.length <= maxLength) return input;
  return input.slice(0, maxLength);
}

/**
 * 通用净化管道：组合多种净化策略
 */
export function sanitize(
  input: string,
  options: {
    maxLength?: number;
    stripHtml?: boolean;
    stripControlChars?: boolean;
  } = {}
): string {
  let result = input;

  if (options.stripControlChars !== false) {
    result = stripControlChars(result);
  }

  result = result.trim();

  if (options.maxLength) {
    result = truncate(result, options.maxLength);
  }

  if (options.stripHtml !== false) {
    result = escapeHtml(result);
  }

  return result;
}

// ─── Schema 校验辅助 ───

export interface ValidationRule {
  field: string;
  type: "string" | "number" | "email" | "pin";
  required?: boolean;
  minLength?: number;
  maxLength?: number;
  min?: number;
  max?: number;
  pattern?: RegExp;
}

export interface ValidationError {
  field: string;
  message: string;
}

/**
 * 通用输入校验器
 * 遵循白名单原则：只有满足所有规则的输入才通过
 */
export function validate(
  data: Record<string, unknown>,
  rules: ValidationRule[]
): ValidationError[] {
  const errors: ValidationError[] = [];

  for (const rule of rules) {
    const value = data[rule.field];

    if (rule.required && (value === undefined || value === null || value === "")) {
      errors.push({ field: rule.field, message: `${rule.field} 是必填项` });
      continue;
    }

    if (value === undefined || value === null) continue;

    switch (rule.type) {
      case "string": {
        if (typeof value !== "string") {
          errors.push({ field: rule.field, message: `${rule.field} 必须是字符串` });
          break;
        }
        if (rule.minLength && value.length < rule.minLength) {
          errors.push({ field: rule.field, message: `${rule.field} 最少 ${rule.minLength} 个字符` });
        }
        if (rule.maxLength && value.length > rule.maxLength) {
          errors.push({ field: rule.field, message: `${rule.field} 最多 ${rule.maxLength} 个字符` });
        }
        if (rule.pattern && !rule.pattern.test(value)) {
          errors.push({ field: rule.field, message: `${rule.field} 格式不正确` });
        }
        break;
      }
      case "number": {
        const num = typeof value === "number" ? value : Number(value);
        if (Number.isNaN(num)) {
          errors.push({ field: rule.field, message: `${rule.field} 必须是数字` });
          break;
        }
        if (rule.min !== undefined && num < rule.min) {
          errors.push({ field: rule.field, message: `${rule.field} 不能小于 ${rule.min}` });
        }
        if (rule.max !== undefined && num > rule.max) {
          errors.push({ field: rule.field, message: `${rule.field} 不能大于 ${rule.max}` });
        }
        break;
      }
      case "email": {
        if (typeof value !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
          errors.push({ field: rule.field, message: `${rule.field} 必须是有效的邮箱地址` });
        }
        break;
      }
      case "pin": {
        if (typeof value !== "string" || !/^\d{4,6}$/.test(value)) {
          errors.push({ field: rule.field, message: `${rule.field} 必须是 4-6 位数字` });
        }
        break;
      }
    }
  }

  return errors;
}
