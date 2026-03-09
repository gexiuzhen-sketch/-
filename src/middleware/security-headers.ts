/**
 * 安全响应头中间件
 *
 * 设置关键的 HTTP 安全头，防御常见 Web 攻击。
 */

import { securityConfig } from "../../config/security.config";

export interface ResponseHeaders {
  [key: string]: string;
}

/**
 * 生成安全响应头
 */
export function getSecurityHeaders(): ResponseHeaders {
  const { csp } = securityConfig;

  const cspValue = [
    `default-src ${csp.defaultSrc.join(" ")}`,
    `script-src ${csp.scriptSrc.join(" ")}`,
    `style-src ${csp.styleSrc.join(" ")}`,
    `img-src ${csp.imgSrc.join(" ")}`,
    `connect-src ${csp.connectSrc.join(" ")}`,
    `frame-ancestors ${csp.frameAncestors.join(" ")}`,
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; ");

  return {
    // 内容安全策略: 限制资源加载来源
    "Content-Security-Policy": cspValue,

    // 严格传输安全: 强制 HTTPS (2年，含子域名，预加载)
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",

    // 禁止 MIME 类型嗅探
    "X-Content-Type-Options": "nosniff",

    // 禁止被嵌入 iframe (防止点击劫持)
    "X-Frame-Options": "DENY",

    // 启用 XSS 过滤器 (兼容旧浏览器)
    "X-XSS-Protection": "1; mode=block",

    // 控制 Referrer 信息泄露
    "Referrer-Policy": "strict-origin-when-cross-origin",

    // 限制浏览器功能访问
    "Permissions-Policy": [
      "camera=()",
      "microphone=()",
      "geolocation=()",
      "payment=()",
      "usb=()",
      "bluetooth=()",
    ].join(", "),

    // 禁止缓存敏感页面
    "Cache-Control": "no-store, no-cache, must-revalidate, proxy-revalidate",
    Pragma: "no-cache",
  };
}

/**
 * 生成 CORS 响应头
 */
export function getCorsHeaders(origin: string): ResponseHeaders | null {
  const { cors } = securityConfig;

  // 严格校验来源
  if (cors.allowedOrigins.length > 0 && !cors.allowedOrigins.includes(origin)) {
    return null; // 不允许的来源
  }

  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": cors.allowedMethods.join(", "),
    "Access-Control-Allow-Headers": cors.allowedHeaders.join(", "),
    "Access-Control-Allow-Credentials": cors.credentials.toString(),
    "Access-Control-Max-Age": cors.maxAge.toString(),
    Vary: "Origin",
  };
}
