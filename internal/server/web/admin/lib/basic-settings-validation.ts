// 与 Go 服务端校验严格对齐（server.go normalizePublicImageURL / validateAgentEndpoint /
// validateHTTPBaseURL / normalizeAdminPath / isAmbiguousIPv4LiteralHost、oauth.go
// sfValidateOIDCIssuerURL、netguard.go IsAllowedPublicIP）。

export const MAX_LOGIN_DURATION_MINUTES = 43200; // 30 天 = 30 * 24 * 60，对应 server.go maxDurationSettingSec

const RESERVED_ADMIN_PATHS = ["/api", "/assets", "/ws", "/dashboard"] as const;
const URL_SCHEME_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):/;
const RAW_ABS_URL_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/;
const CTRL_CHAR_RE = /[\u0000-\u001f\u007f]/;

// 与 Go url.PathUnescape 等价的单轮 %XX 解码（按字节还原，不因非 UTF-8 合法十六进制序列抛错）。
function pathUnescapeOnce(input: string): string | null {
  if (!input.includes("%")) return input;
  if (/%(?![0-9a-fA-F]{2})/.test(input)) return null;
  return input.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)));
}

// 对应 server.go scUnescapePath(cur, maxRounds, nil)
function unescapePath(raw: string, maxRounds = 3): { value: string; ok: boolean } {
  let cur = raw;
  for (let i = 0; i < maxRounds; i += 1) {
    const next = pathUnescapeOnce(cur);
    if (next === null) return { value: "", ok: false };
    if (next === cur) return { value: cur, ok: true };
    cur = next;
  }
  return { value: cur, ok: true };
}

// 对应 server.go isAmbiguousIPv4LiteralHost：必须在 new URL() 归一化之前对原始主机名判定，
// 否则 WHATWG URL 会把 0177.0.0.1 / 2130706433 / 127.1 静默改写为 127.0.0.1。
export function isAmbiguousIPv4LiteralHost(host: string): boolean {
  const v = host.toLowerCase().replace(/^[\[\]]+|[\[\]]+$/g, "").replace(/\.+$/, "");
  const parts = v.split(".");
  if (
    !v ||
    v.includes(":") ||
    parts.length > 4 ||
    parts.some((p) => !(/^(?:0x[0-9a-f]+|[0-9]+)$/.test(p)))
  ) {
    return false;
  }
  return (
    parts.length !== 4 ||
    parts.some((p) => {
      const n = Number(p);
      return (p.length > 1 && p.startsWith("0")) || !Number.isInteger(n) || n < 0 || n > 255 || String(n) !== p;
    })
  );
}

// 对应 netguard.go isAllowedPublicV4
function isAllowedPublicV4(a: number, b: number, c: number, d: number): boolean {
  if ((a | b | c | d) < 0 || a > 255 || b > 255 || c > 255 || d > 255) return false;
  const bc = (b << 8) | c;
  return (
    a !== 0 &&
    a !== 10 &&
    a !== 127 &&
    a < 224 &&
    !(a === 100 && (b & 0xc0) === 64) &&
    !(a === 169 && b === 254) &&
    !(a === 172 && (b & 0xf0) === 16) &&
    !(a === 192 && (b === 168 || bc === 0 || bc === 2 || bc === 0x1fc4 || bc === 0x34c1 || bc === 0x5863 || bc === 0xaf30)) &&
    !(a === 198 && ((b & 0xfe) === 18 || (b === 51 && c === 100))) &&
    !(a === 203 && b === 0 && c === 113)
  );
}

function parseIPv4Octets(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^(0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255)) {
    return null;
  }
  return [Number(parts[0]), Number(parts[1]), Number(parts[2]), Number(parts[3])];
}

function parseIPv6Bytes(raw: string): Uint8Array | null {
  let addr = raw;
  let embeddedV4: [number, number, number, number] | null = null;
  const lastColon = addr.lastIndexOf(":");
  if (lastColon >= 0 && addr.slice(lastColon + 1).includes(".")) {
    embeddedV4 = parseIPv4Octets(addr.slice(lastColon + 1));
    if (!embeddedV4) return null;
    addr = lastColon === 1 && addr.startsWith("::") ? "::" : addr.slice(0, lastColon);
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const parseHalf = (s: string) =>
    !s
      ? []
      : s.split(":").map((g) => (/^[0-9a-fA-F]{1,4}$/.test(g) ? parseInt(g, 16) : -1));
  const head = parseHalf(halves[0]);
  const tail = halves.length === 2 ? parseHalf(halves[1]) : [];
  const target = embeddedV4 ? 6 : 8;
  const fill = halves.length === 2 ? target - head.length - tail.length : 0;
  if (
    head.includes(-1) ||
    tail.includes(-1) ||
    (halves.length === 2 ? fill < 0 : head.length !== target)
  ) {
    return null;
  }
  const bytes = new Uint8Array(16);
  const groups = [...head, ...new Array<number>(fill).fill(0), ...tail];
  for (let i = 0; i < groups.length; i += 1) {
    bytes[i * 2] = (groups[i] >> 8) & 0xff;
    bytes[i * 2 + 1] = groups[i] & 0xff;
  }
  if (embeddedV4) bytes.set(embeddedV4, 12);
  return bytes;
}

// 对应 netguard.go isAllowedPublicV6（先解包 ::ffff:0:0/96 映射地址）
function isAllowedPublicV6Bytes(b: Uint8Array): boolean {
  if (b.slice(0, 10).every((v) => v === 0) && b[10] === 0xff && b[11] === 0xff) {
    return isAllowedPublicV4(b[12], b[13], b[14], b[15]);
  }
  const a = b[0];
  return (
    a !== 0 &&
    a !== 0xfc &&
    a !== 0xfd &&
    a !== 0xff &&
    !(a === 0x01 && b[1] === 0 && b.slice(2, 8).every((v) => v === 0)) &&
    !(a === 0x20 && ((b[1] === 0x01 && ((b[2] & 0xfe) === 0 || (b[2] === 0x0d && b[3] === 0xb8))) || b[1] === 0x02)) &&
    !(a === 0x3f && b[1] === 0xff && (b[2] & 0xf0) === 0) &&
    !(a === 0x5f && b[1] === 0) &&
    !(a === 0xfe && (b[1] & 0x80) !== 0)
  );
}

// 对应 server.go validateHTTPCallbackURLPolicy(..., allowPrivate=false) 的字面量主机校验。
function isPrivateOrReservedHostLiteral(rawHost: string): boolean {
  const host = rawHost.toLowerCase().replace(/^[\[\]]+|[\[\]]+$/g, "").replace(/\.+$/, "");
  if (!host || host.includes("%") || isAmbiguousIPv4LiteralHost(host)) return true;
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  const v4 = parseIPv4Octets(host);
  if (v4) return !isAllowedPublicV4(...v4);
  if (host.includes(":")) {
    const v6 = parseIPv6Bytes(host);
    return !v6 || !isAllowedPublicV6Bytes(v6);
  }
  return false;
}

type ValidatedHTTPParts = {
  scheme: "http" | "https";
  rawHostname: string;
  rawPath: string;
};

// 在 new URL() 规范化之前校验原始 authority/host/query/fragment/path，防止 WHATWG URL
// 折叠 /a/../b、丢弃空 userinfo（https://:@host）或改写八进制/十进制 IPv4。
function parseValidHTTPURL(
  trimmed: string,
  options: { httpsOnly?: boolean; disallowQuery?: boolean; disallowFragment?: boolean },
): ValidatedHTTPParts | null {
  const m = RAW_ABS_URL_RE.exec(trimmed);
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  if (scheme !== "https" && (options.httpsOnly || scheme !== "http")) return null;
  const [, , rawAuthority, rawPath, rawQuery = "", rawFragment = ""] = m;
  if (!rawAuthority || /\s/.test(rawAuthority) || rawAuthority.includes("@")) return null;

  let rawHostname = rawAuthority;
  if (rawAuthority.startsWith("[")) {
    const closeIdx = rawAuthority.indexOf("]");
    if (closeIdx < 0 || !/^(?::[0-9]*)?$/.test(rawAuthority.slice(closeIdx + 1))) return null;
    rawHostname = rawAuthority.slice(1, closeIdx);
  } else if (rawAuthority.includes(":")) {
    const colonIdx = rawAuthority.indexOf(":");
    if (rawAuthority.indexOf(":", colonIdx + 1) >= 0 || !/^[0-9]*$/.test(rawAuthority.slice(colonIdx + 1))) {
      return null;
    }
    rawHostname = rawAuthority.slice(0, colonIdx);
  }

  if (
    !rawHostname ||
    rawHostname.includes("%") ||
    isAmbiguousIPv4LiteralHost(rawHostname) ||
    (options.disallowQuery && rawQuery !== "") ||
    (options.disallowFragment && rawFragment !== "") ||
    pathUnescapeOnce(rawPath) === null
  ) {
    return null;
  }
  try {
    if (!new URL(trimmed).hostname) return null;
  } catch {
    return null;
  }
  return { scheme, rawHostname, rawPath };
}

function hasPathTraversalSegment(rawPath: string): boolean {
  return rawPath.trim().split("/").some((seg) => {
    const decoded = unescapePath(seg, 3);
    return decoded.ok && decoded.value === "..";
  });
}

// 对应 server.go normalizePublicImageURL（site_icon / site_background_image）
export function validatePublicImageURL(
  raw: string,
  fieldLabel: "站点 Icon" | "首页背景图",
): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const prefix = fieldLabel === "站点 Icon" ? "站点 Icon " : "首页背景图";
  if (trimmed.startsWith("//")) return `${prefix}不能使用协议相对 URL。`;
  if (trimmed.includes("\\") || CTRL_CHAR_RE.test(trimmed)) return `${prefix}地址格式无效。`;

  const schemeMatch = URL_SCHEME_RE.exec(trimmed);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (scheme !== "http" && scheme !== "https") return `${prefix}需为 http/https 或相对路径。`;
    const parts = parseValidHTTPURL(trimmed, { disallowFragment: true });
    if (!parts) return `${prefix}地址格式无效。`;
    return hasPathTraversalSegment(parts.rawPath) ? `${prefix}不能包含路径穿越。` : null;
  }

  // 相对路径（如 assets/logo.png、/img/a b.png、./icon.svg）：禁止 #fragment、非法 % 转义、首段含 : 与路径穿越。
  const hashIdx = trimmed.indexOf("#");
  if (hashIdx >= 0 && trimmed.slice(hashIdx + 1) !== "") return `${prefix}地址格式无效。`;
  const beforeHash = hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed;
  const rawPath = beforeHash.split("?", 1)[0];
  if (pathUnescapeOnce(rawPath) === null || (!rawPath.startsWith("/") && rawPath.split("/")[0].includes(":"))) {
    return `${prefix}地址格式无效。`;
  }
  return hasPathTraversalSegment(rawPath) ? `${prefix}不能包含路径穿越。` : null;
}

// 对应 server.go validateAgentEndpoint -> validateHTTPBaseURL
export function validateAgentEndpointInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (CTRL_CHAR_RE.test(trimmed)) return "Agent 对接地址格式无效。";
  const schemeMatch = URL_SCHEME_RE.exec(trimmed);
  if (!schemeMatch) return "Agent 对接地址格式无效。";
  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== "http" && scheme !== "https") return "Agent 对接地址需为 http:// 或 https:// 地址。";
  return parseValidHTTPURL(trimmed, { disallowQuery: true, disallowFragment: true })
    ? null
    : "Agent 对接地址格式无效。";
}

// 对应 oauth.go sfValidateOIDCIssuerURL + SSRF 边界（仅允许公网 https://，不含 query/fragment/userinfo/私网字面量）
export function isValidOIDCIssuerURL(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || CTRL_CHAR_RE.test(trimmed) || /\s/.test(trimmed) || trimmed.includes("?") || trimmed.includes("#")) {
    return false;
  }
  const parts = parseValidHTTPURL(trimmed, { httpsOnly: true, disallowQuery: true, disallowFragment: true });
  return Boolean(parts && !isPrivateOrReservedHostLiteral(parts.rawHostname));
}

// 对应 server.go normalizeAdminPath（并阻止与非分离端口 /dashboard 重定向路由冲突）
export function validateAdminPathInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return "后台路径不能为空。";
  if (
    /\s/.test(trimmed) ||
    CTRL_CHAR_RE.test(trimmed) ||
    trimmed.startsWith("//") ||
    /[?#]/.test(trimmed) ||
    URL_SCHEME_RE.test(trimmed)
  ) {
    return "后台路径不能包含空格、:、\\、?、#、// 或路径穿越。";
  }
  const decoded = unescapePath(trimmed, 3);
  const rawSegments = decoded.value.split("/");
  if (
    !decoded.ok ||
    /\s/.test(decoded.value) ||
    CTRL_CHAR_RE.test(decoded.value) ||
    /[?#]/.test(decoded.value) ||
    rawSegments.some((s) => s === "." || s === ".." || s.includes(":") || s.includes("\\") || CTRL_CHAR_RE.test(s))
  ) {
    return "后台路径不能包含空格、:、\\、?、#、// 或路径穿越。";
  }
  const segments = rawSegments.filter(Boolean);
  if (segments.length === 0) return "后台路径不能为根路径 /。";
  const normalized = `/${segments.join("/")}`;
  if (RESERVED_ADMIN_PATHS.some((p) => normalized === p || normalized.startsWith(`${p}/`))) {
    return "后台路径不能与 /api、/assets、/ws 或 /dashboard 冲突。";
  }
  return null;
}
