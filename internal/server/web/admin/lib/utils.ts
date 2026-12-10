export { cn } from "@cloudflare/kumo";

const ID_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

export function generatePrefixedID(prefix: string, length = 10): string {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  let id = "";
  for (const byte of bytes) {
    id += ID_ALPHABET[byte % ID_ALPHABET.length];
  }
  return `${prefix}${id}`;
}

// 抽屉（Sheet portal）挂载可能晚于渲染：双 rAF 后再聚焦校验出错的字段，
// 仍未挂载时再补一次 120ms 定时重试。
export function focusFieldElement(elementId: string, attempt = 0) {
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      const element = document.getElementById(elementId);
      if (element instanceof HTMLElement) {
        element.focus();
        return;
      }
      if (attempt < 1) {
        window.setTimeout(() => focusFieldElement(elementId, attempt + 1), 120);
      }
    });
  });
}
