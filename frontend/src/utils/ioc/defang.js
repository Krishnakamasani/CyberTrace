/**
 * Refang obfuscated indicators such as hxxp://, [.], (.), and [@].
 * @param {string} raw
 * @returns {{ refanged: string, steps: string[] }}
 */
export function refangIoc(raw) {
  let text = String(raw || '').trim();
  const steps = [];

  if (/hxxps?:\/\//i.test(text)) {
    text = text.replace(/hxxps?:\/\//gi, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'));
    steps.push('Replaced hxxp/hxxps scheme obfuscation');
  }
  if (/\[?:\/\/\]?/.test(text) && /\[:\/\/\]/.test(text)) {
    text = text.replace(/\[:\/\/\]/g, '://');
    steps.push('Removed [://] brackets');
  }
  if (/(\[\.\]|\(\.\)|\{.\})/i.test(text)) {
    text = text.replace(/\[\.\]/g, '.').replace(/\(\.\)/g, '.').replace(/\{\.\}/g, '.');
    steps.push('Replaced bracketed dots ([.], (.))');
  }
  if (/(\[@\]|\(at\)|\[at\])/i.test(text)) {
    text = text.replace(/\[@\]|\(at\)|\[at\]/gi, '@');
    steps.push('Replaced obfuscated @ marker');
  }

  return { refanged: text, steps };
}

/**
 * Defang an indicator for safe display/export.
 * @param {string} value
 * @returns {string}
 */
export function defangIoc(value) {
  const s = String(value || '');
  return s
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]')
    .replace(/@/g, '[@]');
}
