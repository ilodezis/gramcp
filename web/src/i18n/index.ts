import { en, type I18nKey } from "./en";
import { ru } from "./ru";

export type Lang = "en" | "ru";
export type { I18nKey };

const DICTIONARIES: Record<Lang, Record<I18nKey, string>> = { en, ru };

export function translate(
  lang: Lang,
  key: I18nKey,
  vars?: Record<string, string | number>,
): string {
  const dict = DICTIONARIES[lang] ?? DICTIONARIES.en;
  let text = dict[key] ?? DICTIONARIES.en[key] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      text = text.replaceAll(`{${k}}`, String(v));
    }
  }
  return text;
}
