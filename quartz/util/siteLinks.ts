import { SiteLang } from "./i18nRouting"

/** About / contact / privacy pages that every page links to, per site language. */
export function policyLinks(lang: SiteLang): { text: string; href: string }[] {
  return lang === "en"
    ? [
        { text: "About", href: "/en/about" },
        { text: "Contact", href: "/en/contact" },
        { text: "Privacy Policy", href: "/en/privacy-policy" },
      ]
    : [
        { text: "소개", href: "/ko/about" },
        { text: "연락처", href: "/ko/contact" },
        { text: "개인정보처리방침", href: "/ko/privacy-policy" },
      ]
}
