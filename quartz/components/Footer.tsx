import { QuartzComponent, QuartzComponentConstructor, QuartzComponentProps } from "./types"
import style from "./styles/footer.scss"
import { version } from "../../package.json"
import { i18n } from "../i18n"
import { currentLang, pageLocale } from "../util/i18nRouting"
import { policyLinks } from "../util/siteLinks"

interface Options {
  links: Record<string, string>
}

export default ((opts?: Options) => {
  const Footer: QuartzComponent = ({ displayClass, cfg, fileData }: QuartzComponentProps) => {
    const year = new Date().getFullYear()
    const pageLang = fileData.slug ? currentLang(fileData.slug) : undefined
    const locale = pageLocale(pageLang, cfg.locale)
    // Pages outside /ko/ and /en/ (site root, 404, tags) have no language: link to both.
    const links = [
      ...(pageLang ? policyLinks(pageLang) : [...policyLinks("ko"), ...policyLinks("en")]),
      ...Object.entries(opts?.links ?? {}).map(([text, href]) => ({ text, href })),
    ]
    return (
      <footer class={`${displayClass ?? ""}`}>
        <p>
          {i18n(locale).components.footer.createdWith}{" "}
          <a href="https://quartz.jzhao.xyz/">Quartz v{version}</a> © {year}
        </p>
        {links.length > 0 && (
          <ul>
            {links.map(({ text, href }) => (
              <li>
                <a href={href}>{text}</a>
              </li>
            ))}
          </ul>
        )}
      </footer>
    )
  }

  Footer.css = style
  return Footer
}) satisfies QuartzComponentConstructor
