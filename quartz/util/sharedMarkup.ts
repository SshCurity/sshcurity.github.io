import { GlobalConfiguration } from "../cfg"
import { adsenseScriptSrc } from "./adsense"
import { policyLinks } from "./siteLinks"

// 도구 페이지는 Quartz의 Head/Footer를 거치지 않으므로, 모든 페이지에 들어가는
// AdSense 코드와 정책 페이지 링크를 복사하면서 넣는다. 원본 index.html은 바꾸지 않는다.
// linksBefore: 정책 링크를 넣을 위치의 표식. 없거나 못 찾으면 </body> 앞에 넣는다.
export function addSharedMarkup(
  html: string,
  cfg: GlobalConfiguration,
  linksBefore?: string,
): string {
  const headEnd = html.indexOf("</head>")
  const bodyEnd = html.lastIndexOf("</body>")
  if (headEnd === -1 || bodyEnd < headEnd) {
    throw new Error("LocalTools: index.html must contain </head> and </body>")
  }
  const marker = linksBefore ? html.indexOf(linksBefore, headEnd) : -1
  const navAt = marker === -1 ? bodyEnd : marker
  const src = adsenseScriptSrc(cfg)
  const script = src ? `<script async src="${src}" crossorigin="anonymous"></script>\n` : ""
  const links = [...policyLinks("ko"), ...policyLinks("en")]
    .map(({ text, href }) => `<a href="${href}">${text}</a>`)
    .join("\n")
  const nav = `<nav aria-label="사이트 정보" style="display:flex;flex-wrap:wrap;justify-content:center;gap:.25rem 1rem;margin:1.25rem auto;padding:0 1.25rem;font-size:.8rem">\n${links}\n</nav>\n`
  return html.slice(0, headEnd) + script + html.slice(headEnd, navAt) + nav + html.slice(navAt)
}
