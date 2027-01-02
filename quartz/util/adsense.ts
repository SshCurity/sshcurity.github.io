import { GlobalConfiguration } from "../cfg"

/** URL of the AdSense loader, or undefined when no publisher ID is configured. */
export function adsenseScriptSrc(cfg: GlobalConfiguration): string | undefined {
  const publisherId = cfg.adsense?.publisherId
  if (!publisherId) return undefined
  return `https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-${publisherId}`
}
