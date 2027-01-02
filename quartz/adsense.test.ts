import test from "node:test"
import assert from "node:assert"
import fs from "node:fs"
import { GlobalConfiguration } from "./cfg"
import { addSharedMarkup } from "./util/sharedMarkup"

const cfg = { adsense: { publisherId: "pub-123" } } as GlobalConfiguration
const count = (s: string, needle: string) => s.split(needle).length - 1

test("ads.txt lists the publisher ID from quartz.config.ts", () => {
  // Read as text: importing the config pulls in .scss and inline scripts that tsx can't load.
  const id = fs.readFileSync("quartz.config.ts", "utf8").match(/publisherId: "(pub-\d{16})"/)?.[1]
  assert(id)
  assert.strictEqual(
    fs.readFileSync("ads.txt", "utf8").trim(),
    `google.com, ${id}, DIRECT, f08c47fec0942fa0`,
  )
})

test("tool pages get one AdSense script in head and links to both languages", () => {
  const out = addSharedMarkup("<head></head><body><p>x</p></body>", cfg)
  assert.strictEqual(count(out, "adsbygoogle.js?client=ca-pub-123"), 1)
  assert(out.indexOf("adsbygoogle.js") < out.indexOf("</head>"))
  for (const lang of ["ko", "en"]) {
    for (const page of ["about", "contact", "privacy-policy"]) {
      assert.strictEqual(count(out, `href="/${lang}/${page}"`), 1)
    }
  }
})

test("policy links go before the marker, or before </body> when it is missing", () => {
  const html = '<head></head><body><div id="list"></div></body>'
  const at = addSharedMarkup(html, cfg, '<div id="list">')
  assert(at.indexOf("<nav") < at.indexOf('<div id="list">'))
  assert(addSharedMarkup(html, cfg, "<missing>").endsWith("</nav>\n</body>"))
})

test("no AdSense script without a publisher ID, and malformed pages fail the build", () => {
  assert(
    !addSharedMarkup("<head></head><body></body>", {} as GlobalConfiguration).includes("<script"),
  )
  assert.throws(() => addSharedMarkup("<p>no head</p>", cfg))
})
