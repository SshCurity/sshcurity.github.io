import { FilePath, joinSegments } from "../../util/path"
import { QuartzEmitterPlugin } from "../types"
import fs from "fs"
import path from "path"
import { dirname } from "path"
import { addSharedMarkup } from "../../util/sharedMarkup"

// 로컬 전용 정적 도구(보안이슈 트래커, CVE·PoC 트래커)의 index.html 및
// 지연 로드 데이터 조각(data-*.js)을 빌드마다 public/ 아래로 복사한다.
const TOOL_DIRS: { srcDir: string; destDir: string; linksBefore?: string }[] = [
  { srcDir: "보안이슈", destDir: "security-issues" },
  // 이 목록은 스크롤할 때마다 늘어나 맨 아래에 닿기 어려우므로 정책 링크를 목록 위에 둔다.
  { srcDir: "CVE-PoC", destDir: "CVE-PoC", linksBefore: '<div class="toolbar-outer">' },
]

export const LocalTools: QuartzEmitterPlugin = () => ({
  name: "LocalTools",
  async *emit({ argv, cfg }) {
    for (const { srcDir, destDir, linksBefore } of TOOL_DIRS) {
      const absSrcDir = path.join(process.cwd(), srcDir)
      if (!fs.existsSync(absSrcDir)) continue

      const entries = await fs.promises.readdir(absSrcDir, { withFileTypes: true })
      const filesToCopy = entries
        .filter((e) => e.isFile() && (e.name === "index.html" || /^data-.*\.js$/.test(e.name)))
        .map((e) => e.name)

      for (const fileName of filesToCopy) {
        const src = path.join(absSrcDir, fileName)
        const dest = joinSegments(argv.output, destDir, fileName) as FilePath
        await fs.promises.mkdir(dirname(dest), { recursive: true })
        if (fileName === "index.html") {
          const html = await fs.promises.readFile(src, "utf8")
          await fs.promises.writeFile(dest, addSharedMarkup(html, cfg.configuration, linksBefore))
        } else {
          await fs.promises.copyFile(src, dest)
        }
        yield dest
      }
    }
  },
  async *partialEmit() {},
})
