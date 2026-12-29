#!/usr/bin/env bash
# 포트폴리오 HTML/ZIP 빌드 — docs/portfolio.md 한 파일을 docs/build/build/ 에 생성
#   ./build.sh       : 표지 대체 → 제목 한 단계 올림 → 주석 제거 → 검사 → portfolio.html
#   ./build.sh zip   : (build/$NAME.pdf 저장 후) 배포용 ZIP 조립
set -euo pipefail
cd "$(dirname "$0")"
ROOT=../..
W=$ROOT/docs
B=build
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
NAME="김승원_IPsec_VPN_게이트웨이_포트폴리오"
REPO="github.com/loquemedalagana/ipsec-gateway-lab"   # 표지(cover.html)의 {{REPO}} 자리에 들어간다

build_html() {
  mkdir -p "$B"
  python3 - "$W" "$T/portfolio.md" "$REPO" <<'PY'
import sys, re, os
w, out, repo = sys.argv[1:]
cover = open("cover.html", encoding="utf-8").read().replace("{{REPO}}", repo)
lines = open(f"{w}/portfolio.md", encoding="utf-8").read().split("\n")
# 1) '## 0. 요약' 앞의 '# 제목'·메타데이터·한 줄 요약 인용 블록은 표지(cover.html)가 대신한다
start = next((i for i, l in enumerate(lines) if re.match(r"## 0\. ", l)), None)
if start is None:
    sys.exit("!! docs/portfolio.md 에서 '## 0. 요약' 을 찾지 못했다")
# 2) print.css 의 위계(h1=장, h2=절, h3=소제목)에 맞춰 제목을 한 단계 올린다. 코드 블록 안의 '# 주석'은 그대로 둔다
#    장(1~5)과 부록 앞에는 쪽 나눔을 넣는다. 0장은 표지 끝의 쪽 나눔 바로 뒤에 온다
body, fence, n_up, n_pb = [], False, 0, 0
for l in lines[start:]:
    if l.lstrip().startswith("```"):
        fence = not fence
    elif not fence and re.match(r"#{2,4} ", l):
        l = l[1:]; n_up += 1
        if re.match(r"# (?:[1-5]\.|부록)", l):
            body += ['<div class="pagebreak"></div>', ""]; n_pb += 1
    body.append(l)
s = cover + "\n\n" + "\n".join(body)
n_comments = len(re.findall(r"<!--.*?-->", s, flags=re.S))
s = re.sub(r"[ 	]*<!--.*?-->", "", s, flags=re.S)
missing = [f for f in re.findall(r"!\[[^\]]*\]\((diagrams/[^)\s]+\.svg)\)", s) if not os.path.isfile(f"{w}/{f}")]
if missing:
    sys.exit("!! 그림 파일이 없다 (먼저 ./render_figures.sh): " + ", ".join(missing))
open(out, "w", encoding="utf-8").write(s)
print(f"  표지로 대체 {start}줄 제거, 제목 {n_up}개 한 단계 올림, 쪽 나눔 {n_pb}개, 주석 {n_comments}개 제거")
PY
  mkdir -p "$T/diagrams"; cp "$W"/diagrams/*.svg "$T/diagrams/"; cp print.css "$T/"
  ( cd "$T" && pandoc portfolio.md -f markdown -t html5 --embed-resources --standalone --css print.css --metadata pagetitle="IPsec VPN 게이트웨이와 접근통제 분리 설계" -o portfolio.html )
  python3 - "$T/portfolio.html" "$T/portfolio.md" <<'PY2'
import sys, re
p, md = sys.argv[1:]; s = open(p, encoding="utf-8").read()
s = re.sub(r"<colgroup>.*?</colgroup>\s*", "", s, flags=re.S)
def capfix(m):
    inner = re.sub(r"^(그림 \d+\.)", r"<b>\1</b>", m.group(1))
    return f'<p class="caption">{inner}</p>'
s = re.sub(r"<p><em>((?:(?!</?p[ >]).)*?)</em></p>", capfix, s, flags=re.S)
s = re.sub(r'</figure>\s*(<p class="caption">(?:(?!</p>).)*?</p>)', r'\1</figure>', s, flags=re.S)
s = re.sub(r'(<pre[^>]*>(?:(?!</pre>).)*?</pre>)\s*(<p class="caption">(?:(?!</p>).)*?</p>)', r'<div class="codecap">\1\2</div>', s, flags=re.S)
s = re.sub(r'(<h2[^>]*>)(\d+\.\d+)(\s)', r'\1<span class="secnum">\2</span>\3', s)
s = s.replace("<p><strong>출처</strong>", '<p class="src"><b>출처</b>')
# 검사: 본문이 가리킨 그림이 모두 HTML 안에 들어갔는지 (파일 경로로 남은 것이 있으면 실패)
want = len(re.findall(r"!\[[^\]]*\]\(diagrams/[^)\s]+\.svg\)", open(md, encoding="utf-8").read()))
got = len(re.findall(r'<img[^>]+src="data:image/svg\+xml', s))
left = len(re.findall(r'<img[^>]+src="diagrams/', s))
if got != want or left:
    sys.exit(f"!! 그림 임베드 실패: 본문 {want}개, HTML 에 들어간 것 {got}개, 경로로 남은 것 {left}개")
open(p, "w", encoding="utf-8").write(s)
n_cap = s.count('<p class="caption">')
print(f"  그림 {got}개 임베드, 캡션 {n_cap}개")
PY2
  cp "$T/portfolio.html" "$T/portfolio.md" "$B/"
  echo "== 완료: docs/build/$B/portfolio.html ($(du -h "$B/portfolio.html" | cut -f1))"
  echo "   Chrome으로 열어 Cmd+P → PDF로 저장 (A4, 배경 그래픽 켜기) → docs/build/$B/$NAME.pdf"
}

build_zip() {
  local pdf="$B/$NAME.pdf"
  [ -f "$pdf" ] || { echo "!! $pdf 가 없습니다. 먼저 HTML을 Chrome으로 PDF 저장해 주세요."; exit 1; }
  local Z="$T/zip_root" out="$NAME.zip"
  mkdir -p "$Z"
  cp "$pdf" "$Z/"
  rsync -a --exclude '.DS_Store' --exclude '*.log' "$ROOT/lab/" "$Z/lab/"
  rsync -a --exclude '.DS_Store' --exclude '*.log' "$ROOT/cilium/" "$Z/cilium/"
  mkdir -p "$Z/docs/diagrams"; cp "$W"/diagrams/*.mmd "$W"/diagrams/*.svg "$Z/docs/diagrams/"
  ( cd "$Z" && zip -qr "$T/$out" . -x '.*' )
  cp "$T/$out" "$B/$out"
  echo "== 완료: docs/build/$B/$out ($(du -h "$B/$out" | cut -f1))"
}

case "${1:-html}" in
  html) build_html ;;
  zip)  build_zip ;;
  *) echo "usage: $0 [html|zip]"; exit 2 ;;
esac
