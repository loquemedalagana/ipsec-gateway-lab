#!/usr/bin/env bash
# 그림 렌더링 — 맥에서 실행 (mmdc + 맥의 Google Chrome)
#   ./render_figures.sh                   : 그림 1~8 전부
#   ./render_figures.sh 01_topology ...   : 지정한 그림만
# 설정: docs/diagrams/mermaid.json (색·글꼴·간격)
# 주의: 설치된 mmdc 12 는 mermaid.json 의 flowchart.htmlLabels=false 를 따르지 않는다.
#       글자 잘림을 막는 htmlLabels=false 와 자동 줄바꿈 폭(wrappingWidth)은 각 .mmd 첫 줄의 init 에서 준다
set -euo pipefail
cd "$(dirname "$0")/../diagrams"
CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
[ -x "$CHROME" ] || { echo "!! Google Chrome 이 없다: $CHROME"; exit 1; }
command -v mmdc >/dev/null || { echo "!! mmdc 가 없다: brew install mermaid-cli"; exit 1; }
PP=$(mktemp); printf '{"executablePath": "%s"}\n' "$CHROME" > "$PP"
FIGS=("$@"); [ ${#FIGS[@]} -gt 0 ] || FIGS=(01_topology 02_esp_encap 03_manual_vs_ike 04_failure_cases 05_arp_spoofing 06_gw_vs_cilium 07_nft_policy_flow 08_capture_point)
for f in "${FIGS[@]}"; do
  echo "== $f"
  mmdc -c mermaid.json -p "$PP" -i "$f.mmd" -o "$f.svg" -b white
done
rm -f "$PP"
ls -la "${FIGS[@]/%/.svg}"
