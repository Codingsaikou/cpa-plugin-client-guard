package agent

import (
	"fmt"
	"html"
	"net/url"
	"strings"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/config"
)

// RenderBridgeHTML returns a ~2 KB lightweight HTML page served at /v0/resource/plugins/client-guard/ui
// so CPA's native Management Center menu seamlessly embeds the unified v3.0 Guard Control Plane Console
// without bloating the .so plugin binary with a multi-hundred-KB SPA bundle.
func RenderBridgeHTML(consolePublicURL, nodeID string, snapshotRev int64, globalMode string) []byte {
	target := strings.TrimSpace(consolePublicURL)
	if target == "" {
		target = "/guard/"
	}
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	embedURL := target + sep + "node=" + url.QueryEscape(nodeID) + "&embed=1"
	openURL := target + sep + "node=" + url.QueryEscape(nodeID)

	safeEmbed := html.EscapeString(embedURL)
	safeOpen := html.EscapeString(openURL)
	safeNode := html.EscapeString(nodeID)
	safeMode := html.EscapeString(globalMode)

	page := fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Client Guard v%s — %s</title>
<style>
  html,body{margin:0;padding:0;height:100%%;background:#f4f6fa;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#111827}
  .bar{height:40px;padding:0 14px;display:flex;align-items:center;justify-content:space-between;background:#ffffff;border-bottom:1px solid #e5e7eb;font-size:13px;box-sizing:border-box}
  .meta{display:flex;align-items:center;gap:10px}
  .pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;background:#eef2ff;color:#3730a3;font-weight:600}
  .btn{text-decoration:none;padding:4px 10px;border-radius:6px;background:#2563eb;color:#fff;font-size:12px;font-weight:500}
  .btn:hover{background:#1d4ed8}
  iframe{display:block;width:100%%;height:calc(100vh - 40px);border:0;background:#f4f6fa}
</style>
</head>
<body>
<div class="bar">
  <div class="meta">
    <strong>Client Guard v%s</strong>
    <span class="pill">节点：%s</span>
    <span class="pill">模式：%s</span>
    <span class="pill">快照 rev-%d</span>
  </div>
  <a class="btn" href="%s" target="_blank" rel="noopener">新窗口打开统一控制台 ↗</a>
</div>
<iframe src="%s" title="Client Guard Control Plane Console" allow="clipboard-write"></iframe>
</body>
</html>`, config.PluginVersion, safeNode, config.PluginVersion, safeNode, safeMode, snapshotRev, safeOpen, safeEmbed)
	return []byte(page)
}
