package sqlstore

import (
	"bytes"
	"encoding/csv"
	"strconv"
	"strings"
	"time"

	"github.com/Codingsaikou/cpa-plugin-client-guard/internal/domain/audit"
	"github.com/MoeForge/moego/json"
)

func FormatEventsCSV(events []audit.Event) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"ID", "时间(UTC)", "节点", "阶段", "动作", "密钥", "密钥备注",
		"调用方", "来源IP", "识别客户端", "可信度", "伪造声明",
		"目标渠道", "凭证类型", "命中规则", "风险分", "风险标签", "原因",
	})
	for _, ev := range events {
		_ = w.Write([]string{
			strconv.FormatInt(ev.ID, 10),
			ev.Timestamp.UTC().Format(time.RFC3339),
			ev.NodeID,
			ev.Phase,
			ev.EffectiveAction,
			ev.KeyMask,
			ev.KeyLabel,
			ev.CallerID,
			ev.ClientIP,
			string(ev.DetectedClient),
			ev.Confidence,
			string(ev.ClaimedClient),
			ev.TargetProvider,
			ev.TargetAuthType,
			ev.MatchedRule,
			strconv.Itoa(ev.RiskScore),
			strings.Join(ev.RiskTags, ","),
			ev.Reason,
		})
	}
	w.Flush()
	return buf.Bytes()
}

func FormatEventsJSONL(events []audit.Event) []byte {
	var buf bytes.Buffer
	for _, ev := range events {
		raw, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}
