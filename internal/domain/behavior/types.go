package behavior

const maxBehaviorBodyScanBytes = 128 * 1024

// RiskSignalScore describes one individual inspection signal attached to a caller profile.
type RiskSignalScore struct {
	Tag    string `json:"tag"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

type bodySignals struct {
	deviceID      string
	sessionID     string
	messageCount  int
	singleTurn    bool
	hasTools      bool
	hasToolResult bool
	uaVariant     string
	proxyHeaders  []string
}
