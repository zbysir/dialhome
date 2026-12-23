package connect

import (
	"fmt"
	"strings"

	"github.com/pion/logging"
)

// iceLog passes on what pion says about TURN going wrong (the relay out of reach, "486 Allocation Quota Reached"),
// which was lost before: all that was left of it was "no path to the other device".
type iceLog struct {
	logging.LeveledLogger // the usual one, for everything else
	logf                  func(string, ...any)
}

type iceLogs struct {
	*logging.DefaultLoggerFactory
	logf func(string, ...any)
}

func (f iceLogs) NewLogger(scope string) logging.LeveledLogger {
	return iceLog{f.DefaultLoggerFactory.NewLogger(scope), f.logf}
}

func (l iceLog) Warnf(format string, a ...any) {
	if s := fmt.Sprintf(format, a...); strings.Contains(s, "TURN") {
		l.logf("connect: %s", s)
		return
	}
	l.LeveledLogger.Warnf(format, a...)
}
