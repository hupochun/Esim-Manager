//go:build !linux

package apdu

import (
	"context"
	"fmt"
	"runtime"
	"time"
)

func dialLinuxQRTRUIM(_ context.Context, _ time.Duration) (QMIPacketTransport, error) {
	return nil, fmt.Errorf("AF_QIPCRTR QMI UIM socket unavailable on %s", runtime.GOOS)
}
