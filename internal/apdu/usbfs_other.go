//go:build !linux

package apdu

import (
	"fmt"
	"runtime"
)

func openLinuxUsbfsCCID(dev USBCCIDDeviceInfo) (CCIDBulkTransport, error) {
	return nil, fmt.Errorf("linux usbfs CCID ioctl unavailable on %s (dev=%s)", runtime.GOOS, dev.DevNodePath)
}
