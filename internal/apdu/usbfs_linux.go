//go:build linux

package apdu

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// Linux <linux/usbdevice_fs.h> struct usbdevfs_bulktransfer:
// On 32-bit (386/arm): 4 + 4 + 4 + 4 = 16 bytes -> _IOWR('U', 2, 16)
// On 64-bit (arm64/amd64): 4 + 4 + 4 + 4(pad) + 8 = 24 bytes -> _IOWR('U', 2, 24)
type usbdevfsBulktransfer struct {
	EP      uint32
	Len     uint32
	Timeout uint32
	Data    uintptr
}

type usbdevfsIoctl struct {
	Ifno      int32
	IoctlCode int32
	Data      uintptr
}

const (
	iocNRBits   = 8
	iocTypeBits = 8
	iocSizeBits = 14

	iocNRShift   = 0
	iocTypeShift = iocNRShift + iocNRBits
	iocSizeShift = iocTypeShift + iocTypeBits
	iocDirShift  = iocSizeShift + iocSizeBits

	iocWrite = 1
	iocRead  = 2

	usbdevfsDisconnect = 22
)

func usbIoctlIOR(nr uintptr, size uintptr) uintptr {
	return (iocRead << iocDirShift) | (uintptr('U') << iocTypeShift) | (nr << iocNRShift) | (size << iocSizeShift)
}

func usbIoctlIOWR(nr uintptr, size uintptr) uintptr {
	return ((iocRead | iocWrite) << iocDirShift) | (uintptr('U') << iocTypeShift) | (nr << iocNRShift) | (size << iocSizeShift)
}

func usbIoctlNone(nr uintptr) uintptr {
	return (uintptr('U') << iocTypeShift) | (nr << iocNRShift)
}

type linuxUsbfsTransport struct {
	file   *os.File
	ifNum  uint32
	epOut  uint8
	epIn   uint8
	closed bool
}

func openLinuxUsbfsCCID(dev USBCCIDDeviceInfo) (CCIDBulkTransport, error) {
	f, err := os.OpenFile(dev.DevNodePath, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open usbfs %s: %w", dev.DevNodePath, err)
	}

	ifNum := uint32(dev.InterfaceNumber)

	// Best-effort detach any kernel driver holding the CCID interface via USBDEVFS_IOCTL + USBDEVFS_DISCONNECT.
	disc := usbdevfsIoctl{
		Ifno:      int32(ifNum),
		IoctlCode: int32(usbIoctlNone(usbdevfsDisconnect)),
		Data:      0,
	}
	_, _, _ = syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		usbIoctlIOWR(18, unsafe.Sizeof(disc)),
		uintptr(unsafe.Pointer(&disc)),
	)
	runtime.KeepAlive(&disc)

	// Claim USB CCID interface: USBDEVFS_CLAIMINTERFACE = _IOR('U', 15, unsigned int)
	claimReq := usbIoctlIOR(15, unsafe.Sizeof(ifNum))
	var errno syscall.Errno
	for attempt := 0; attempt < 16; attempt++ {
		_, _, errno = syscall.Syscall(
			syscall.SYS_IOCTL,
			f.Fd(),
			claimReq,
			uintptr(unsafe.Pointer(&ifNum)),
		)
		if errno != syscall.EINTR {
			break
		}
	}
	runtime.KeepAlive(&ifNum)
	if errno != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("USBDEVFS_CLAIMINTERFACE(%d) on %s: %w", ifNum, dev.DevNodePath, errno)
	}

	epOut := dev.BulkOutEP
	if epOut == 0 {
		epOut = 0x02
	}
	epIn := dev.BulkInEP
	if epIn == 0 {
		epIn = 0x81
	}

	return &linuxUsbfsTransport{
		file:  f,
		ifNum: ifNum,
		epOut: epOut,
		epIn:  epIn,
	}, nil
}

func usbBulkDeadline(ctx context.Context, timeoutMs int) time.Time {
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	dl := time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)
	if ctx != nil {
		if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
			return cdl
		}
	}
	return dl
}

func (t *linuxUsbfsTransport) BulkOut(ctx context.Context, data []byte, timeoutMs int) error {
	deadline := usbBulkDeadline(ctx, timeoutMs)
	var ptr uintptr
	if len(data) > 0 {
		ptr = uintptr(unsafe.Pointer(&data[0]))
	}
	req := usbdevfsBulktransfer{
		EP:   uint32(t.epOut),
		Len:  uint32(len(data)),
		Data: ptr,
	}
	ioctlCode := usbIoctlIOWR(2, unsafe.Sizeof(req))
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return context.DeadlineExceeded
		}
		remMs := int(rem.Milliseconds())
		if remMs < 1 {
			remMs = 1
		}
		req.Timeout = uint32(remMs)
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			t.file.Fd(),
			ioctlCode,
			uintptr(unsafe.Pointer(&req)),
		)
		runtime.KeepAlive(data)
		runtime.KeepAlive(&req)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return fmt.Errorf("USBDEVFS_BULK out ep=0x%02x: %w", t.epOut, errno)
		}
		return nil
	}
}

func (t *linuxUsbfsTransport) BulkIn(ctx context.Context, maxLen int, timeoutMs int) ([]byte, error) {
	if maxLen <= 0 {
		maxLen = 1024
	}
	deadline := usbBulkDeadline(ctx, timeoutMs)
	buf := make([]byte, maxLen)
	req := usbdevfsBulktransfer{
		EP:   uint32(t.epIn),
		Len:  uint32(len(buf)),
		Data: uintptr(unsafe.Pointer(&buf[0])),
	}
	ioctlCode := usbIoctlIOWR(2, unsafe.Sizeof(req))
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, context.DeadlineExceeded
		}
		remMs := int(rem.Milliseconds())
		if remMs < 1 {
			remMs = 1
		}
		req.Timeout = uint32(remMs)
		n, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			t.file.Fd(),
			ioctlCode,
			uintptr(unsafe.Pointer(&req)),
		)
		runtime.KeepAlive(buf)
		runtime.KeepAlive(&req)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return nil, fmt.Errorf("USBDEVFS_BULK in ep=0x%02x: %w", t.epIn, errno)
		}
		if int(n) > len(buf) {
			n = uintptr(len(buf))
		}
		return buf[:int(n)], nil
	}
}

func (t *linuxUsbfsTransport) Close() error {
	if t.closed {
		return nil
	}
	t.closed = true
	ifNum := t.ifNum
	releaseReq := usbIoctlIOR(16, unsafe.Sizeof(ifNum))
	for attempt := 0; attempt < 8; attempt++ {
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			t.file.Fd(),
			releaseReq,
			uintptr(unsafe.Pointer(&ifNum)),
		)
		if errno != syscall.EINTR {
			break
		}
	}
	runtime.KeepAlive(&ifNum)
	return t.file.Close()
}
