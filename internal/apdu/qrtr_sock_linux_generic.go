//go:build linux && !386

package apdu

import (
	"runtime"
	"syscall"
	"unsafe"
)

func qrtrSendto(fd int, payload []byte, addr *sockaddrQRTR) error {
	var p uintptr
	if len(payload) > 0 {
		p = uintptr(unsafe.Pointer(&payload[0]))
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_SENDTO,
		uintptr(fd),
		p,
		uintptr(len(payload)),
		0,
		uintptr(unsafe.Pointer(addr)),
		unsafe.Sizeof(*addr),
	)
	runtime.KeepAlive(payload)
	runtime.KeepAlive(addr)
	if errno != 0 {
		return errno
	}
	return nil
}

func qrtrRecvfrom(fd int, buf []byte, from *sockaddrQRTR) (int, error) {
	var p uintptr
	if len(buf) > 0 {
		p = uintptr(unsafe.Pointer(&buf[0]))
	}
	addrLen := uint32(unsafe.Sizeof(*from))
	n, _, errno := syscall.Syscall6(
		syscall.SYS_RECVFROM,
		uintptr(fd),
		p,
		uintptr(len(buf)),
		0,
		uintptr(unsafe.Pointer(from)),
		uintptr(unsafe.Pointer(&addrLen)),
	)
	runtime.KeepAlive(buf)
	runtime.KeepAlive(from)
	runtime.KeepAlive(&addrLen)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

func qrtrGetsockname(fd int, addr *sockaddrQRTR) error {
	addrLen := uint32(unsafe.Sizeof(*addr))
	_, _, errno := syscall.Syscall(
		syscall.SYS_GETSOCKNAME,
		uintptr(fd),
		uintptr(unsafe.Pointer(addr)),
		uintptr(unsafe.Pointer(&addrLen)),
	)
	runtime.KeepAlive(addr)
	runtime.KeepAlive(&addrLen)
	if errno != 0 {
		return errno
	}
	return nil
}
