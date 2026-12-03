//go:build linux && 386

package apdu

import (
	"runtime"
	"syscall"
	"unsafe"
)

const (
	socketcallGetsockname = 6
	socketcallSendto      = 11
	socketcallRecvfrom    = 12
)

func qrtrGetsockname(fd int, addr *sockaddrQRTR) error {
	addrLen := uint32(unsafe.Sizeof(*addr))
	args := [3]uintptr{
		uintptr(fd),
		uintptr(unsafe.Pointer(addr)),
		uintptr(unsafe.Pointer(&addrLen)),
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_SOCKETCALL,
		socketcallGetsockname,
		uintptr(unsafe.Pointer(&args[0])),
		0,
	)
	runtime.KeepAlive(addr)
	runtime.KeepAlive(&addrLen)
	runtime.KeepAlive(&args)
	if errno != 0 {
		return errno
	}
	return nil
}

func qrtrSendto(fd int, payload []byte, addr *sockaddrQRTR) error {
	var p uintptr
	if len(payload) > 0 {
		p = uintptr(unsafe.Pointer(&payload[0]))
	}
	args := [6]uintptr{
		uintptr(fd),
		p,
		uintptr(len(payload)),
		0,
		uintptr(unsafe.Pointer(addr)),
		unsafe.Sizeof(*addr),
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_SOCKETCALL,
		socketcallSendto,
		uintptr(unsafe.Pointer(&args[0])),
		0,
	)
	runtime.KeepAlive(payload)
	runtime.KeepAlive(addr)
	runtime.KeepAlive(&args)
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
	args := [6]uintptr{
		uintptr(fd),
		p,
		uintptr(len(buf)),
		0,
		uintptr(unsafe.Pointer(from)),
		uintptr(unsafe.Pointer(&addrLen)),
	}
	n, _, errno := syscall.Syscall(
		syscall.SYS_SOCKETCALL,
		socketcallRecvfrom,
		uintptr(unsafe.Pointer(&args[0])),
		0,
	)
	runtime.KeepAlive(buf)
	runtime.KeepAlive(from)
	runtime.KeepAlive(&addrLen)
	runtime.KeepAlive(&args)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}
