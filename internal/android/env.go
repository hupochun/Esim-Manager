package android

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"esim-manager/internal/domain"
)

type RuntimePaths struct {
	BaseDir  string
	LogsDir  string
	TmpDir   string
	DataDir  string
	CertsDir string
}

// DefaultRuntimePaths computes the standard subdirectory layout under baseDir
// (defaulting to /data/adb/esim_manager).
func DefaultRuntimePaths(baseDir string) RuntimePaths {
	base := strings.TrimSpace(baseDir)
	if base == "" {
		base = "/data/adb/esim_manager"
	}
	return RuntimePaths{
		BaseDir:  base,
		LogsDir:  filepath.Join(base, "logs"),
		TmpDir:   filepath.Join(base, "tmp"),
		DataDir:  filepath.Join(base, "data"),
		CertsDir: filepath.Join(base, "certs"),
	}
}

// EnsureRuntimeDirs creates the runtime directory hierarchy with safe permissions.
func EnsureRuntimeDirs(baseDir string) (RuntimePaths, error) {
	paths := DefaultRuntimePaths(baseDir)
	restricted := []string{paths.BaseDir, paths.DataDir, paths.CertsDir}
	for _, d := range restricted {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return paths, fmt.Errorf("mkdir %s: %w", d, err)
		}
		_ = os.Chmod(d, 0o700)
	}
	shared := []string{paths.LogsDir, paths.TmpDir}
	for _, d := range shared {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return paths, fmt.Errorf("mkdir %s: %w", d, err)
		}
		_ = os.Chmod(d, 0o755)
	}
	return paths, nil
}

// DetectRootManager identifies the active root manager strictly in priority order:
// APatch -> KernelSU -> Magisk, checking environment variables first and marker paths second.
func DetectRootManager(getenv func(string) string, stat func(string) (os.FileInfo, error)) domain.RootManager {
	if getenv == nil {
		getenv = os.Getenv
	}
	if stat == nil {
		stat = os.Stat
	}

	if strings.EqualFold(strings.TrimSpace(getenv("APATCH")), "true") || strings.TrimSpace(getenv("APATCH_VER_CODE")) != "" {
		return domain.RootManagerAPatch
	}
	if strings.EqualFold(strings.TrimSpace(getenv("KSU")), "true") || strings.TrimSpace(getenv("KSU_VER_CODE")) != "" {
		return domain.RootManagerKernelSU
	}
	if strings.TrimSpace(getenv("MAGISK_VER_CODE")) != "" {
		return domain.RootManagerMagisk
	}

	// Path fallback when running outside installer env (e.g. boot daemon)
	if _, err := stat("/data/adb/ap"); err == nil {
		return domain.RootManagerAPatch
	}
	if _, err := stat("/data/adb/ksu"); err == nil {
		return domain.RootManagerKernelSU
	}
	if _, err := stat("/data/adb/magisk"); err == nil {
		return domain.RootManagerMagisk
	}
	return domain.RootManagerNone
}

// GoArchToAndroidABI maps Go GOARCH values to canonical Android ABI names.
func GoArchToAndroidABI(goarch string) string {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "arm64", "aarch64":
		return "arm64-v8a"
	case "arm":
		return "armeabi-v7a"
	case "amd64", "x86_64":
		return "x86_64"
	case "386", "x86", "i386", "i686":
		return "x86"
	default:
		return goarch
	}
}

// AndroidABIToGoArch maps Android ABI or installer $ARCH values to Go GOARCH values.
func AndroidABIToGoArch(abi string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(abi)) {
	case "arm64-v8a", "arm64", "aarch64":
		return "arm64", nil
	case "armeabi-v7a", "armeabi", "arm":
		return "arm", nil
	case "x86_64", "x64", "amd64":
		return "amd64", nil
	case "x86", "i386", "i686":
		return "386", nil
	default:
		return "", fmt.Errorf("unsupported Android ABI %q", abi)
	}
}

// CurrentAndroidABI returns the Android ABI corresponding to runtime.GOARCH.
func CurrentAndroidABI() string {
	return GoArchToAndroidABI(runtime.GOARCH)
}

// GetAndroidAPILevel reads ro.build.version.sdk via CmdExec, returning 0 on host/non-Android.
func GetAndroidAPILevel(ctx context.Context, execer CmdExec) int {
	if execer == nil {
		return 0
	}
	val, err := GetProp(ctx, execer, "ro.build.version.sdk")
	if err != nil || val == "" {
		return 0
	}
	n, err := strconv.Atoi(val)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
