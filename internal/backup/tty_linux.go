//go:build linux

package backup

import "syscall"

const ioctlGetTermios = syscall.TCGETS
