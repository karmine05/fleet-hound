//go:build darwin

package backup

import "syscall"

const ioctlGetTermios = syscall.TIOCGETA
