package flows

import "golang.org/x/sys/windows"

// WSAEACCES isn't among them: a program that blocks one address blocks it for the
// app before Net Switch dials, so here it means that the whole line is blocked,
// as by a VPN's kill switch.
var (
	errnoRefused     = []error{windows.WSAECONNREFUSED}
	errnoUnreachable = []error{windows.WSAEHOSTUNREACH, windows.WSAENETUNREACH}
	errnoTimeout     = []error{windows.WSAETIMEDOUT}
)
