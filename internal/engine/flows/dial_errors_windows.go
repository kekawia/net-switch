package flows

import "golang.org/x/sys/windows"

var (
	errnoRefused     = []error{windows.WSAECONNREFUSED}
	errnoUnreachable = []error{windows.WSAEHOSTUNREACH, windows.WSAENETUNREACH, windows.WSAEACCES}
	errnoTimeout     = []error{windows.WSAETIMEDOUT}
)
