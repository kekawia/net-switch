package tcp

// ProbeSend reports the peer's advertised window, the payload limit, bytes and
// segments in flight and the peer's window scale. Probe builds only.
func (e *Endpoint) ProbeSend() (window, mss, inflight, outstanding int, scale uint8) {
	e.LockUser()
	defer e.UnlockUser()
	if s := e.snd; s != nil {
		return int(s.SndWnd), s.MaxPayloadSize, int(s.SndUna.Size(s.SndNxt)), s.Outstanding, s.SndWndScale
	}
	return 0, 0, 0, 0, 0
}
