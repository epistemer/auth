package auth

import "time"

// The keys A34–A36 and A52 added (interface §4.14). Config doesn't name them, so a
// config written before them still works: each is an optional getter, read
// each time as the others are, with the default when the config lacks it.
// New checks the ones a config has against their ranges.

type confirmLifetimeGetter interface{ AuthConfirmLifetime() time.Duration }
type pinLengthGetter interface{ AuthPINLength() int }
type pinTriesGetter interface{ AuthPINTries() int }
type sessionMaxGetter interface{ AuthSessionMax() int }

// throttleFirstGetter is A52's key.
type throttleFirstGetter interface{ AuthThrottleFirst() time.Duration }

func (a *Auth) confirmLifetime() time.Duration {
	if g, ok := a.cfg.(confirmLifetimeGetter); ok {
		return g.AuthConfirmLifetime()
	}
	return 2 * time.Minute
}

func (a *Auth) pinLength() int {
	if g, ok := a.cfg.(pinLengthGetter); ok {
		return g.AuthPINLength()
	}
	return 6
}

func (a *Auth) pinTries() int {
	if g, ok := a.cfg.(pinTriesGetter); ok {
		return g.AuthPINTries()
	}
	return 5
}

// sessionMax is 0 for no cap.
func (a *Auth) sessionMax() int {
	if g, ok := a.cfg.(sessionMaxGetter); ok {
		return g.AuthSessionMax()
	}
	return 0
}

// throttleFirst is a user's first wait (A52).
func (a *Auth) throttleFirst() time.Duration {
	if g, ok := a.cfg.(throttleFirstGetter); ok {
		return g.AuthThrottleFirst()
	}
	return time.Second
}
