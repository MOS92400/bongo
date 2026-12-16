package auth

import (
	"errors"
	"unicode/utf8"
)

// Limits for a password typed into a form. The minimum counts characters; the
// maximum counts bytes, because bcrypt refuses input over 72 bytes.
const (
	MinPasswordChars = 8
	MaxPasswordBytes = 72
)

// Codes of a PasswordError.
const (
	PasswordMismatch = "mismatch"
	PasswordTooShort = "too_short"
	PasswordTooLong  = "too_long"
)

// PasswordError is a refused new password. It never carries the password.
type PasswordError struct {
	Code string
}

func (e *PasswordError) Error() string { return "password refused: " + e.Code }

// ValidateNewPassword checks a password typed twice into a form. The checks run
// in a fixed order: mismatch, then too short, then too long. It returns a
// *PasswordError, or nil. Callers that only create accounts for tooling (the
// dev seed, the JSON API) do not use it; auth.CreateUser has no minimum.
func ValidateNewPassword(pw, confirm string) error {
	switch {
	case pw != confirm:
		return &PasswordError{Code: PasswordMismatch}
	case utf8.RuneCountInString(pw) < MinPasswordChars:
		return &PasswordError{Code: PasswordTooShort}
	case len(pw) > MaxPasswordBytes:
		return &PasswordError{Code: PasswordTooLong}
	}
	return nil
}

// PasswordErrorCode returns the code of a PasswordError in err's chain, or "".
func PasswordErrorCode(err error) string {
	var pe *PasswordError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}
