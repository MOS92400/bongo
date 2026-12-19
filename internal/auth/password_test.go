package auth

import (
	"strings"
	"testing"
)

func TestValidateNewPassword(t *testing.T) {
	tests := []struct {
		name, pw, confirm, want string
	}{
		{"ok", "correct horse", "correct horse", ""},
		{"ok exactly 8", "12345678", "12345678", ""},
		{"ok exactly 72 bytes", strings.Repeat("a", 72), strings.Repeat("a", 72), ""},
		{"ok 8 multibyte chars", strings.Repeat("é", 8), strings.Repeat("é", 8), ""},
		{"mismatch", "correct horse", "correct hors", PasswordMismatch},
		{"mismatch beats short", "abc", "abd", PasswordMismatch},
		{"empty confirm", "correct horse", "", PasswordMismatch},
		{"empty password, confirm set", "", "correct horse", PasswordMismatch},
		{"short", "1234567", "1234567", PasswordTooShort},
		{"empty", "", "", PasswordTooShort},
		{"73 bytes", strings.Repeat("a", 73), strings.Repeat("a", 73), PasswordTooLong},
		{"25 runes of 3 bytes", strings.Repeat("€", 25), strings.Repeat("€", 25), PasswordTooLong},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateNewPassword(tc.pw, tc.confirm)
			if got := PasswordErrorCode(err); got != tc.want {
				t.Errorf("code = %q, want %q (err %v)", got, tc.want, err)
			}
			if err != nil && (strings.Contains(err.Error(), tc.pw) && len(tc.pw) > 3) {
				t.Errorf("error text carries the password: %v", err)
			}
		})
	}
}
