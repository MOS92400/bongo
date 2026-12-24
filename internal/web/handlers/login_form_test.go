package handlers

import (
	"bytes"
	"crypto/x509"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/bongo-project/bongo/internal/web/middleware"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// Anyone can post to the login forms, so their bodies are small and never
// reach the disk.
func TestLoginFormsBoundTheBody(t *testing.T) {
	var upload bytes.Buffer
	mw := multipart.NewWriter(&upload)
	fw, err := mw.CreateFormFile("f", "f")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(make([]byte, 40<<20)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	h := NewAuthHandler(&canonicalAuth{}, throttleSessionSecret)
	h.SetProfileLoader(&canonicalProfiles{profile: &bongov1.UserProfile{}})
	h.SetClientCertPool(x509.NewCertPool())
	pending := middleware.CreatePendingCookie(throttleSessionSecret, "u-bob", "bob@example.com", false, false, false, "")
	for path, handler := range map[string]http.HandlerFunc{
		"/login": h.Login, "/login/certificate": h.CertificateLogin, "/login/2fa": h.TwoFactorVerify,
	} {
		t.Run(path, func(t *testing.T) {
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)

			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(upload.Bytes()))
			req.Header.Set("Content-Type", mw.FormDataContentType())
			req.AddCookie(pending)
			// The middleware chain hands handlers a copy of the request, which
			// is what defeats net/http's own clean-up.
			handler(httptest.NewRecorder(), req.WithContext(req.Context()))
			if req.MultipartForm != nil {
				t.Error("the multipart body was parsed")
			}
			left, err := os.ReadDir(tmp)
			if err != nil {
				t.Fatal(err)
			}
			if len(left) != 0 {
				t.Errorf("%d temporary files left", len(left))
			}

			req = httptest.NewRequest(http.MethodPost, path, strings.NewReader("email="+strings.Repeat("a", 1<<20)))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(pending)
			w := httptest.NewRecorder()
			handler(w, req)
			if w.Code != http.StatusRequestEntityTooLarge {
				t.Errorf("1 MiB form: status %d, want 413", w.Code)
			}
		})
	}
}
