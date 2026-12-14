package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Only the salt and a one-way verifier leave the desktop process. The actual
// vault key is derived anew after every process start. There is no fallback
// PIN, recovery key, command-line password or cookie-based login.
type accessRecord struct {
	Version byte
	Salt    [16]byte
	Check   [32]byte
}
type accessForm struct {
	Setup   bool   `json:"setup"`
	Secret  string `json:"secret"`
	Confirm string `json:"confirm"`
}
type accessState struct {
	Setup  bool   `json:"setup"`
	Locked bool   `json:"locked"`
	Wait   int64  `json:"wait"`
	Token  string `json:"token,omitempty"`
}
type dataProtector func([]byte, bool) ([]byte, error)
type desktopAccess struct {
	mu sync.Mutex
	// An attempt is serialized separately so that a cancelled UAC prompt,
	// disk initialization or expensive password check cannot delay relocking.
	attempt    sync.Mutex
	load       func() (accessRecord, bool, error)
	enroll     func(context.Context, accessRecord) error
	first      func([]byte) error
	opened     bool
	machine    accessRecord
	closed     bool
	token      string
	generation uint64
	failures   int
	retry      time.Time
	clock      func() time.Time
	unlocked   atomic.Bool
}

var errAccessStore = errors.New("Windows could not verify this installation’s access settings. Ask the installing administrator to check the installation.")
var errAccessMismatch = errors.New("That PIN or password didn’t match.")
var errAccessChange = errors.New("The lock changed. Open NetScope again and use the original PIN or password.")
var errSecretFormat = errors.New("Use exactly 12 digits or a password of 13 to 256 characters.")
var errAccessWait = errors.New("Too many attempts. Wait before trying again.")

func validSecret(s string) bool {
	if len(s) == 12 && strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) == -1 {
		return true
	}
	n := utf8.RuneCountInString(s)
	return n >= 13 && n <= 256 && utf8.ValidString(s) && strings.TrimSpace(s) != "" && strings.IndexFunc(s, unicode.IsControl) < 0
}
func accessKey(secret string, salt [16]byte) ([]byte, [32]byte) {
	in := []byte(secret)
	defer clear(in)
	key := argon2.IDKey(in, salt[:], 3, 64*1024, 4, 32)
	h := sha256.New()
	h.Write([]byte("NetScope machine verifier v1\x00"))
	h.Write(key)
	var check [32]byte
	h.Sum(check[:0])
	return key, check
}
func (r accessRecord) valid() bool {
	return r.Version == 1 && r.Salt != [16]byte{} && r.Check != [32]byte{}
}
func (l *desktopAccess) now() time.Time {
	if l.clock != nil {
		return l.clock()
	}
	return time.Now()
}
func (l *desktopAccess) matches(token string) bool {
	return !l.closed && len(l.token) == 64 && subtle.ConstantTimeCompare([]byte(token), []byte(l.token)) == 1
}
func (l *desktopAccess) authorized(token string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.matches(token)
}
func (l *desktopAccess) relock() {
	l.mu.Lock()
	l.token = ""
	l.unlocked.Store(false)
	l.generation++
	l.mu.Unlock()
}
func (l *desktopAccess) close() {
	l.mu.Lock()
	l.closed = true
	l.token = ""
	l.unlocked.Store(false)
	l.generation++
	l.mu.Unlock()
	l.attempt.Lock()
	l.attempt.Unlock()
}
func (l *desktopAccess) state(token string) (accessState, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	v := accessState{Locked: !l.matches(token)}
	if !v.Locked {
		return v, nil
	}
	if l.closed || l.load == nil {
		return v, errAccessStore
	}
	rec, found, err := l.load()
	if err != nil || (found && !rec.valid()) || (!found && l.opened) {
		return v, errAccessStore
	}
	v.Setup = !found
	if left := l.retry.Sub(l.now()); left > 0 {
		v.Wait = int64((left + time.Second - 1) / time.Second)
	}
	return v, nil
}

func (l *desktopAccess) unlock(ctx context.Context, form accessForm) (accessState, error) {
	v := accessState{Locked: true}
	if !l.attempt.TryLock() {
		return v, errors.New("An unlock request is already in progress")
	}
	defer l.attempt.Unlock()
	l.mu.Lock()
	generation, closed := l.generation, l.closed
	delayed := l.retry.After(l.now())
	l.mu.Unlock()
	if closed || ctx.Err() != nil || l.load == nil {
		return v, errAccessStore
	}
	if delayed {
		return v, errAccessWait
	}
	rec, found, err := l.load()
	if err != nil || (found && !rec.valid()) || (!found && l.opened) {
		return v, errAccessStore
	}
	if form.Setup == found {
		return v, errAccessChange
	}
	if !validSecret(form.Secret) {
		return v, errSecretFormat
	}
	if !found {
		if form.Confirm != form.Secret {
			return v, errors.New("The two entries don’t match")
		}
		rec.Version = 1
		if _, err = rand.Read(rec.Salt[:]); err != nil {
			return v, errAccessStore
		}
	}
	key, check := accessKey(form.Secret, rec.Salt)
	defer clear(key)
	if !found {
		rec.Check = check
		if l.enroll == nil {
			return v, errAccessStore
		}
		if err = l.enroll(ctx, rec); err != nil {
			return v, err
		}
		after, ok, err := l.load()
		if err != nil || !ok || after != rec {
			return v, errAccessStore
		}
	} else if subtle.ConstantTimeCompare(check[:], rec.Check[:]) != 1 {
		l.mu.Lock()
		l.failures++
		if l.failures >= 3 {
			l.retry = l.now().Add(time.Second * time.Duration(1<<min(8, l.failures-2)))
		}
		l.mu.Unlock()
		return v, errAccessMismatch
	}
	if ctx.Err() != nil {
		return v, errAccessChange
	}
	l.mu.Lock()
	changed := l.closed || l.generation != generation
	l.mu.Unlock()
	if changed {
		return v, errAccessChange
	}
	if !l.opened {
		if l.first != nil {
			if err = l.first(key); err != nil {
				return v, err
			}
		}
		l.mu.Lock()
		l.opened = true
		l.machine = rec
		l.mu.Unlock()
	} else if rec != l.machine {
		return v, errAccessChange
	}
	var session [32]byte
	if _, err = rand.Read(session[:]); err != nil {
		return v, errAccessStore
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.generation != generation || ctx.Err() != nil {
		return v, errAccessChange
	}
	l.retry = time.Time{}
	l.failures = 0
	l.token = hex.EncodeToString(session[:])
	l.unlocked.Store(true)
	return accessState{Token: l.token}, nil
}

// Authenticate the renderer at the Go boundary. Even a new WebView in the
// same process must supply the secret. No dashboard state is sent on failure.
func (l *desktopAccess) intercept(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	if l == nil {
		reject(w, 503, errAccessStore)
		return true
	}
	token := r.Header.Get("X-NetScope-Session")
	switch r.Method + " " + r.URL.Path {
	case "GET /api/session":
		v, err := l.state(token)
		if err != nil {
			reject(w, 503, err)
			return true
		}
		send(w, 200, v)
		return true
	case "POST /api/unlock":
		var form accessForm
		typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		dec.DisallowUnknownFields()
		if err != nil || typ != "application/json" || r.URL.RawQuery != "" || dec.Decode(&form) != nil || dec.Decode(&struct{}{}) != io.EOF {
			reject(w, 400, errors.New("Invalid unlock request"))
			return true
		}
		v, err := l.unlock(r.Context(), form)
		if err != nil {
			status := 403
			if errors.Is(err, errAccessWait) {
				status = 429
				state, _ := l.state("")
				w.Header().Set("Retry-After", strconv.FormatInt(state.Wait, 10))
			}
			reject(w, status, err)
		} else {
			send(w, 200, v)
		}
		return true
	}
	if !l.authorized(token) {
		reject(w, 401, errors.New("Unlock NetScope to continue"))
		return true
	}
	if r.Method == "POST" && r.URL.Path == "/api/lock" {
		l.relock()
		send(w, 200, accessState{Locked: true})
		return true
	}
	return false
}

// Bind each file type to its purpose so a machine verifier cannot decrypt data
// and a different kind of protected record cannot be swapped into this slot.
// Windows account protection forms an independent outer envelope.
func secureStorage(key []byte, purpose string, account dataProtector) (dataProtector, error) {
	if len(key) != 32 || account == nil || purpose == "" {
		return nil, errAccessStore
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	label := []byte("NetScope/private/v1/" + purpose)
	return func(in []byte, encrypt bool) ([]byte, error) {
		if encrypt {
			sealed := box.Seal(nil, nil, in, label)
			defer clear(sealed)
			return account(sealed, true)
		}
		sealed, err := account(in, false)
		if err != nil {
			return nil, err
		}
		defer clear(sealed)
		return box.Open(nil, nil, sealed, label)
	}, nil
}
