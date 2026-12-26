// Package devicegrant coordinates in-memory device authorization and one-time
// grant collection. The host authenticates the approver and issues the grant.
//
// Limit the rate of public requests to start and approve, keep codes and grants
// out of logs, and let only an authenticated user look up a code. A restart of
// the process ends all sessions.
package devicegrant

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/timeshim"
)

// Defaults used when the corresponding setting is nonpositive.
const (
	DefaultTTL      = 10 * time.Minute
	DefaultInterval = 5 * time.Second
	DefaultLimit    = 1024
)

const (
	alphabet = "BCDFGHJKLMNPQRSTVWXZ"
	half     = 4
	digits   = 2 * half
	// Eight Base20 digits.
	userSpace       = 25_600_000_000
	deviceBytes     = 32
	defaultAttempts = 8
)

// Start, Approve and Deny return these errors without including either code.
var (
	ErrFull       = errors.New("devicegrant: capacity reached")
	ErrNotPending = errors.New("devicegrant: no pending request")
	ErrEntropy    = errors.New("devicegrant: could not generate unique codes")
)

// Status is the result of polling for a grant.
type Status string

// Pending and SlowDown are retryable. A terminal decision is delivered once.
const (
	Pending  Status = "pending"
	SlowDown Status = "slow_down"
	Approved Status = "approved"
	Denied   Status = "denied"
	Expired  Status = "expired"
)

// Config configures a Broker. Clock must be nondecreasing; the broker only
// reads its Now. Rand must supply cryptographically secure bytes in production.
type Config struct {
	Clock    timeshim.Clock // nil uses the system clock
	Rand     io.Reader      // nil uses crypto/rand.Reader
	TTL      time.Duration  // nonpositive uses DefaultTTL
	Interval time.Duration  // nonpositive uses DefaultInterval
	// Limit bounds all outstanding requests, including uncollected
	// decisions. Nonpositive uses DefaultLimit. SetLimit changes it later.
	Limit int
	// MaxAttempts bounds random draws per Start on collisions or rejected
	// samples. Nonpositive uses eight attempts.
	MaxAttempts int
}

// Codes pairs the private polling credential with the short code to display.
// Select fields explicitly when constructing a transport response.
type Codes struct {
	DeviceCode string `json:"-"`
	UserCode   string `json:"-"`
}

// Format hides both codes in diagnostic output.
func (Codes) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "devicegrant.Codes")
}

// Request describes an authorization request as seen by its approver.
type Request[R any] struct {
	Value     R
	CreatedAt time.Time
	ExpiresAt time.Time
}

type entry[R, G any] struct {
	request Request[R]
	user    string
	key     [sha256.Size]byte
	// mu serializes decisions and polls for this request only.
	mu       sync.Mutex
	polled   bool
	order    *list.Element
	status   Status
	grant    G
	nextPoll time.Time
}

// Broker holds active requests in memory. Construct it with New. Its methods
// are safe for concurrent use. Request and grant values are shallow copies;
// callers must treat referenced data as immutable or synchronize access.
type Broker[R, G any] struct {
	cfg      Config
	limit    atomic.Int64
	mu       sync.Mutex
	byDevice map[[sha256.Size]byte]*entry[R, G]
	byUser   map[string]*entry[R, G]
	order    list.List // insertion order is expiry order (fixed TTL)
}

// Format conceals the broker's code indexes and payloads in diagnostic output.
func (*Broker[R, G]) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "devicegrant.Broker")
}

// New constructs an empty broker. Config{} selects the defaults.
func New[R, G any](cfg Config) *Broker[R, G] {
	cfg.Clock = timeshim.Or(cfg.Clock)
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = defaultAttempts
	}
	b := &Broker[R, G]{cfg: cfg, byDevice: make(map[[sha256.Size]byte]*entry[R, G]), byUser: make(map[string]*entry[R, G])}
	b.SetLimit(cfg.Limit)
	return b
}

func (b *Broker[R, G]) now() time.Time { return b.cfg.Clock.Now() }

// SetLimit replaces Config.Limit for later Start calls, for hosts whose
// capacity setting changes at run time. Nonpositive uses DefaultLimit.
// Lowering the limit never evicts an existing request; Start refuses new
// ones until occupancy falls below it.
func (b *Broker[R, G]) SetLimit(limit int) {
	if limit <= 0 {
		limit = DefaultLimit
	}
	b.limit.Store(int64(limit))
}

// Start issues a private device code and a short code to display. It returns
// ErrFull when the outstanding requests reach the limit.
func (b *Broker[R, G]) Start(request R) (Codes, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.prune(b.now())
	if int64(len(b.byDevice)) >= b.limit.Load() {
		return Codes{}, ErrFull
	}
	for range b.cfg.MaxAttempts {
		var raw [deviceBytes + 8]byte
		if _, err := io.ReadFull(b.cfg.Rand, raw[:]); err != nil {
			return Codes{}, fmt.Errorf("devicegrant: read code entropy: %w", err)
		}
		n := binary.BigEndian.Uint64(raw[deviceBytes:])
		// Reject the incomplete last block so every short code is equiprobable.
		if n >= math.MaxUint64-math.MaxUint64%userSpace {
			continue
		}
		userCode := formatUser(n)
		deviceCode := base64.RawURLEncoding.EncodeToString(raw[:deviceBytes])
		key := sha256.Sum256([]byte(deviceCode))
		if b.byDevice[key] != nil || b.byUser[userCode] != nil {
			continue
		}
		now := b.now()
		e := &entry[R, G]{request: Request[R]{Value: request, CreatedAt: now, ExpiresAt: now.Add(b.cfg.TTL)}, user: userCode, key: key, status: Pending}
		e.order = b.order.PushBack(e)
		b.byDevice[key], b.byUser[userCode] = e, e
		return Codes{DeviceCode: deviceCode, UserCode: userCode}, nil
	}
	return Codes{}, ErrEntropy
}

func formatUser(n uint64) string {
	var buf [digits + 1]byte
	for i := len(buf) - 1; i >= 0; i-- {
		if i == half {
			buf[i] = '-'
			continue
		}
		buf[i] = alphabet[n%uint64(len(alphabet))]
		n /= uint64(len(alphabet))
	}
	return string(buf[:])
}

func normalize(user string) string {
	var buf [digits + 1]byte
	var i int
	for j := range len(user) {
		c := user[j]
		if c == '-' || c == ' ' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if i == len(buf) {
			return ""
		}
		if i == half {
			buf[i] = '-'
			i++
		}
		buf[i] = c
		i++
	}
	if i != len(buf) {
		return ""
	}
	return string(buf[:])
}

// remove requires b.mu. A late collector must not remove a newer entry
// installed under the same code after expiry.
func (b *Broker[R, G]) remove(e *entry[R, G]) {
	if b.byDevice[e.key] == e {
		b.order.Remove(e.order)
		delete(b.byDevice, e.key)
		delete(b.byUser, e.user)
	}
}

func (b *Broker[R, G]) prune(now time.Time) {
	for front := b.order.Front(); front != nil; front = b.order.Front() {
		e := front.Value.(*entry[R, G]) //nolint:forcetypeassert // Only Start appends to this private list.
		if now.Before(e.request.ExpiresAt) {
			break
		}
		b.remove(e)
	}
}

// Active removes expired entries and returns the number awaiting decision or
// collection. Hosts can call it for occupancy metrics or to reclaim idle grants.
func (b *Broker[R, G]) Active() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.prune(b.now())
	return len(b.byDevice)
}

func (b *Broker[R, G]) userEntry(code string) *entry[R, G] {
	user := normalize(code)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.prune(b.now())
	return b.byUser[user]
}

func (e *entry[R, G]) pending(now time.Time) bool {
	return e.status == Pending && now.Before(e.request.ExpiresAt)
}

// Lookup returns only a live pending request. ASCII case, hyphens and spaces
// are ignored in the user code.
func (b *Broker[R, G]) Lookup(userCode string) (Request[R], bool) {
	e := b.userEntry(userCode)
	if e != nil {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.pending(b.now()) {
			return e.request, true
		}
	}
	return Request[R]{}, false
}

// Approve calls mint and records its grant. An error from mint passes
// through and leaves the request pending until expiry. Decisions on one
// request serialize; mint must not reenter operations on that request.
// Expiry is checked before mint starts and again when the device collects.
// A request that is missing, expired or already decided returns ErrNotPending.
func (b *Broker[R, G]) Approve(userCode string, mint func(Request[R]) (G, error)) error {
	return b.decide(userCode, func(e *entry[R, G]) error {
		grant, err := mint(e.request)
		if err != nil {
			return err
		}
		e.grant, e.status = grant, Approved
		return nil
	})
}

// Deny records a denial. It returns ErrNotPending as Approve does.
func (b *Broker[R, G]) Deny(userCode string) error {
	return b.decide(userCode, func(e *entry[R, G]) error {
		e.status = Denied
		return nil
	})
}

func (b *Broker[R, G]) decide(userCode string, apply func(*entry[R, G]) error) error {
	e := b.userEntry(userCode)
	if e == nil {
		return ErrNotPending
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.pending(b.now()) {
		return ErrNotPending
	}
	return apply(e)
}

// Reply is the result of one Poll. Request and Grant are zero unless Status
// is a collected decision (Grant only for Approved).
type Reply[R, G any] struct {
	Status  Status
	Request R
	Grant   G
}

// Poll reports the request's status. Unknown, expired and consumed codes all
// report Expired: a collected entry is removed at once, so telling "consumed"
// from "never issued" would need tombstones, and the device's next step is
// the same in every case (start over). Every pending poll restarts the
// minimum interval; a decision is available immediately, once.
func (b *Broker[R, G]) Poll(deviceCode string) Reply[R, G] {
	key := sha256.Sum256([]byte(deviceCode))
	b.mu.Lock()
	b.prune(b.now())
	e := b.byDevice[key]
	b.mu.Unlock()
	if e == nil {
		return Reply[R, G]{Status: Expired}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := b.now()
	if !now.Before(e.request.ExpiresAt) {
		e.status = Expired
	}
	if e.status == Pending {
		early := e.polled && now.Before(e.nextPoll)
		e.polled, e.nextPoll = true, now.Add(b.cfg.Interval)
		if early {
			return Reply[R, G]{Status: SlowDown, Request: e.request.Value}
		}
		return Reply[R, G]{Status: Pending, Request: e.request.Value}
	}
	b.mu.Lock()
	b.remove(e)
	b.mu.Unlock()
	r := Reply[R, G]{Status: e.status}
	if r.Status != Expired {
		r.Request, r.Grant = e.request.Value, e.grant
	}
	e.status = Expired
	return r
}
