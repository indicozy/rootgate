// Package broker routes approval prompts to approver clients (the desk dialog, later Telegram)
// and collects the answer. First answer wins; every other approver is told to withdraw.
package broker

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"rootgate/internal/proto"
)

// MaxPending is the most prompts open at once, across all requests. A request past it fails at once.
const MaxPending = 5

// DeskIdleMax: the desk counts as active only while the owner's X idle time is below this.
const DeskIdleMax = 300 * time.Second

var (
	ErrTimeout          = errors.New("no answer before the deadline")
	ErrNoApprover       = errors.New("no way to ask the owner right now")
	ErrAlreadyAnswered  = errors.New("already answered")
	ErrAlwaysNotAllowed = errors.New("always is not allowed for this request")
	ErrBadAnswer        = errors.New("answer must be once, always or deny")
	ErrNotDelivered     = errors.New("request was not sent to this approver")
	ErrUnknownRequest   = errors.New("unknown request")
	ErrTooManyPending   = errors.New("too many pending requests")
)

// Clock is the time source; tests use a fake one.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

// RealClock is the wall clock.
type RealClock struct{}

func (RealClock) Now() time.Time                         { return time.Now() }
func (RealClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Stdin summarises a request's stdin payload for the approver.
type Stdin struct {
	Size   int
	SHA256 string
	Text   string // the whole payload: the daemon refuses what cannot be shown in full
}

// Prompt is one request waiting for an answer. AlwaysPattern empty means no "Allow always".
type Prompt struct {
	ID            int
	Tier          int
	Argv          []string
	Cwd           string
	Asker         string
	AlwaysPattern string
	Stdin         *Stdin // nil when the request has no stdin
	Scripts       []proto.ScriptInfo
	// AlwaysRefusedReason is set when there is no always pattern: why not
	AlwaysRefusedReason string
}

type approver struct {
	id      int
	channel string
	send    func(any) error
	seen    bool
	lastAt  time.Time
	idle    time.Duration
	locked  bool
}

type result struct {
	answer, channel string
	err             error
}

type pending struct {
	p         Prompt
	delivered map[int]bool
	finished  bool
	out       chan result
}

// Broker is safe for concurrent use. send functions must not block.
type Broker struct {
	clock                              Clock
	deskWindow, deskFallback, deadline time.Duration

	mu        sync.Mutex
	nextID    int
	approvers map[int]*approver
	pending   map[int]*pending
	done      map[int]bool
}

// New makes a broker. deskWindow is how fresh the desk's presence report must be; deskFallback is
// how long a desk prompt waits before other approvers get it; deadline bounds each request.
func New(clock Clock, deskWindow, deskFallback, deadline time.Duration) *Broker {
	return &Broker{
		clock: clock, deskWindow: deskWindow, deskFallback: deskFallback, deadline: deadline,
		approvers: map[int]*approver{}, pending: map[int]*pending{}, done: map[int]bool{},
	}
}

// AddApprover registers an approver client. The returned remove func unregisters it.
func (b *Broker) AddApprover(channel string, send func(any) error) (int, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID++
	id := b.nextID
	b.approvers[id] = &approver{id: id, channel: channel, send: send}
	return id, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(b.approvers, id)
	}
}

// Presence records a desk report: X idle time and whether the screen is locked.
func (b *Broker) Presence(approverID int, idle time.Duration, locked bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if a, ok := b.approvers[approverID]; ok {
		a.seen = true
		a.lastAt = b.clock.Now()
		a.idle = idle
		a.locked = locked
	}
}

// deskActiveLocked: a fresh report, idle under DeskIdleMax, screen not locked.
func (b *Broker) deskActiveLocked(now time.Time) bool {
	for _, a := range b.approvers {
		if a.channel == "desk" && a.seen && now.Sub(a.lastAt) < b.deskWindow && a.idle < DeskIdleMax && !a.locked {
			return true
		}
	}
	return false
}

func (b *Broker) sortedLocked() []*approver {
	ids := make([]int, 0, len(b.approvers))
	for id := range b.approvers {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	out := make([]*approver, 0, len(ids))
	for _, id := range ids {
		out = append(out, b.approvers[id])
	}
	return out
}

// Ask sends p to the approvers chosen by the routing rules and waits for an answer, a timeout,
// or ctx. It returns the answer, the channel that answered, and an error.
func (b *Broker) Ask(ctx context.Context, p Prompt) (string, string, error) {
	b.mu.Lock()
	if len(b.pending) >= MaxPending {
		b.mu.Unlock()
		return "", "", ErrTooManyPending
	}
	if len(b.approvers) == 0 {
		b.mu.Unlock()
		return "", "", ErrNoApprover
	}
	pend := &pending{p: p, delivered: map[int]bool{}, out: make(chan result, 1)}
	b.pending[p.ID] = pend
	active := b.deskActiveLocked(b.clock.Now())
	var targets []*approver
	for _, a := range b.sortedLocked() {
		if !active || a.channel == "desk" {
			targets = append(targets, a)
			pend.delivered[a.id] = true
		}
	}
	b.mu.Unlock()

	// timers are registered before anything is sent, so a test clock sees them
	fallback := b.clock.After(b.deskFallback)
	deadline := b.clock.After(b.deadline)
	if b.deliver(targets, p) == 0 {
		b.finish(pend, result{err: ErrNoApprover}, "", 0)
		r := <-pend.out
		return r.answer, r.channel, r.err
	}
	for {
		select {
		case r := <-pend.out:
			return r.answer, r.channel, r.err
		case <-ctx.Done():
			b.finish(pend, result{err: ctx.Err()}, "cancelled", 0)
		case <-deadline:
			b.finish(pend, result{err: ErrTimeout}, "timeout", 0)
		case <-fallback:
			fallback = nil
			b.sendFallback(pend)
			continue
		}
		r := <-pend.out
		return r.answer, r.channel, r.err
	}
}

func (b *Broker) deliver(targets []*approver, p Prompt) int {
	msg := proto.Msg{Type: "prompt", ID: p.ID, Tier: p.Tier, Argv: p.Argv, Cwd: p.Cwd, Asker: p.Asker, AlwaysPattern: p.AlwaysPattern}
	msg.Scripts = p.Scripts
	msg.AlwaysRefusedReason = p.AlwaysRefusedReason
	if p.Stdin != nil {
		msg.StdinPresent = true
		msg.StdinSize = p.Stdin.Size
		msg.StdinSHA = p.Stdin.SHA256
		msg.StdinText = p.Stdin.Text
	}
	sent := 0
	for _, a := range targets {
		if a.send(msg) == nil {
			sent++
		}
	}
	return sent
}

// sendFallback gives a prompt the desk has not answered within deskFallback to the other approvers.
func (b *Broker) sendFallback(pend *pending) {
	b.mu.Lock()
	if pend.finished {
		b.mu.Unlock()
		return
	}
	var targets []*approver
	for _, a := range b.sortedLocked() {
		if a.channel != "desk" && !pend.delivered[a.id] {
			pend.delivered[a.id] = true
			targets = append(targets, a)
		}
	}
	b.mu.Unlock()
	b.deliver(targets, pend.p)
}

// finish ends a request once: it removes it, sends the result to Ask, and withdraws the prompt
// from every approver it reached. answererID (0 for none) gets the real outcome and the others
// get "answered-elsewhere". It reports whether this call was the one that finished the request.
func (b *Broker) finish(pend *pending, res result, outcome string, answererID int) bool {
	b.mu.Lock()
	if pend.finished {
		b.mu.Unlock()
		return false
	}
	pend.finished = true
	delete(b.pending, pend.p.ID)
	b.done[pend.p.ID] = true
	type target struct {
		send func(any) error
		msg  proto.Msg
	}
	var targets []target
	for _, a := range b.sortedLocked() {
		if !pend.delivered[a.id] {
			continue
		}
		o := outcome
		if answererID != 0 {
			o = "answered-elsewhere"
			if a.id == answererID {
				o = approvedOutcome(res.answer)
			}
		}
		targets = append(targets, target{a.send, proto.Msg{Type: "withdraw", ID: pend.p.ID, Outcome: o}})
	}
	b.mu.Unlock()
	pend.out <- res
	for _, t := range targets {
		_ = t.send(t.msg)
	}
	return true
}

func approvedOutcome(answer string) string {
	if answer == "deny" {
		return "denied"
	}
	return "approved"
}

// validate checks an answer against the request. Caller holds no lock.
func validate(answer string, p Prompt) error {
	switch answer {
	case "once", "deny":
		return nil
	case "always":
		if p.Tier == 3 || p.AlwaysPattern == "" {
			return ErrAlwaysNotAllowed
		}
		return nil
	}
	return ErrBadAnswer
}

// Answer records approverID's answer to request reqID. Only the first answer counts.
func (b *Broker) Answer(approverID, reqID int, answer string) error {
	b.mu.Lock()
	pend, ok := b.pending[reqID]
	if !ok {
		done := b.done[reqID]
		b.mu.Unlock()
		if done {
			return ErrAlreadyAnswered
		}
		return ErrUnknownRequest
	}
	if !pend.delivered[approverID] {
		b.mu.Unlock()
		return ErrNotDelivered
	}
	if err := validate(answer, pend.p); err != nil {
		b.mu.Unlock()
		return err
	}
	channel := ""
	if a, ok := b.approvers[approverID]; ok {
		channel = a.channel
	}
	b.mu.Unlock()
	if !b.finish(pend, result{answer: answer, channel: channel}, "", approverID) {
		return ErrAlreadyAnswered
	}
	return nil
}

// Status reports how many approvers are connected and whether the desk is active now.
func (b *Broker) Status() (approvers int, deskActive bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.approvers), b.deskActiveLocked(b.clock.Now())
}
