package broker

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"rootgate/internal/proto"
)

const (
	testWindow   = 30 * time.Second
	testDeadline = 8 * time.Minute
)

// fakeClock fires After channels only when the test advances it.
type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	waiters []waiter
}

type waiter struct {
	at time.Time
	ch chan time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	c.waiters = append(c.waiters, waiter{at: c.now.Add(d), ch: ch})
	return ch
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	var keep []waiter
	for _, w := range c.waiters {
		if !w.at.After(c.now) {
			w.ch <- c.now
		} else {
			keep = append(keep, w)
		}
	}
	c.waiters = keep
}

// fakeApprover records every message it is sent.
type fakeApprover struct {
	ch chan proto.Msg
}

func newApprover() *fakeApprover { return &fakeApprover{ch: make(chan proto.Msg, 100)} }

func (f *fakeApprover) send(v any) error {
	f.ch <- v.(proto.Msg)
	return nil
}

// expect waits for the next message of type typ and fails on anything else first.
func expect(t *testing.T, f *fakeApprover, typ string) proto.Msg {
	t.Helper()
	select {
	case m := <-f.ch:
		if m.Type != typ {
			t.Fatalf("got %q message, want %q: %+v", m.Type, typ, m)
		}
		return m
	case <-time.After(2 * time.Second):
		t.Fatalf("no %q message", typ)
	}
	return proto.Msg{}
}

func silent(t *testing.T, f *fakeApprover) {
	t.Helper()
	select {
	case m := <-f.ch:
		t.Fatalf("unexpected message %+v", m)
	default:
	}
}

type askResult struct {
	answer, channel string
	err             error
}

func askAsync(b *Broker, ctx context.Context, p Prompt) <-chan askResult {
	out := make(chan askResult, 1)
	go func() {
		a, c, err := b.Ask(ctx, p)
		out <- askResult{a, c, err}
	}()
	return out
}

func waitResult(t *testing.T, ch <-chan askResult) askResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(2 * time.Second):
		t.Fatal("Ask did not return")
	}
	return askResult{}
}

func prompt(id, tier int, always string) Prompt {
	return Prompt{ID: id, Tier: tier, Argv: []string{"echo", "hi"}, Cwd: "/tmp", Asker: "myproject / claude", AlwaysPattern: always}
}

// With the desk active, the desk and Telegram both get the prompt at once, not after a fallback.
func TestEveryApproverGetsPromptAtOnce(t *testing.T) {
	clk := newFakeClock()
	b := New(clk, testWindow, testDeadline)
	desk, tg := newApprover(), newApprover()
	did, _ := b.AddApprover("desk", desk.send)
	tid, _ := b.AddApprover("telegram", tg.send)
	b.Presence(did, 12*time.Second, false)

	ch := askAsync(b, context.Background(), prompt(1, 2, "echo hi"))
	m := expect(t, desk, "prompt")
	if m.AlwaysPattern != "echo hi" || m.Asker != "myproject / claude" {
		t.Errorf("prompt fields: %+v", m)
	}
	expect(t, tg, "prompt")
	if err := b.Answer(tid, 1, "once"); err != nil {
		t.Fatal(err)
	}
	r := waitResult(t, ch)
	if r.answer != "once" || r.channel != "telegram" || r.err != nil {
		t.Errorf("got %+v", r)
	}
	if w := expect(t, desk, "withdraw"); w.Outcome != "answered-elsewhere" {
		t.Errorf("desk withdraw outcome %q, want answered-elsewhere", w.Outcome)
	}
	if w := expect(t, tg, "withdraw"); w.Outcome != "approved" {
		t.Errorf("answerer withdraw outcome %q, want approved", w.Outcome)
	}
}

// Telegram connects after the request started: it gets the open prompt at once, and can answer it.
func TestLateApproverGetsPendingPromptOnConnect(t *testing.T) {
	b := New(newFakeClock(), testWindow, testDeadline)
	desk := newApprover()
	did, _ := b.AddApprover("desk", desk.send)
	b.Presence(did, 5*time.Second, false)

	ch := askAsync(b, context.Background(), prompt(2, 2, "echo hi"))
	expect(t, desk, "prompt") // the request has started once the desk has its prompt
	tg := newApprover()
	tid, _ := b.AddApprover("telegram", tg.send)
	if m := expect(t, tg, "prompt"); m.ID != 2 {
		t.Fatalf("telegram got prompt %d, want 2", m.ID)
	}
	if err := b.Answer(tid, 2, "deny"); err != nil {
		t.Fatal(err)
	}
	r := waitResult(t, ch)
	if r.answer != "deny" || r.channel != "telegram" {
		t.Errorf("got %+v", r)
	}
	w := expect(t, desk, "withdraw")
	if w.Outcome != "answered-elsewhere" {
		t.Errorf("desk withdraw outcome %q", w.Outcome)
	}
}

// The desk drops its connection with a prompt open and reconnects: the new connection gets the
// open prompt, answers it, and a prompt that already finished is not sent again.
func TestReconnectedApproverGetsPendingPrompt(t *testing.T) {
	b := New(newFakeClock(), testWindow, testDeadline)
	desk := newApprover()
	did, remove := b.AddApprover("desk", desk.send)
	b.Presence(did, 5*time.Second, false)

	ch := askAsync(b, context.Background(), prompt(4, 2, "echo hi"))
	expect(t, desk, "prompt")
	remove()

	desk2 := newApprover()
	d2, _ := b.AddApprover("desk", desk2.send)
	b.Presence(d2, 5*time.Second, false)
	if m := expect(t, desk2, "prompt"); m.ID != 4 {
		t.Fatalf("reconnected desk got prompt %d, want 4", m.ID)
	}
	if err := b.Answer(d2, 4, "once"); err != nil {
		t.Fatal(err)
	}
	r := waitResult(t, ch)
	if r.answer != "once" || r.channel != "desk" {
		t.Errorf("got %+v", r)
	}
	expect(t, desk2, "withdraw")

	tg := newApprover()
	b.AddApprover("telegram", tg.send)
	silent(t, tg)
}

func TestNoApproverFailsFast(t *testing.T) {
	b := New(newFakeClock(), testWindow, testDeadline)
	_, _, err := b.Ask(context.Background(), prompt(3, 2, "echo hi"))
	if !errors.Is(err, ErrNoApprover) {
		t.Errorf("got %v, want ErrNoApprover", err)
	}
}

func TestTimeout8min(t *testing.T) {
	clk := newFakeClock()
	b := New(clk, testWindow, testDeadline)
	desk := newApprover()
	b.AddApprover("desk", desk.send)

	ch := askAsync(b, context.Background(), prompt(4, 2, "echo hi"))
	expect(t, desk, "prompt")
	clk.Advance(8 * time.Minute)
	r := waitResult(t, ch)
	if !errors.Is(r.err, ErrTimeout) {
		t.Fatalf("got %v, want ErrTimeout", r.err)
	}
	if w := expect(t, desk, "withdraw"); w.Outcome != "timeout" {
		t.Errorf("withdraw outcome %q, want timeout", w.Outcome)
	}
}

func TestCancelWithdraws(t *testing.T) {
	b := New(newFakeClock(), testWindow, testDeadline)
	desk := newApprover()
	did, _ := b.AddApprover("desk", desk.send)
	ctx, cancel := context.WithCancel(context.Background())
	ch := askAsync(b, ctx, prompt(5, 2, "echo hi"))
	expect(t, desk, "prompt")
	cancel()
	r := waitResult(t, ch)
	if !errors.Is(r.err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", r.err)
	}
	if w := expect(t, desk, "withdraw"); w.Outcome != "cancelled" {
		t.Errorf("withdraw outcome %q, want cancelled", w.Outcome)
	}
	if err := b.Answer(did, 5, "once"); !errors.Is(err, ErrAlreadyAnswered) {
		t.Errorf("late answer: %v, want ErrAlreadyAnswered", err)
	}
}

func TestFirstAnswerWins(t *testing.T) {
	b := New(newFakeClock(), testWindow, testDeadline)
	desk, tg := newApprover(), newApprover()
	did, _ := b.AddApprover("desk", desk.send)
	tid, _ := b.AddApprover("telegram", tg.send)
	ch := askAsync(b, context.Background(), prompt(6, 2, "echo hi"))
	expect(t, desk, "prompt")
	expect(t, tg, "prompt")
	if err := b.Answer(did, 6, "once"); err != nil {
		t.Fatal(err)
	}
	if err := b.Answer(tid, 6, "once"); !errors.Is(err, ErrAlreadyAnswered) {
		t.Errorf("second answer: %v, want ErrAlreadyAnswered", err)
	}
	waitResult(t, ch)
	if w := expect(t, desk, "withdraw"); w.Outcome != "approved" {
		t.Errorf("answerer withdraw outcome %q, want approved", w.Outcome)
	}
	if w := expect(t, tg, "withdraw"); w.Outcome != "answered-elsewhere" {
		t.Errorf("other withdraw outcome %q", w.Outcome)
	}
}

func TestTier3RejectsAlways(t *testing.T) {
	b := New(newFakeClock(), testWindow, testDeadline)
	desk := newApprover()
	did, _ := b.AddApprover("desk", desk.send)
	ch := askAsync(b, context.Background(), prompt(7, 3, ""))
	expect(t, desk, "prompt")
	if err := b.Answer(did, 7, "always"); !errors.Is(err, ErrAlwaysNotAllowed) {
		t.Fatalf("got %v, want ErrAlwaysNotAllowed", err)
	}
	if err := b.Answer(did, 7, "once"); err != nil {
		t.Fatalf("once after rejected always: %v", err)
	}
	waitResult(t, ch)
}

// No generalizable pattern (refused by policy) means no "Allow always" at all.
func TestEmptyAlwaysPatternRejectsAlways(t *testing.T) {
	b := New(newFakeClock(), testWindow, testDeadline)
	desk := newApprover()
	did, _ := b.AddApprover("desk", desk.send)
	ch := askAsync(b, context.Background(), prompt(8, 2, ""))
	m := expect(t, desk, "prompt")
	if m.AlwaysPattern != "" {
		t.Errorf("always_pattern = %q, want empty", m.AlwaysPattern)
	}
	if err := b.Answer(did, 8, "always"); !errors.Is(err, ErrAlwaysNotAllowed) {
		t.Fatalf("got %v, want ErrAlwaysNotAllowed", err)
	}
	if err := b.Answer(did, 8, "deny"); err != nil {
		t.Fatal(err)
	}
	waitResult(t, ch)
}

func TestStalePresenceNotActive(t *testing.T) {
	clk := newFakeClock()
	b := New(clk, testWindow, testDeadline)
	desk, tg := newApprover(), newApprover()
	did, _ := b.AddApprover("desk", desk.send)
	tid, _ := b.AddApprover("telegram", tg.send)
	b.Presence(did, 1*time.Second, false)
	clk.Advance(31 * time.Second)

	ch := askAsync(b, context.Background(), prompt(9, 2, "echo hi"))
	expect(t, desk, "prompt")
	expect(t, tg, "prompt")
	if err := b.Answer(tid, 9, "once"); err != nil {
		t.Fatal(err)
	}
	waitResult(t, ch)
}

func TestLockedDeskNotActive(t *testing.T) {
	b := New(newFakeClock(), testWindow, testDeadline)
	desk, tg := newApprover(), newApprover()
	did, _ := b.AddApprover("desk", desk.send)
	b.AddApprover("telegram", tg.send)
	b.Presence(did, 1*time.Second, true)
	ch := askAsync(b, context.Background(), prompt(10, 2, "echo hi"))
	expect(t, desk, "prompt")
	expect(t, tg, "prompt")
	b.Answer(did, 10, "once")
	waitResult(t, ch)
}

func TestNotDeliveredAndBadAnswer(t *testing.T) {
	b := New(newFakeClock(), testWindow, testDeadline)
	desk := newApprover()
	did, _ := b.AddApprover("desk", desk.send)
	ch := askAsync(b, context.Background(), prompt(11, 2, "echo hi"))
	expect(t, desk, "prompt")
	if err := b.Answer(did+5, 11, "once"); !errors.Is(err, ErrNotDelivered) {
		t.Errorf("unknown approver: %v, want ErrNotDelivered", err)
	}
	if err := b.Answer(did, 11, "maybe"); !errors.Is(err, ErrBadAnswer) {
		t.Errorf("bad answer: %v, want ErrBadAnswer", err)
	}
	if err := b.Answer(did, 11, "once"); err != nil {
		t.Fatal(err)
	}
	waitResult(t, ch)
}

// At most MaxPending prompts are open at once; the next request fails at once.
func TestPendingCap(t *testing.T) {
	b := New(newFakeClock(), testWindow, testDeadline)
	desk := newApprover()
	did, _ := b.AddApprover("desk", desk.send)
	var chans []<-chan askResult
	for i := 1; i <= MaxPending; i++ {
		chans = append(chans, askAsync(b, context.Background(), prompt(100+i, 2, "")))
		expect(t, desk, "prompt")
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := b.Ask(context.Background(), prompt(200, 2, ""))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrTooManyPending) {
			t.Fatalf("6th request: %v, want ErrTooManyPending", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("6th request was not refused at once")
	}
	if err := b.Answer(did, 101, "once"); err != nil {
		t.Fatal(err)
	}
	waitResult(t, chans[0])
	expect(t, desk, "withdraw") // the answered prompt is withdrawn from the desk
	ok := askAsync(b, context.Background(), prompt(201, 2, ""))
	expect(t, desk, "prompt")
	if err := b.Answer(did, 201, "deny"); err != nil {
		t.Fatalf("after a slot freed up: %v", err)
	}
	waitResult(t, ok)
}
