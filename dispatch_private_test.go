package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A Bot pushes a subscription message to the personal account: a photo with a
// caption and a hidden "直达链接" text-url. The rule source is the Bot's @username
// and the target is another Bot's numeric user ID.
func TestDispatchPrivateBotMessage(t *testing.T) {
	f := &fakeTGClient{
		dialogs: []TGDialog{{ID: 123456, Name: "hdhivebot", Username: "hdhivebot"}},
		users:   map[int64]bool{8817864087: true},
		rs:      newRuleState(),
	}
	var reports []string
	report := func(ok bool, m string) { reports = append(reports, m) }
	submit := func(text string) (int, error) { return 1, nil }
	row := Rule{Name: "re0", Enabled: true, Source: "@hdhivebot", Target: "8817864087"}
	msg := &TGMessage{
		ID: 1, ChatID: 123456, SenderID: 123456, Text: "电影",
		Photo:    &TGPhoto{ID: 1},
		Entities: []TGEntity{{Type: "text_url", Offset: 0, Length: 3, URL: "https://115.com/s/abc"}},
	}
	DispatchRules(context.Background(), f, []*TGMessage{msg}, []Rule{row}, submit, report, "")
	if len(reports) != 1 || !strings.Contains(reports[0], "已转发到私聊") {
		t.Fatalf("reports=%v", reports)
	}
	if f.photos != 1 || len(f.sent) != 1 || !strings.Contains(f.sent[0], "https://115.com/s/abc") {
		t.Fatalf("sent=%v photos=%d", f.sent, f.photos)
	}
}

// If the source dialog is missing from the cache the old code returned
// silently and the user saw nothing. It now reports.
func TestDispatchMissingSourceDialogReports(t *testing.T) {
	f := &fakeTGClient{dialogs: nil, users: map[int64]bool{8817864087: true}, rs: newRuleState()}
	var reports []string
	report := func(ok bool, m string) { reports = append(reports, m) }
	row := Rule{Name: "re0", Enabled: true, Source: "@hdhivebot", Target: "8817864087"}
	DispatchRules(context.Background(), f, []*TGMessage{{ID: 1, ChatID: 123456, Text: "x"}}, []Rule{row},
		func(string) (int, error) { return 0, nil }, report, "")
	if len(reports) != 1 || !strings.Contains(reports[0], "未找到来源会话") {
		t.Fatalf("reports=%v", reports)
	}
}

type flakyDialogsClient struct {
	fakeTGClient
	calls int
	err   error
}

func (f *flakyDialogsClient) GetDialogs(ctx context.Context) ([]TGDialog, error) {
	f.calls++
	return nil, f.err
}

// A failing GetDialogs must back off instead of being re-requested (and
// timing out for 30 seconds) on every single message.
func TestRuleStateRefreshFailureBacksOff(t *testing.T) {
	f := &flakyDialogsClient{err: errors.New("timeout")}
	state := newRuleState()
	if err := state.refresh(context.Background(), f); err == nil {
		t.Fatal("expected refresh error")
	}
	// During the backoff window refresh is a no-op: no second GetDialogs.
	for i := 0; i < 2; i++ {
		if err := state.refresh(context.Background(), f); err != nil {
			t.Fatalf("backoff refresh = %v, want nil", err)
		}
	}
	if f.calls != 1 {
		t.Fatalf("GetDialogs called %d times, want 1 during the backoff window", f.calls)
	}
	state.failExpiry = time.Now().Add(-1)
	if err := state.refresh(context.Background(), f); err == nil {
		t.Fatal("expected retry after backoff")
	}
	if f.calls != 2 {
		t.Fatalf("calls=%d after backoff expiry, want 2", f.calls)
	}
}
