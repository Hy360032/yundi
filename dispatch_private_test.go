package main

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gotd/td/bin"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"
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

// Only an explicitly matched source can be reported as missing.
func TestDispatchMissingSourceDialogReports(t *testing.T) {
	f := &fakeTGClient{dialogs: nil, users: map[int64]bool{8817864087: true}, rs: newRuleState()}
	var reports []string
	report := func(ok bool, m string) { reports = append(reports, m) }
	row := Rule{Name: "re0", Enabled: true, Source: "123456", Target: "8817864087"}
	DispatchRules(context.Background(), f, []*TGMessage{{ID: 1, ChatID: 123456, Text: "x"}}, []Rule{row},
		func(string) (int, error) { return 0, nil }, report, "")
	if len(reports) != 1 || !strings.Contains(reports[0], "未找到来源会话") {
		t.Fatalf("reports=%v", reports)
	}
	row.Source = "@source_bot"
	DispatchRules(context.Background(), f, []*TGMessage{{ID: 2, ChatID: 456, Text: "示例"}}, []Rule{row},
		nil, report, "")
	if len(reports) != 1 {
		t.Fatal("unrelated peer generated a failure")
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
	// During backoff the same error must remain visible to every caller.
	for i := 0; i < 2; i++ {
		if err := state.refresh(context.Background(), f); !errors.Is(err, f.err) {
			t.Fatalf("backoff refresh = %v, want original error", err)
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

func TestPrivateCaptionSurvivesDialogTimeout(t *testing.T) {
	state := newRuleState()
	state.AdoptDialogs([]TGDialog{{ID: 42, Username: "source_bot"}})
	state.expiry = time.Now().Add(-time.Second)
	client := &flakyDialogsClient{
		fakeTGClient: fakeTGClient{rs: state, users: map[int64]bool{7: true}},
		err:          context.DeadlineExceeded,
	}
	caption := "🎬 示例\n直达链接"
	message := tgMessageFromGotd(&tg.Message{
		ID: 1, PeerID: &tg.PeerUser{UserID: 42}, Message: caption,
		Media: &tg.MessageMediaPhoto{Photo: &tg.Photo{ID: 1}},
		Entities: []tg.MessageEntityClass{&tg.MessageEntityTextURL{
			Offset: utf16Len("🎬 示例\n"), Length: 4, URL: "https://example.org/demo",
		}},
	})
	rule := Rule{Enabled: true, Source: "@source_bot", Target: "7"}
	message.PrivateSource = &TGDialog{ID: 42, Username: "source_bot"}
	var reports []string
	for range 2 {
		DispatchRules(context.Background(), client, []*TGMessage{message}, []Rule{rule}, nil,
			func(_ bool, msg string) { reports = append(reports, msg) }, "")
	}
	if client.calls != 1 || client.photos != 1 || len(reports) != 1 ||
		!strings.Contains(client.sent[0], "https://example.org/demo") {
		t.Fatalf("dialog requests=%d, photos=%d, reports=%v", client.calls, client.photos, reports)
	}
}

func TestPrivateCaptionExpandedBeyondPhotoLimit(t *testing.T) {
	client := &fakeTGClient{rs: newRuleState(), dialogs: []TGDialog{{ID: 42}}, users: map[int64]bool{7: true}}
	caption := strings.Repeat("影", 1020) + "直达链接"
	message := &TGMessage{ID: 1, ChatID: 42, Photo: &TGPhoto{ID: 1}, Text: caption,
		Entities: []TGEntity{{Type: "text_url", Offset: 1020, Length: 4, URL: "https://example.org/demo"}}}
	var success bool
	DispatchRules(context.Background(), client, []*TGMessage{message}, []Rule{{Enabled: true, Source: "42", Target: "7"}}, nil,
		func(ok bool, _ string) { success = ok }, "")
	if !success || client.photos != 0 || len(client.sent) != 1 || !strings.Contains(client.sent[0], "https://example.org/demo") {
		t.Fatalf("success=%v, photos=%d, sends=%d", success, client.photos, len(client.sent))
	}
}

func TestPrivateRefreshAuthFailureNeverUsesCache(t *testing.T) {
	state := newRuleState()
	state.AdoptDialogs([]TGDialog{{ID: 42}})
	state.expiry = time.Now().Add(-time.Second)
	client := &flakyDialogsClient{
		fakeTGClient: fakeTGClient{rs: state, users: map[int64]bool{7: true}},
		err:          tgerr.New(401, "AUTH_KEY_UNREGISTERED"),
	}
	for id := 1; id <= 2; id++ {
		DispatchRules(context.Background(), client, []*TGMessage{{ID: id, ChatID: 42, Text: "示例"}},
			[]Rule{{Enabled: true, Source: "42", Target: "7"}}, nil, func(bool, string) {}, "")
	}
	if len(client.sent) > 0 {
		t.Fatal("sent using an invalid session")
	}
}

type privateRPC struct {
	photos chan *tg.MessagesSendMediaRequest
	texts  chan *tg.MessagesSendMessageRequest
	err    error
}

func (rpc *privateRPC) Invoke(_ context.Context, input bin.Encoder, output bin.Decoder) error {
	switch request := input.(type) {
	case *tg.MessagesGetDialogsRequest:
		return context.DeadlineExceeded
	case *tg.MessagesSendMediaRequest:
		rpc.photos <- request
		if rpc.err != nil {
			return rpc.err
		}
	case *tg.MessagesSendMessageRequest:
		rpc.texts <- request
	default:
		return errors.New("unexpected RPC")
	}
	output.(*tg.UpdatesBox).Updates = &tg.Updates{}
	return nil
}

func TestPrivateUpdateToHistory(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		wantText  bool
		wantState string
	}{
		{"photo", nil, false, "success"},
		{"expired photo", tgerr.New(400, "FILE_REFERENCE_EXPIRED"), true, "success"},
		{"unconfirmed", context.DeadlineExceeded, false, "failed"},
		{"unsafe error", errors.New("synthetic private detail"), false, "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t).svc
			rpc := &privateRPC{photos: make(chan *tg.MessagesSendMediaRequest, 2), texts: make(chan *tg.MessagesSendMessageRequest, 2), err: tc.err}
			wrap := &TGClientImpl{api: tg.NewClient(rpc), rs: newRuleState(), sessionCtx: t.Context(),
				peers: map[int64]tg.InputPeerClass{7: &tg.InputPeerUser{UserID: 7}}}
			wrap.rs.AdoptDialogs([]TGDialog{{ID: 42, Username: "source_bot"}})
			wrap.rs.expiry = time.Now().Add(-time.Second)
			s.enabled = true
			s.rules = []Rule{{Enabled: true, Source: "@source_bot", Target: "7"}}
			s.tg.client = wrap
			s.tg.state = LoginState{Phase: "ready", ChannelSync: channelSyncReady}
			t.Cleanup(func() { s.tg.mu.Lock(); s.tg.client = nil; s.tg.mu.Unlock() })
			dispatcher := tg.NewUpdateDispatcher()
			var self atomic.Int64
			self.Store(99)
			s.tg.registerMessageHandlers(dispatcher, wrap, &self)
			const link = "https://example.org/demo"
			const caption = "🎬 示例\n直达链接"
			update := &tg.Updates{
				Users: []tg.UserClass{&tg.User{ID: 42, Bot: true, Username: "source_bot"}},
				Updates: []tg.UpdateClass{&tg.UpdateNewMessage{Message: &tg.Message{
					ID: 1, PeerID: &tg.PeerUser{UserID: 42}, Message: caption,
					Media: &tg.MessageMediaPhoto{Photo: &tg.Photo{ID: 10}},
					Entities: []tg.MessageEntityClass{&tg.MessageEntityTextURL{
						Offset: utf16Len("🎬 示例\n"), Length: 4, URL: link,
					}},
				}}},
			}
			if err := dispatcher.Handle(context.Background(), update); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(3 * time.Second)
			var task Task
			for {
				err := s.db.QueryRow("SELECT source,state,message FROM history WHERE kind='forward'").Scan(&task.Source, &task.State, &task.Message)
				if err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("missing history entry")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if task.Source != "private" || task.State != tc.wantState || strings.Contains(task.Message, link) ||
				strings.Contains(task.Message, "synthetic private detail") || strings.Contains(task.Message, caption) {
				t.Fatal("incorrect or unredacted history")
			}
			if len(rpc.photos) != 1 || (len(rpc.texts) == 1) != tc.wantText {
				t.Fatal("unexpected number of sends")
			}
			photo := <-rpc.photos
			if photo.Peer.(*tg.InputPeerUser).UserID != 7 || !strings.Contains(photo.Message, link) {
				t.Fatal("wrong destination or missing link")
			}
			if tc.wantText && (<-rpc.texts).Message != photo.Message {
				t.Fatal("fallback changed the text")
			}
		})
	}
}

func TestPrivateSourceSafety(t *testing.T) {
	for _, tc := range []struct {
		name      string
		user      *TGDialog
		protected bool
	}{
		{"renamed", &TGDialog{ID: 42, Username: "new_name"}, false},
		{"missing live username", nil, false},
		{"restricted", &TGDialog{ID: 42, Username: "source_bot"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := newRuleState()
			state.AdoptDialogs([]TGDialog{{ID: 42, Username: "source_bot"}})
			state.expiry = time.Now().Add(-time.Second)
			client := &flakyDialogsClient{fakeTGClient: fakeTGClient{rs: state, users: map[int64]bool{7: true}}, err: context.DeadlineExceeded}
			msg := &TGMessage{ID: 1, ChatID: 42, Text: "示例", PrivateSource: tc.user, NoForwards: tc.protected}
			DispatchRules(context.Background(), client, []*TGMessage{msg}, []Rule{{Enabled: true, Source: "@source_bot", Target: "7"}}, nil, func(bool, string) {}, "")
			if len(client.sent) != 0 {
				t.Fatal("unexpected send")
			}
		})
	}
}
