// Copyright The Linux Foundation and contributors.
// SPDX-License-Identifier: MIT

// Package tools provides MCP tool implementations for the LFX MCP server.
package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/linuxfoundation/lfx-mcp/internal/serviceapi"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The texts below are pinned by value: they are what a caller reads.
const (
	wantSearchLFAccountsByGitHubDescription = "Find step from a GitHub login: resolve a GitHub login to LF usernames (LFID), live, from the LFX user records whose GitHub ID is that login. Use it when you start from a GitHub login and not from a name or an e-mail address. Up to 10 matches, each with the LF username when the record has one, the name on the record, the profile type (contact: a claimed profile; lead: one never claimed) and github_login_linked: whether a GitHub login of that name is linked to the record. One person can have several records. Then retrieve the account with get_lf_account and confirm that its logins show the same GitHub username."
	wantLFAccountGitHubLoginParam           = "The GitHub login (username) to start from: 1 to 39 letters, digits or single hyphens"
	wantLFAccountGitHubNextStep             = "Retrieve the account with get_lf_account and this username, and confirm that its logins show the same GitHub username."
	wantLFAccountGitHubEmpty                = "No LFX user record has this GitHub login. This is not proof that the person has no LF account: a record's GitHub ID can be unset or out of date. search_lf_accounts finds accounts by name or e-mail address."
	wantLFAccountGitHubSeveral              = "Several LFX user records have this GitHub login, and one person can have more than one. Prefer a contact record with github_login_linked, and confirm with get_lf_account that the account's logins show the same GitHub username."
	wantLFAccountGitHubNoUsername           = "A record without an LF username is a profile no one has claimed: there is no LF account to retrieve for it."
	wantLFAccountGitHubLimit                = "More LFX user records have this GitHub login than are listed. Raise the limit, up to 10, to list more."
	wantLFAccountGitHubNotConfigured        = "Error: LF account lookup by GitHub login is not configured on this server"
	wantLFAccountGitHubFailed               = "Error: LF account lookup by GitHub login could not be completed. This says nothing about whether any account has this login. Try again later."
	wantLFAccountGitHubBadLogin             = "Error: github_login is not a GitHub login"
)

// fakeUserService is an httptest user-service. users is every user record
// it holds; a search returns those whose GitHub ID is the githubID parameter,
// ignoring case as the service does, up to pageSize, unless ignoreSearch is set, in which case it returns every
// record (a search the service did not apply). identities maps a record ID
// to its identities. status, when set for a path, replaces that path's reply
// with the status; body likewise replaces the body. It records every
// request.
type fakeUserService struct {
	mu           sync.Mutex
	users        []userServiceUser
	identities   map[string][]userServiceIdentity
	status       map[string]int
	body         map[string]string
	ignoreSearch bool
	requests     []*http.Request
}

func (f *fakeUserService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Clone(context.Background()))
	if status, ok := f.status[r.URL.Path]; ok {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"Code":"x","Message":"upstream text"}`))
		return
	}
	if body, ok := f.body[r.URL.Path]; ok {
		_, _ = w.Write([]byte(body))
		return
	}
	switch {
	case r.URL.Path == "/user-service/v2/users/search":
		login := r.URL.Query().Get("githubID")
		var pageSize int
		_ = json.Unmarshal([]byte(r.URL.Query().Get("pageSize")), &pageSize)
		data := []userServiceUser{}
		for _, user := range f.users {
			if f.ignoreSearch || strings.EqualFold(user.GithubID, login) {
				data = append(data, user)
			}
		}
		if pageSize > 0 && len(data) > pageSize {
			data = data[:pageSize]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Data": data, "Metadata": map[string]int{"TotalSize": len(data)}})
	case strings.HasPrefix(r.URL.Path, "/user-service/v1/users/") && strings.HasSuffix(r.URL.Path, "/identities"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/user-service/v1/users/"), "/identities")
		identities := f.identities[id]
		if identities == nil {
			identities = []userServiceIdentity{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Data": identities})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

type staticTokenSource string

func (s staticTokenSource) GetToken(context.Context) (string, error) { return string(s), nil }

// setupLFAccountGitHubTest points the tool at a fake user-service and
// restores the previous client on cleanup. Tests using it must not run in
// parallel: the client is a package-level variable.
func setupLFAccountGitHubTest(t *testing.T, service *fakeUserService) {
	t.Helper()
	server := httptest.NewServer(service)
	t.Cleanup(server.Close)
	client, err := serviceapi.NewClient(serviceapi.Config{BaseURL: server.URL + "/user-service/", TokenSource: staticTokenSource("m2m-token")})
	if err != nil {
		t.Fatal(err)
	}
	prev := lfAccountsByGitHub
	SetLFAccountGitHubConfig(&LFAccountGitHubConfig{ServiceClient: client})
	t.Cleanup(func() { lfAccountsByGitHub = prev })
}

func callSearchLFAccountsByGitHub(ctx context.Context, t *testing.T, args SearchLFAccountsByGitHubArgs) lfAccountCall {
	t.Helper()
	res, out, err := handleSearchLFAccountsByGitHub(ctx, &mcp.CallToolRequest{}, args)
	return checkLFAccountCall(t, res, out, lfAccountGitHubResult{}, err)
}

// newGitHubFixtureService holds:
//   - fixture-gh: two records, a lead holding the bare login, with no
//     username and no identity, and a contact holding the profile URL in
//     another case, with the username fixture-one and the GitHub login
//     linked, in another case and next to a Google login of the same name;
//   - solo-gh: one contact record whose linked GitHub login is another one;
//   - many-gh: three lead records.
func newGitHubFixtureService() *fakeUserService {
	return &fakeUserService{
		users: []userServiceUser{
			{ID: "rec-lead", FirstName: "Fixture", LastName: "Lead", Type: "lead", GithubID: "fixture-gh"},
			{ID: "rec-contact", Name: "Fixture One", Username: "fixture-one", Type: "Contact", GithubID: "https://github.com/Fixture-GH"},
			{ID: "rec-solo", Name: "Fixture Solo", Username: "fixture-solo", Type: "contact", GithubID: "solo-gh"},
			{ID: "rec-m1", Username: "fixture-m1", Type: "lead", GithubID: "many-gh"},
			{ID: "rec-m2", Username: "fixture-m2", Type: "lead", GithubID: "many-gh"},
			{ID: "rec-m3", Username: "fixture-m3", Type: "lead", GithubID: "many-gh"},
		},
		identities: map[string][]userServiceIdentity{
			"rec-contact": {{Source: "GitHub", Username: "FIXTURE-GH"}, {Source: "google", Username: "fixture-gh"}},
			"rec-solo":    {{Source: "github", Username: "renamed-gh"}},
		},
		status: map[string]int{},
		body:   map[string]string{},
	}
}

// TestSearchLFAccountsByGitHub pins the tool's outcomes: two searches by
// GitHub ID alone, the bare login and its profile URL, with the machine
// token, each asking for one more record than the limit; each record kept has its identities read; matches carry the LF
// username, the record name, the profile type and the linked mark, the
// likeliest first; the warnings say what the list means.
func TestSearchLFAccountsByGitHub(t *testing.T) {
	for _, tc := range []struct {
		name         string
		args         SearchLFAccountsByGitHubArgs
		want         lfAccountGitHubResult
		wantRequests []string
	}{
		{
			name: "two records, the linked contact first",
			args: SearchLFAccountsByGitHubArgs{GitHubLogin: " fixture-gh "},
			want: lfAccountGitHubResult{
				GitHubLogin: "fixture-gh",
				Matches: []lfAccountGitHubMatch{
					{Username: "fixture-one", RecordName: "Fixture One", ProfileType: "contact", GitHubLoginLinked: true, NextStep: wantLFAccountGitHubNextStep},
					{RecordName: "Fixture Lead", ProfileType: "lead"},
				},
				Warnings: []string{wantLFAccountGitHubSeveral, wantLFAccountGitHubNoUsername},
			},
			wantRequests: []string{
				"/user-service/v2/users/search?githubID=fixture-gh&pageSize=11",
				"/user-service/v2/users/search?githubID=https%3A%2F%2Fgithub.com%2Ffixture-gh&pageSize=11",
				"/user-service/v1/users/rec-contact/identities",
				"/user-service/v1/users/rec-lead/identities",
			},
		},
		{
			name: "one record whose linked login is another",
			args: SearchLFAccountsByGitHubArgs{GitHubLogin: "solo-gh"},
			want: lfAccountGitHubResult{
				GitHubLogin: "solo-gh",
				Matches:     []lfAccountGitHubMatch{{Username: "fixture-solo", RecordName: "Fixture Solo", ProfileType: "contact", NextStep: wantLFAccountGitHubNextStep}},
			},
			wantRequests: []string{
				"/user-service/v2/users/search?githubID=solo-gh&pageSize=11",
				"/user-service/v2/users/search?githubID=https%3A%2F%2Fgithub.com%2Fsolo-gh&pageSize=11",
				"/user-service/v1/users/rec-solo/identities",
			},
		},
		{
			name: "no record",
			args: SearchLFAccountsByGitHubArgs{GitHubLogin: "nobody-gh"},
			want: lfAccountGitHubResult{GitHubLogin: "nobody-gh", Matches: []lfAccountGitHubMatch{}, Warnings: []string{wantLFAccountGitHubEmpty}},
			wantRequests: []string{
				"/user-service/v2/users/search?githubID=nobody-gh&pageSize=11",
				"/user-service/v2/users/search?githubID=https%3A%2F%2Fgithub.com%2Fnobody-gh&pageSize=11",
			},
		},
		{
			name: "limit reached",
			args: SearchLFAccountsByGitHubArgs{GitHubLogin: "many-gh", Limit: intValue(2)},
			want: lfAccountGitHubResult{
				GitHubLogin: "many-gh",
				Matches: []lfAccountGitHubMatch{
					{Username: "fixture-m1", ProfileType: "lead", NextStep: wantLFAccountGitHubNextStep},
					{Username: "fixture-m2", ProfileType: "lead", NextStep: wantLFAccountGitHubNextStep},
				},
				LimitReached: true,
				Warnings:     []string{wantLFAccountGitHubSeveral, wantLFAccountGitHubLimit},
			},
			wantRequests: []string{
				"/user-service/v2/users/search?githubID=many-gh&pageSize=3",
				"/user-service/v2/users/search?githubID=https%3A%2F%2Fgithub.com%2Fmany-gh&pageSize=3",
				"/user-service/v1/users/rec-m1/identities",
				"/user-service/v1/users/rec-m2/identities",
			},
		},
		{
			name: "as many records as the limit",
			args: SearchLFAccountsByGitHubArgs{GitHubLogin: "many-gh", Limit: intValue(3)},
			want: lfAccountGitHubResult{
				GitHubLogin: "many-gh",
				Matches: []lfAccountGitHubMatch{
					{Username: "fixture-m1", ProfileType: "lead", NextStep: wantLFAccountGitHubNextStep},
					{Username: "fixture-m2", ProfileType: "lead", NextStep: wantLFAccountGitHubNextStep},
					{Username: "fixture-m3", ProfileType: "lead", NextStep: wantLFAccountGitHubNextStep},
				},
				Warnings: []string{wantLFAccountGitHubSeveral},
			},
			wantRequests: []string{
				"/user-service/v2/users/search?githubID=many-gh&pageSize=4",
				"/user-service/v2/users/search?githubID=https%3A%2F%2Fgithub.com%2Fmany-gh&pageSize=4",
				"/user-service/v1/users/rec-m1/identities",
				"/user-service/v1/users/rec-m2/identities",
				"/user-service/v1/users/rec-m3/identities",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := newGitHubFixtureService()
			setupLFAccountGitHubTest(t, service)
			got := callSearchLFAccountsByGitHub(context.Background(), t, tc.args)
			if got.err != "" {
				t.Fatalf("unexpected error: %s", got.err)
			}
			want, _ := json.Marshal(tc.want)
			if got.json != string(want) {
				t.Errorf("result:\n got %s\nwant %s", got.json, want)
			}
			var requests []string
			for _, r := range service.requests {
				requests = append(requests, r.URL.RequestURI())
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer m2m-token" {
					t.Errorf("%s %s: want a GET with the machine token, got %q", r.Method, r.URL, r.Header.Get("Authorization"))
				}
			}
			if !reflect.DeepEqual(requests, tc.wantRequests) {
				t.Errorf("requests:\n got %v\nwant %v", requests, tc.wantRequests)
			}
		})
	}
}

// TestSearchLFAccountsByGitHub_Refusals pins the checks made before any
// request: a login that is not a GitHub login and a limit out of range are
// refused with a text that does not quote the login, and nothing is sent.
func TestSearchLFAccountsByGitHub_Refusals(t *testing.T) {
	for _, tc := range []struct {
		args SearchLFAccountsByGitHubArgs
		want string
	}{
		{SearchLFAccountsByGitHubArgs{GitHubLogin: ""}, wantLFAccountGitHubBadLogin},
		{SearchLFAccountsByGitHubArgs{GitHubLogin: "   "}, wantLFAccountGitHubBadLogin},
		{SearchLFAccountsByGitHubArgs{GitHubLogin: "-lead"}, wantLFAccountGitHubBadLogin},
		{SearchLFAccountsByGitHubArgs{GitHubLogin: "trail-"}, wantLFAccountGitHubBadLogin},
		{SearchLFAccountsByGitHubArgs{GitHubLogin: "dou--ble"}, wantLFAccountGitHubBadLogin},
		{SearchLFAccountsByGitHubArgs{GitHubLogin: "under_score"}, wantLFAccountGitHubBadLogin},
		{SearchLFAccountsByGitHubArgs{GitHubLogin: "a/b"}, wantLFAccountGitHubBadLogin},
		{SearchLFAccountsByGitHubArgs{GitHubLogin: "fixture@example.org"}, wantLFAccountGitHubBadLogin},
		{SearchLFAccountsByGitHubArgs{GitHubLogin: strings.Repeat("a", 40)}, wantLFAccountGitHubBadLogin},
		{SearchLFAccountsByGitHubArgs{GitHubLogin: "fixture-gh", Limit: intValue(0)}, wantLFAccountSearchLimitRefusal},
		{SearchLFAccountsByGitHubArgs{GitHubLogin: "fixture-gh", Limit: intValue(11)}, wantLFAccountSearchLimitRefusal},
	} {
		service := newGitHubFixtureService()
		setupLFAccountGitHubTest(t, service)
		got := callSearchLFAccountsByGitHub(context.Background(), t, tc.args)
		if got.err != tc.want {
			t.Errorf("%+v: got %+v, want %q", tc.args, got, tc.want)
		}
		if len(service.requests) != 0 {
			t.Errorf("%+v: a refused call must send nothing, sent %d request(s)", tc.args, len(service.requests))
		}
	}
	// The longest login GitHub issues is accepted.
	service := newGitHubFixtureService()
	setupLFAccountGitHubTest(t, service)
	if got := callSearchLFAccountsByGitHub(context.Background(), t, SearchLFAccountsByGitHubArgs{GitHubLogin: strings.Repeat("a", 39)}); got.err != "" {
		t.Errorf("a 39-character login must be accepted, got %q", got.err)
	}
}

// TestSearchLFAccountsByGitHub_Failures pins that a lookup that could not be
// completed is a tool error, never an empty list or a match without its
// linked mark: a status other than 200 from either endpoint, a body that is
// not JSON or has no Data, a record with no ID, and a search the service did
// not apply (a record whose GitHub ID is not the login).
func TestSearchLFAccountsByGitHub_Failures(t *testing.T) {
	const search = "/user-service/v2/users/search"
	const identities = "/user-service/v1/users/rec-contact/identities"
	for _, tc := range []struct {
		name  string
		setup func(*fakeUserService)
	}{
		{"search 401", func(f *fakeUserService) { f.status[search] = http.StatusUnauthorized }},
		{"search 403", func(f *fakeUserService) { f.status[search] = http.StatusForbidden }},
		{"search 404", func(f *fakeUserService) { f.status[search] = http.StatusNotFound }},
		{"search 500", func(f *fakeUserService) { f.status[search] = http.StatusInternalServerError }},
		{"search body not JSON", func(f *fakeUserService) { f.body[search] = "<html>gateway</html>" }},
		{"search body without Data", func(f *fakeUserService) { f.body[search] = `{"Metadata":{}}` }},
		{"search record without ID", func(f *fakeUserService) {
			f.body[search] = `{"Data":[{"ID":"","GithubID":"fixture-gh"}]}`
		}},
		{"search not applied", func(f *fakeUserService) { f.ignoreSearch = true }},
		{"identities 403", func(f *fakeUserService) { f.status[identities] = http.StatusForbidden }},
		{"identities 404", func(f *fakeUserService) { f.status[identities] = http.StatusNotFound }},
		{"identities body without Data", func(f *fakeUserService) { f.body[identities] = `{}` }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := newGitHubFixtureService()
			tc.setup(service)
			setupLFAccountGitHubTest(t, service)
			if got := callSearchLFAccountsByGitHub(context.Background(), t, SearchLFAccountsByGitHubArgs{GitHubLogin: "fixture-gh"}); got.err != wantLFAccountGitHubFailed {
				t.Errorf("got %+v, want %q", got, wantLFAccountGitHubFailed)
			}
		})
	}

	t.Run("transport error", func(t *testing.T) {
		server := httptest.NewServer(http.NotFoundHandler())
		client, err := serviceapi.NewClient(serviceapi.Config{BaseURL: server.URL, TokenSource: staticTokenSource("m2m-token")})
		if err != nil {
			t.Fatal(err)
		}
		server.Close()
		prev := lfAccountsByGitHub
		SetLFAccountGitHubConfig(&LFAccountGitHubConfig{ServiceClient: client})
		t.Cleanup(func() { lfAccountsByGitHub = prev })
		if got := callSearchLFAccountsByGitHub(context.Background(), t, SearchLFAccountsByGitHubArgs{GitHubLogin: "fixture-gh"}); got.err != wantLFAccountGitHubFailed {
			t.Errorf("got %+v, want %q", got, wantLFAccountGitHubFailed)
		}
	})
}

// TestSearchLFAccountsByGitHub_NotConfigured pins the answer of a server
// with no user-service configuration.
func TestSearchLFAccountsByGitHub_NotConfigured(t *testing.T) {
	prev := lfAccountsByGitHub
	t.Cleanup(func() { lfAccountsByGitHub = prev })
	for _, cfg := range []*LFAccountGitHubConfig{nil, {}} {
		SetLFAccountGitHubConfig(cfg)
		if lfAccountsByGitHub != nil {
			t.Fatalf("SetLFAccountGitHubConfig(%+v) must leave the tool not configured", cfg)
		}
		if got := callSearchLFAccountsByGitHub(context.Background(), t, SearchLFAccountsByGitHubArgs{GitHubLogin: "fixture-gh"}); got.err != wantLFAccountGitHubNotConfigured {
			t.Errorf("got %+v, want %q", got, wantLFAccountGitHubNotConfigured)
		}
	}
}

// TestSearchLFAccountsByGitHub_UseRecord pins that every call writes
// exactly one INFO use record with the tool, how it ended and its numbers,
// and that no log line at debug level, the failures included, and no error
// holds the login, a record ID, a username, a name or text of the
// user-service.
func TestSearchLFAccountsByGitHub_UseRecord(t *testing.T) {
	use := func(outcome string, matches, limit float64, limitReached bool) map[string]any {
		return map[string]any{"tool": "search_lf_accounts_by_github", "outcome": outcome, "matches": matches, "limit": limit, "limit_reached": limitReached}
	}
	for _, tc := range []struct {
		name       string
		args       SearchLFAccountsByGitHubArgs
		setup      func(*fakeUserService)
		noService  bool
		wantErrors int
		want       map[string]any
	}{
		{name: "found", args: SearchLFAccountsByGitHubArgs{GitHubLogin: "fixture-gh"}, want: use("ok", 2, 10, false)},
		{name: "limit reached", args: SearchLFAccountsByGitHubArgs{GitHubLogin: "many-gh", Limit: intValue(1)}, want: use("ok", 1, 1, true)},
		{name: "none", args: SearchLFAccountsByGitHubArgs{GitHubLogin: "nobody-gh"}, want: use("ok", 0, 10, false)},
		{name: "refused", args: SearchLFAccountsByGitHubArgs{GitHubLogin: "fixture/gh"}, want: use("refused", 0, 10, false)},
		{name: "not configured", args: SearchLFAccountsByGitHubArgs{GitHubLogin: "fixture-gh"}, noService: true, want: use("not_configured", 0, 10, false)},
		{
			name: "search failed", args: SearchLFAccountsByGitHubArgs{GitHubLogin: "fixture-gh"}, wantErrors: 1, want: use("failed", 0, 10, false),
			setup: func(f *fakeUserService) { f.status["/user-service/v2/users/search"] = http.StatusBadGateway },
		},
		{
			name: "identities failed", args: SearchLFAccountsByGitHubArgs{GitHubLogin: "fixture-gh"}, wantErrors: 1, want: use("failed", 0, 10, false),
			setup: func(f *fakeUserService) {
				f.status["/user-service/v1/users/rec-contact/identities"] = http.StatusInternalServerError
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			ctx := WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			if tc.noService {
				prev := lfAccountsByGitHub
				lfAccountsByGitHub = nil
				t.Cleanup(func() { lfAccountsByGitHub = prev })
			} else {
				service := newGitHubFixtureService()
				if tc.setup != nil {
					tc.setup(service)
				}
				setupLFAccountGitHubTest(t, service)
			}
			_, _, err := handleSearchLFAccountsByGitHub(ctx, &mcp.CallToolRequest{}, tc.args)

			var records []map[string]any
			errorRecords := 0
			for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
				var record map[string]any
				if jErr := json.Unmarshal([]byte(line), &record); jErr != nil {
					t.Fatalf("log line is not JSON: %s", line)
				}
				switch record["level"] {
				case "INFO":
					records = append(records, record)
				case "ERROR":
					errorRecords++
				}
			}
			if len(records) != 1 || records[0]["msg"] != lfAccountUseMessage {
				t.Fatalf("want exactly one INFO record, the use record, got:\n%s", logs.String())
			}
			for _, key := range []string{"time", "level", "msg"} {
				delete(records[0], key)
			}
			if !reflect.DeepEqual(records[0], tc.want) {
				t.Errorf("use record:\n got %v\nwant %v", records[0], tc.want)
			}
			if errorRecords != tc.wantErrors {
				t.Errorf("want %d ERROR record(s), got %d:\n%s", tc.wantErrors, errorRecords, logs.String())
			}
			texts := []string{logs.String()}
			if err != nil {
				texts = append(texts, err.Error())
			}
			for _, text := range texts {
				for _, data := range []string{"fixture", "Fixture", "many-gh", "nobody-gh", "rec-", "upstream text", "127.0.0.1"} {
					if strings.Contains(text, data) {
						t.Errorf("%q must not appear in a log record or an error:\n%s", data, text)
					}
				}
			}
		})
	}
}

// TestLFAccountGitHubResultTypes_AreFixed pins the result types field by
// field: no e-mail, record ID or identity is returned, and the record's name
// is record_name, not name.
func TestLFAccountGitHubResultTypes_AreFixed(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  []string
	}{
		{lfAccountGitHubResult{}, []string{"github_login", "matches", "limit_reached", "warnings,omitempty"}},
		{lfAccountGitHubMatch{}, []string{"username,omitempty", "record_name,omitempty", "profile_type,omitempty", "github_login_linked", "next_step,omitempty"}},
	} {
		typ := reflect.TypeOf(tc.value)
		var got []string
		for i := range typ.NumField() {
			got = append(got, typ.Field(i).Tag.Get("json"))
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s JSON fields:\n got %v\nwant %v", typ.Name(), got, tc.want)
		}
	}
}

// TestSearchLFAccountsByGitHub_Listing pins what a client reads in
// tools/list: the read-only hint, the title, the description and parameter
// texts by value, the required parameter and an output schema with no field
// called name.
func TestSearchLFAccountsByGitHub_Listing(t *testing.T) {
	tool := listRegisteredTool(t, "search_lf_accounts_by_github", RegisterSearchLFAccountsByGitHub)
	if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint || tool.Annotations.Title != "Search LF Accounts by GitHub Login" {
		t.Errorf("must be registered read-only with its title, got %+v", tool.Annotations)
	}
	if tool.Description != wantSearchLFAccountsByGitHubDescription {
		t.Errorf("description:\n got %q\nwant %q", tool.Description, wantSearchLFAccountsByGitHubDescription)
	}
	if got := schemaPropertyDescription(t, tool, "github_login"); got != wantLFAccountGitHubLoginParam {
		t.Errorf("github_login: %q", got)
	}
	if got := schemaPropertyDescription(t, tool, "limit"); got != wantSearchLFAccountsLimitParam {
		t.Errorf("limit: %q", got)
	}
	if props := schemaProperties(t, tool); len(props) != 2 {
		t.Errorf("want exactly github_login and limit, got %v", props)
	}
	if required := schemaRequired(t, tool); !reflect.DeepEqual(required, []string{"github_login"}) {
		t.Errorf("required = %v", required)
	}
	rawOut, err := json.Marshal(tool.OutputSchema)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"github_login"`, `"matches"`, `"limit_reached"`, `"username"`, `"record_name"`, `"profile_type"`, `"github_login_linked"`, `"next_step"`, `"warnings"`} {
		if !strings.Contains(string(rawOut), key) {
			t.Errorf("the published output schema must describe %s: %s", key, rawOut)
		}
	}
	if strings.Contains(string(rawOut), `"name"`) {
		t.Errorf("the output schema must publish no field called name: %s", rawOut)
	}
}

// TestLFAccountGitHubTexts pins every caller-facing text of the tool by
// value and against the words the account tools must not use, and that the
// texts follow the steps: a match and the description point on to
// get_lf_account, and an empty list points to search_lf_accounts.
func TestLFAccountGitHubTexts(t *testing.T) {
	pairs := [][2]string{
		{searchLFAccountsByGitHubDescription, wantSearchLFAccountsByGitHubDescription},
		{lfAccountGitHubLoginParam, wantLFAccountGitHubLoginParam},
		{lfAccountGitHubNextStep, wantLFAccountGitHubNextStep},
		{lfAccountGitHubEmptyWarning, wantLFAccountGitHubEmpty},
		{lfAccountGitHubSeveralWarning, wantLFAccountGitHubSeveral},
		{lfAccountGitHubNoUsernameWarning, wantLFAccountGitHubNoUsername},
		{lfAccountGitHubLimitWarning, wantLFAccountGitHubLimit},
		{lfAccountGitHubNotConfiguredError, wantLFAccountGitHubNotConfigured},
		{lfAccountGitHubFailedError, wantLFAccountGitHubFailed},
		{lfAccountGitHubBadLoginError, wantLFAccountGitHubBadLogin},
	}
	banned := regexp.MustCompile(`(?i)\b(staff|contractors?|employees?|top|best|closest|insights)\b|%`)
	for _, pair := range pairs {
		if pair[0] != pair[1] {
			t.Errorf("text:\n got %q\nwant %q", pair[0], pair[1])
		}
		if hit := banned.FindString(pair[0]); hit != "" {
			t.Errorf("caller-facing text must not contain %q: %q", hit, pair[0])
		}
	}
	if !strings.HasPrefix(wantSearchLFAccountsByGitHubDescription, "Find step") {
		t.Error("the description must name its step")
	}
	for _, text := range []string{wantSearchLFAccountsByGitHubDescription, wantLFAccountGitHubNextStep, wantLFAccountGitHubSeveral} {
		if !strings.Contains(text, "get_lf_account") {
			t.Errorf("must point on to get_lf_account: %q", text)
		}
	}
	if !strings.Contains(wantLFAccountGitHubEmpty, "search_lf_accounts") || !strings.Contains(wantLFAccountGitHubEmpty, "not proof") {
		t.Error("an empty list must say it is not proof, and point to search_lf_accounts")
	}
}

// TestGitHubIDIsLogin pins which GitHub IDs of a record are the login: the
// bare login and its profile URL, ignoring case, as the service matches
// them; no other spelling, which the searches do not ask for.
func TestGitHubIDIsLogin(t *testing.T) {
	for githubID, want := range map[string]bool{
		"fixture-gh":                      true,
		" FIXTURE-GH ":                    true,
		"https://github.com/fixture-gh":   true,
		"HTTPS://GITHUB.COM/Fixture-GH":   true,
		"https://github.com/fixture-gh/":  false,
		"http://github.com/fixture-gh":    false,
		"github.com/fixture-gh":           false,
		"fixture-gh2":                     false,
		"https://github.com/fixture-gh-x": false,
		"https://gitlab.com/fixture-gh":   false,
		"":                                false,
	} {
		if got := githubIDIsLogin(githubID, "fixture-gh"); got != want {
			t.Errorf("githubIDIsLogin(%q) = %v, want %v", githubID, got, want)
		}
	}
}

// TestSearchLFAccountsByGitHub_LimitAcrossForms pins that the limit applies
// to the records of both searches together, two searches each under the
// limit can together reach it, and the record cut is the least likely: the
// claimed profile of the second search is kept over the unclaimed one of the
// first.
func TestSearchLFAccountsByGitHub_LimitAcrossForms(t *testing.T) {
	service := newGitHubFixtureService()
	service.users = []userServiceUser{
		{ID: "rec-bare", Username: "fixture-bare", Type: "lead", GithubID: "split-gh"},
		{ID: "rec-url", Username: "fixture-url", Type: "contact", GithubID: "https://github.com/split-gh"},
	}
	setupLFAccountGitHubTest(t, service)
	got := callSearchLFAccountsByGitHub(context.Background(), t, SearchLFAccountsByGitHubArgs{GitHubLogin: "split-gh", Limit: intValue(1)})
	want, _ := json.Marshal(lfAccountGitHubResult{
		GitHubLogin:  "split-gh",
		Matches:      []lfAccountGitHubMatch{{Username: "fixture-url", ProfileType: "contact", NextStep: wantLFAccountGitHubNextStep}},
		LimitReached: true,
		Warnings:     []string{wantLFAccountGitHubLimit},
	})
	if got.json != string(want) {
		t.Errorf("result:\n got %s\nwant %s", got.json, want)
	}
}
