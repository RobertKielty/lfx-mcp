// Copyright The Linux Foundation and contributors.
// SPDX-License-Identifier: MIT

// Package tools provides MCP tool implementations for the LFX MCP server.
//
// This file holds search_lf_accounts_by_github, the find step of the LF
// account tools when the caller starts from a GitHub login. The auth
// service's account search, which search_lf_accounts uses, matches no GitHub
// identity, so this tool reads the LFX user records of the v1 API gateway's
// user-service instead: the records whose GitHub ID is the login, and for
// each the identities linked to it. It returns LF usernames to retrieve with
// get_lf_account. It is registered under the same gate as the other two
// account tools (IsStaffClaimCaller), and that gate is its authorization: the
// user-service is called with the server's machine token, for every caller.
package tools

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/linuxfoundation/lfx-mcp/internal/serviceapi"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Caller-facing texts of search_lf_accounts_by_github. They are pinned by
// value in lf_account_github_test.go.
const (
	searchLFAccountsByGitHubDescription = "Find step from a GitHub login: resolve a GitHub login to LF usernames (LFID), live, from the LFX user records whose GitHub ID is that login. Use it when you start from a GitHub login and not from a name or an e-mail address. Up to 10 matches, each with the LF username when the record has one, the name on the record, the profile type (contact: a claimed profile; lead: one never claimed) and github_login_linked: whether a GitHub login of that name is linked to the record. One person can have several records. Then retrieve the account with get_lf_account and confirm that its logins show the same GitHub username."

	lfAccountGitHubLoginParam = "The GitHub login (username) to start from: 1 to 39 letters, digits or single hyphens"

	// lfAccountGitHubNextStep goes with every match that has an LF username.
	lfAccountGitHubNextStep = "Retrieve the account with get_lf_account and this username, and confirm that its logins show the same GitHub username."
	// lfAccountGitHubEmptyWarning goes with an empty list: a record's GitHub
	// ID can be unset or out of date, so an empty list is not "no account".
	lfAccountGitHubEmptyWarning = "No LFX user record has this GitHub login. This is not proof that the person has no LF account: a record's GitHub ID can be unset or out of date. search_lf_accounts finds accounts by name or e-mail address."
	// lfAccountGitHubSeveralWarning goes with more than one match.
	lfAccountGitHubSeveralWarning = "Several LFX user records have this GitHub login, and one person can have more than one. Prefer a contact record with github_login_linked, and confirm with get_lf_account that the account's logins show the same GitHub username."
	// lfAccountGitHubNoUsernameWarning goes with a match that has no LF
	// username.
	lfAccountGitHubNoUsernameWarning = "A record without an LF username is a profile no one has claimed: there is no LF account to retrieve for it."
	// lfAccountGitHubLimitWarning goes with a list cut at the limit.
	lfAccountGitHubLimitWarning = "More LFX user records have this GitHub login than are listed. Raise the limit, up to 10, to list more."

	lfAccountGitHubNotConfiguredError = "Error: LF account lookup by GitHub login is not configured on this server"
	lfAccountGitHubFailedError        = "Error: LF account lookup by GitHub login could not be completed. This says nothing about whether any account has this login. Try again later."
	// The refusal of a login never quotes it.
	lfAccountGitHubBadLoginError = "Error: github_login is not a GitHub login"
)

// The paths of the user-service, below its base URL (the gateway's
// /user-service).
const (
	userServiceSearchPath = "/v2/users/search"
	userServiceUsersPath  = "/v1/users/"
	userServiceIdentities = "/identities"
)

// The reasons of the ERROR record of a lookup by GitHub login that could not
// be completed.
const (
	userServiceReasonTransport = "transport"
	userServiceReasonStatus    = "status"
	userServiceReasonMalformed = "malformed"
	// userServiceReasonMismatch: the search returned a record whose GitHub
	// ID is not the login, so the service did not apply the search; its
	// list is not an answer.
	userServiceReasonMismatch = "mismatch"
)

// githubLoginPattern is GitHub's rule for a login: letters, digits and
// single hyphens, not at either end. The length is checked apart.
var githubLoginPattern = regexp.MustCompile(`^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$`)

const maxGitHubLoginLength = 39

// userServiceGetter is what the tool asks of the user-service client.
// *serviceapi.Client implements it.
type userServiceGetter interface {
	Get(ctx context.Context, path string, query url.Values) ([]byte, int, error)
}

// LFAccountGitHubConfig holds the configuration of
// search_lf_accounts_by_github.
type LFAccountGitHubConfig struct {
	// ServiceClient is the client of the v1 API gateway's user-service,
	// with the server's machine token for the gateway's audience.
	ServiceClient *serviceapi.Client
}

// lfAccountsByGitHub is the user-service client the tool uses; nil when the
// server has no user-service configuration, in which case the tool answers
// "not configured".
var lfAccountsByGitHub userServiceGetter

// SetLFAccountGitHubConfig sets the configuration of
// search_lf_accounts_by_github. A nil configuration, or one with no client,
// leaves it not configured.
func SetLFAccountGitHubConfig(cfg *LFAccountGitHubConfig) {
	if cfg == nil || cfg.ServiceClient == nil {
		lfAccountsByGitHub = nil
		return
	}
	lfAccountsByGitHub = cfg.ServiceClient
}

// SearchLFAccountsByGitHubArgs defines the input of
// search_lf_accounts_by_github.
type SearchLFAccountsByGitHubArgs struct {
	GitHubLogin string `json:"github_login" jsonschema:"The GitHub login (username) to start from: 1 to 39 letters, digits or single hyphens"`
	// Limit is a pointer so that a limit left out, which takes the default,
	// can be told from one given as 0, which is refused.
	Limit *int `json:"limit,omitempty" jsonschema:"Maximum number of matches to return, 1 to 10 (default 10)"`
}

// lfAccountGitHubResult is the output of search_lf_accounts_by_github. There
// is no total and no paging: when LimitReached is true more records have the
// login than are listed.
type lfAccountGitHubResult struct {
	GitHubLogin  string                 `json:"github_login"`
	Matches      []lfAccountGitHubMatch `json:"matches"` // never nil
	LimitReached bool                   `json:"limit_reached"`
	Warnings     []string               `json:"warnings,omitempty"`
}

// lfAccountGitHubMatch is one LFX user record whose GitHub ID is the login.
// RecordName is the name on the user record; it is not called name, as in
// search_lf_accounts, because get_lf_account returns the account's display
// name as name and the two can differ. No e-mail, record ID or identity is
// returned: get_lf_account returns the account.
type lfAccountGitHubMatch struct {
	Username          string `json:"username,omitempty"` // absent: a profile no one has claimed
	RecordName        string `json:"record_name,omitempty"`
	ProfileType       string `json:"profile_type,omitempty"` // "contact" or "lead", as the record holds it
	GitHubLoginLinked bool   `json:"github_login_linked"`
	NextStep          string `json:"next_step,omitempty"` // with a username only
}

// userServiceUser is the part of a user-service user record the tool reads.
type userServiceUser struct {
	ID        string `json:"ID"`
	Name      string `json:"Name"`
	FirstName string `json:"FirstName"`
	LastName  string `json:"LastName"`
	Username  string `json:"Username"`
	Type      string `json:"Type"`
	GithubID  string `json:"GithubID"`
}

// userServiceIdentity is the part of a user-service identity the tool reads.
type userServiceIdentity struct {
	Source   string `json:"Source"`
	Username string `json:"Username"`
}

// userServiceFailure is a lookup by GitHub login that could not be
// completed. It holds the endpoint, the reason and the HTTP status only: the
// transport's error text holds the request URL, and with it the login or a
// record ID, so it is never kept.
type userServiceFailure struct {
	endpoint string
	reason   string
	status   int
}

func (f *userServiceFailure) Error() string { return "user-service " + f.endpoint + ": " + f.reason }

// RegisterSearchLFAccountsByGitHub registers the search_lf_accounts_by_github
// tool.
func RegisterSearchLFAccountsByGitHub(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "search_lf_accounts_by_github",
		Description: searchLFAccountsByGitHubDescription,
		Annotations: &mcp.ToolAnnotations{
			Title:        "Search LF Accounts by GitHub Login",
			ReadOnlyHint: true,
		},
	}, handleSearchLFAccountsByGitHub)
}

// handleSearchLFAccountsByGitHub implements search_lf_accounts_by_github:
// two searches of the user records by GitHub ID (the bare login and its
// profile URL), and for each record kept one read of its identities, never
// retried. Any of these that could not be
// completed is a tool error, never an empty list or a match without its
// linked mark.
func handleSearchLFAccountsByGitHub(ctx context.Context, req *mcp.CallToolRequest, args SearchLFAccountsByGitHubArgs) (*mcp.CallToolResult, lfAccountGitHubResult, error) {
	logger := newToolLogger(ctx, req)
	login := strings.TrimSpace(args.GitHubLogin)
	limit := maxLFAccountSearchLimit
	if args.Limit != nil {
		limit = *args.Limit
	}
	out := lfAccountGitHubResult{GitHubLogin: login, Matches: []lfAccountGitHubMatch{}}
	use := &lfAccountUse{tool: "search_lf_accounts_by_github", outcome: lfAccountOutcomeRefused}
	defer func() {
		use.counts = []any{"matches", len(out.Matches), "limit", limit, "limit_reached", out.LimitReached}
		use.log(ctx, logger)
	}()

	if lfAccountsByGitHub == nil {
		use.outcome = lfAccountOutcomeNotConfigured
		return nil, lfAccountGitHubResult{}, toolError(lfAccountGitHubNotConfiguredError)
	}
	if !isGitHubLogin(login) {
		return nil, lfAccountGitHubResult{}, toolError(lfAccountGitHubBadLoginError)
	}
	if limit < 1 || limit > maxLFAccountSearchLimit {
		return nil, lfAccountGitHubResult{}, toolError(lfAccountSearchLimitError)
	}

	lookupCtx, cancel := context.WithTimeout(ctx, lfAccountCallBudget)
	defer cancel()

	matches, limitReached, err := lookUpLFAccountsByGitHub(lookupCtx, lfAccountsByGitHub, login, limit)
	if err != nil {
		use.outcome = lfAccountOutcomeFailed
		logUserServiceFailure(ctx, logger, err)
		return nil, lfAccountGitHubResult{}, toolError(lfAccountGitHubFailedError)
	}
	use.outcome = lfAccountOutcomeOK
	out.Matches = matches
	out.LimitReached = limitReached
	out.Warnings = lfAccountGitHubWarnings(out)

	prettyJSON, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		use.outcome = lfAccountOutcomeFailed
		logger.ErrorContext(ctx, "failed to format the LF account search result")
		return nil, lfAccountGitHubResult{}, toolError("Error: failed to format result")
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(prettyJSON)}},
	}, out, nil
}

// githubProfileURLPrefix is the one other form in which user records hold a
// GitHub ID: the profile URL. A claimed profile commonly holds it in this
// form, and an unclaimed one the bare login, so a search for the bare login
// alone misses the claimed profile.
const githubProfileURLPrefix = "https://github.com/"

// lookUpLFAccountsByGitHub searches the user records whose GitHub ID is
// login, in each form a record holds it (githubIDForms), and reads the
// identities of each record kept. The service matches a GitHub ID exactly,
// ignoring case, so each form is one search, and a record found by both is
// kept once. Each search is by GitHub ID alone: the user-service joins its
// search parameters with OR, so another parameter would widen the list. Each
// asks for one more record than limit, to tell whether there are more. Every
// record returned must hold the login as its GitHub ID, in one of its forms;
// a record that does not means the service did not apply the search, and the
// list is no answer.
func lookUpLFAccountsByGitHub(ctx context.Context, client userServiceGetter, login string, limit int) ([]lfAccountGitHubMatch, bool, error) {
	var users []userServiceUser
	seen := map[string]bool{}
	limitReached := false
	for _, form := range githubIDForms(login) {
		query := url.Values{}
		query.Set("githubID", form)
		query.Set("pageSize", strconv.Itoa(limit+1))
		var search struct {
			Data *[]userServiceUser `json:"Data"`
		}
		if err := getUserService(ctx, client, "search", userServiceSearchPath, query, &search); err != nil {
			return nil, false, err
		}
		if search.Data == nil {
			return nil, false, &userServiceFailure{endpoint: "search", reason: userServiceReasonMalformed}
		}
		if len(*search.Data) > limit {
			limitReached = true
		}
		for _, user := range *search.Data {
			if !githubIDIsLogin(user.GithubID, login) {
				return nil, false, &userServiceFailure{endpoint: "search", reason: userServiceReasonMismatch}
			}
			id := strings.TrimSpace(user.ID)
			if id == "" {
				return nil, false, &userServiceFailure{endpoint: "search", reason: userServiceReasonMalformed}
			}
			if !seen[id] {
				seen[id] = true
				users = append(users, user)
			}
		}
	}
	// Cut at the limit only after ranking, so that the records cut are the
	// least likely: a claimed profile before an unclaimed one, a record with
	// an LF username before one without.
	slices.SortStableFunc(users, func(a, b userServiceUser) int {
		return cmp.Or(
			compareTrueFirst(isContactRecord(a), isContactRecord(b)),
			compareTrueFirst(strings.TrimSpace(a.Username) != "", strings.TrimSpace(b.Username) != ""),
		)
	})
	if len(users) > limit {
		limitReached = true
		users = users[:limit]
	}

	matches := make([]lfAccountGitHubMatch, 0, len(users))
	for _, user := range users {
		linked, err := githubLoginLinked(ctx, client, strings.TrimSpace(user.ID), login)
		if err != nil {
			return nil, false, err
		}
		match := lfAccountGitHubMatch{
			Username:          strings.TrimSpace(user.Username),
			RecordName:        userServiceRecordName(user),
			ProfileType:       strings.ToLower(strings.TrimSpace(user.Type)),
			GitHubLoginLinked: linked,
		}
		if match.Username != "" {
			match.NextStep = lfAccountGitHubNextStep
		}
		matches = append(matches, match)
	}
	// The likeliest account first: a record with the login linked, then a
	// claimed profile, then one with an LF username. The order is otherwise
	// the service's.
	slices.SortStableFunc(matches, func(a, b lfAccountGitHubMatch) int {
		return cmp.Or(
			compareTrueFirst(a.GitHubLoginLinked, b.GitHubLoginLinked),
			compareTrueFirst(a.ProfileType == "contact", b.ProfileType == "contact"),
			compareTrueFirst(a.Username != "", b.Username != ""),
		)
	})
	return matches, limitReached, nil
}

// githubLoginLinked reads the identities of the user record id and reports
// whether one of them is a GitHub login with the name login, ignoring case.
func githubLoginLinked(ctx context.Context, client userServiceGetter, id, login string) (bool, error) {
	var identities struct {
		Data *[]userServiceIdentity `json:"Data"`
	}
	path := userServiceUsersPath + url.PathEscape(id) + userServiceIdentities
	if err := getUserService(ctx, client, "identities", path, nil, &identities); err != nil {
		return false, err
	}
	if identities.Data == nil {
		return false, &userServiceFailure{endpoint: "identities", reason: userServiceReasonMalformed}
	}
	for _, identity := range *identities.Data {
		if strings.EqualFold(strings.TrimSpace(identity.Source), "github") && strings.EqualFold(strings.TrimSpace(identity.Username), login) {
			return true, nil
		}
	}
	return false, nil
}

// getUserService makes one GET to the user-service and decodes a 200 reply
// into target. Any other status, a transport error or a body that is not
// JSON is a *userServiceFailure.
func getUserService(ctx context.Context, client userServiceGetter, endpoint, path string, query url.Values, target any) error {
	body, status, err := client.Get(ctx, path, query)
	if err != nil {
		return &userServiceFailure{endpoint: endpoint, reason: userServiceReasonTransport, status: status}
	}
	if status != http.StatusOK {
		return &userServiceFailure{endpoint: endpoint, reason: userServiceReasonStatus, status: status}
	}
	if err := json.Unmarshal(body, target); err != nil {
		return &userServiceFailure{endpoint: endpoint, reason: userServiceReasonMalformed, status: status}
	}
	return nil
}

// logUserServiceFailure writes the ERROR record of a lookup by GitHub login
// that could not be completed: the endpoint, the reason and the HTTP status.
// It never writes the login, a record ID or text of the user-service.
func logUserServiceFailure(ctx context.Context, logger *slog.Logger, err error) {
	var failure *userServiceFailure
	if !errors.As(err, &failure) {
		logger.ErrorContext(ctx, lfAccountLookupFailedMessage, "reason", "unknown")
		return
	}
	attrs := []any{"endpoint", "user-service " + failure.endpoint, "reason", failure.reason}
	if failure.status != 0 {
		attrs = append(attrs, "status", failure.status)
	}
	logger.ErrorContext(ctx, lfAccountLookupFailedMessage, attrs...)
}

// lfAccountGitHubWarnings returns the warnings of a completed lookup.
func lfAccountGitHubWarnings(out lfAccountGitHubResult) []string {
	if len(out.Matches) == 0 {
		return []string{lfAccountGitHubEmptyWarning}
	}
	var warnings []string
	if len(out.Matches) > 1 {
		warnings = append(warnings, lfAccountGitHubSeveralWarning)
	}
	if slices.ContainsFunc(out.Matches, func(m lfAccountGitHubMatch) bool { return m.Username == "" }) {
		warnings = append(warnings, lfAccountGitHubNoUsernameWarning)
	}
	if out.LimitReached {
		warnings = append(warnings, lfAccountGitHubLimitWarning)
	}
	return warnings
}

// userServiceRecordName is the name on a user record: its Name, else its
// first and last names.
func userServiceRecordName(user userServiceUser) string {
	if name := strings.TrimSpace(user.Name); name != "" {
		return name
	}
	return strings.TrimSpace(strings.TrimSpace(user.FirstName) + " " + strings.TrimSpace(user.LastName))
}

// githubIDForms returns the forms of a GitHub ID to search for: the bare
// login, then its profile URL.
func githubIDForms(login string) []string {
	return []string{login, githubProfileURLPrefix + login}
}

// githubIDIsLogin reports whether a record's GitHub ID is login in one of the
// forms searched for, ignoring case, as the service matches it.
func githubIDIsLogin(githubID, login string) bool {
	githubID = strings.TrimSpace(githubID)
	for _, form := range githubIDForms(login) {
		if strings.EqualFold(githubID, form) {
			return true
		}
	}
	return false
}

// isGitHubLogin reports whether login, already trimmed, is a GitHub login.
func isGitHubLogin(login string) bool {
	return len(login) <= maxGitHubLoginLength && githubLoginPattern.MatchString(login)
}

// isContactRecord reports whether a user record is a claimed profile.
func isContactRecord(user userServiceUser) bool {
	return strings.EqualFold(strings.TrimSpace(user.Type), "contact")
}

// compareTrueFirst orders true before false.
func compareTrueFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	default:
		return 1
	}
}
