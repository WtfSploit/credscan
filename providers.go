package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// ─── RemoteRepo ─────────────────────────────────────────────────────────────

type RemoteRepo struct {
	Name          string
	FullName      string
	CloneURL      string
	DefaultBranch string
	Provider      string
}

// ─── Provider Interface ─────────────────────────────────────────────────────

type Provider interface {
	Name() string
	ListUserRepos(username string) ([]RemoteRepo, error)
	ListAllRepos() ([]RemoteRepo, error)
}

// ─── GitHub Provider ───────────────────────────────────────────────────────

type GitHubProvider struct{}

func NewGitHubProvider() *GitHubProvider {
	return &GitHubProvider{}
}

func (p *GitHubProvider) Name() string { return "github" }

func (p *GitHubProvider) ListUserRepos(username string) ([]RemoteRepo, error) {
	repos, err := ghListUserRepos(username, 9999)
	if err != nil {
		return nil, err
	}
	result := make([]RemoteRepo, len(repos))
	for i, r := range repos {
		result[i] = RemoteRepo{
			Name:     r.Name,
			FullName: r.FullName,
			CloneURL: r.CloneURL,
			Provider: "github",
		}
	}
	return result, nil
}

func (p *GitHubProvider) ListAllRepos() ([]RemoteRepo, error) {
	out, err := ghExec("repo", "list", "--limit", "9999", "--json",
		"name,owner,url,sshUrl,isFork,isArchived")
	if err != nil {
		return nil, err
	}

	var raw []struct {
		Name       string `json:"name"`
		Owner      struct{ Login string `json:"login"` } `json:"owner"`
		IsFork     bool   `json:"isFork"`
		IsArchived bool   `json:"isArchived"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, fmt.Errorf("failed to parse gh output: %w", err)
	}

	var result []RemoteRepo
	for _, r := range raw {
		if r.IsFork || r.IsArchived {
			continue
		}
		result = append(result, RemoteRepo{
			Name:     r.Name,
			FullName: r.Owner.Login + "/" + r.Name,
			CloneURL: "https://github.com/" + r.Owner.Login + "/" + r.Name + ".git",
			Provider: "github",
		})
	}
	return result, nil
}

// ─── GitLab Provider ───────────────────────────────────────────────────────

type GitLabProvider struct {
	baseURL string
	token   string
	client  *http.Client
}

func NewGitLabProvider(baseURL, token string) *GitLabProvider {
	if baseURL == "" {
		baseURL = "https://gitlab.com"
	}
	if token == "" {
		token = os.Getenv("GITLAB_TOKEN")
	}
	return &GitLabProvider{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		client:  &http.Client{Timeout: 30 * time.Second},
	}
}

func (p *GitLabProvider) Name() string { return "gitlab" }

func (p *GitLabProvider) glRequest(path string) ([]byte, error) {
	req, err := http.NewRequest("GET", p.baseURL+"/api/v4"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("PRIVATE-TOKEN", p.token)
	req.Header.Set("User-Agent", "credscan")
	req.Header.Set("Accept", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gitlab request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("gitlab API error %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}

type gitlabUser struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
}

type gitlabProject struct {
	ID                int    `json:"id"`
	Name              string `json:"name"`
	PathWithNamespace string `json:"path_with_namespace"`
	HTTPURLToRepo     string `json:"http_url_to_repo"`
	DefaultBranch     string `json:"default_branch"`
}

func (p *GitLabProvider) ListUserRepos(username string) ([]RemoteRepo, error) {
	usersBody, err := p.glRequest("/users?username=" + username)
	if err != nil {
		return nil, fmt.Errorf("failed to get gitlab user: %w", err)
	}
	var users []gitlabUser
	if err := json.Unmarshal(usersBody, &users); err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("gitlab user %q not found", username)
	}
	userID := users[0].ID

	var all []RemoteRepo
	page := 1
	for {
		body, err := p.glRequest(fmt.Sprintf("/users/%d/projects?per_page=100&page=%d", userID, page))
		if err != nil {
			return nil, err
		}
		var projects []gitlabProject
		if err := json.Unmarshal(body, &projects); err != nil {
			return nil, err
		}
		if len(projects) == 0 {
			break
		}
		for _, proj := range projects {
			all = append(all, RemoteRepo{
				Name:          proj.Name,
				FullName:      proj.PathWithNamespace,
				CloneURL:      proj.HTTPURLToRepo,
				DefaultBranch: proj.DefaultBranch,
				Provider:      "gitlab",
			})
		}
		page++
	}
	return all, nil
}

func (p *GitLabProvider) ListAllRepos() ([]RemoteRepo, error) {
	var all []RemoteRepo
	page := 1
	for {
		body, err := p.glRequest(fmt.Sprintf("/projects?per_page=100&page=%d&membership=true", page))
		if err != nil {
			return nil, err
		}
		var projects []gitlabProject
		if err := json.Unmarshal(body, &projects); err != nil {
			return nil, err
		}
		if len(projects) == 0 {
			break
		}
		for _, proj := range projects {
			all = append(all, RemoteRepo{
				Name:          proj.Name,
				FullName:      proj.PathWithNamespace,
				CloneURL:      proj.HTTPURLToRepo,
				DefaultBranch: proj.DefaultBranch,
				Provider:      "gitlab",
			})
		}
		page++
	}
	return all, nil
}

// ─── Gitea / Codeberg / Forgejo Provider ───────────────────────────────────

type GiteaProvider struct {
	baseURL string
	token   string
	client  *http.Client
}

func NewGiteaProvider(baseURL, token string) *GiteaProvider {
	if baseURL == "" {
		baseURL = "https://gitea.com"
	}
	if token == "" {
		token = os.Getenv("GITEA_TOKEN")
	}
	return &GiteaProvider{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		client:  &http.Client{Timeout: 30 * time.Second},
	}
}

func (p *GiteaProvider) Name() string { return "gitea" }

func (p *GiteaProvider) giteaRequest(path string) ([]byte, error) {
	req, err := http.NewRequest("GET", p.baseURL+"/api/v1"+path, nil)
	if err != nil {
		return nil, err
	}
	if p.token != "" {
		req.Header.Set("Authorization", "token "+p.token)
	}
	req.Header.Set("User-Agent", "credscan")
	req.Header.Set("Accept", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gitea request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("gitea API error %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}

type giteaRepo struct {
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	CloneURL      string `json:"clone_url"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Fork          bool   `json:"fork"`
	Archived      bool   `json:"archived"`
}

func (p *GiteaProvider) ListUserRepos(username string) ([]RemoteRepo, error) {
	var all []RemoteRepo
	page := 1
	for {
		body, err := p.giteaRequest(fmt.Sprintf("/users/%s/repos?limit=100&page=%d", username, page))
		if err != nil {
			return nil, err
		}
		var repos []giteaRepo
		if err := json.Unmarshal(body, &repos); err != nil {
			return nil, err
		}
		if len(repos) == 0 {
			break
		}
		for _, r := range repos {
			if r.Fork || r.Archived {
				continue
			}
			all = append(all, RemoteRepo{
				Name:          r.Name,
				FullName:      r.FullName,
				CloneURL:      r.CloneURL,
				DefaultBranch: r.DefaultBranch,
				Provider:      "gitea",
			})
		}
		page++
	}
	return all, nil
}

func (p *GiteaProvider) ListAllRepos() ([]RemoteRepo, error) {
	var all []RemoteRepo
	page := 1
	for {
		body, err := p.giteaRequest(fmt.Sprintf("/repos/search?limit=100&page=%d", page))
		if err != nil {
			return nil, err
		}
		var resp struct {
			OK   bool        `json:"ok"`
			Data []giteaRepo `json:"data"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, err
		}
		if len(resp.Data) == 0 {
			break
		}
		for _, r := range resp.Data {
			if r.Fork || r.Archived {
				continue
			}
			all = append(all, RemoteRepo{
				Name:          r.Name,
				FullName:      r.FullName,
				CloneURL:      r.CloneURL,
				DefaultBranch: r.DefaultBranch,
				Provider:      "gitea",
			})
		}
		page++
	}
	return all, nil
}

// ─── Provider Factory ──────────────────────────────────────────────────────

func newProvider(name, baseURL, gitlabToken, giteaToken string) (Provider, error) {
	switch strings.ToLower(name) {
	case "github":
		return NewGitHubProvider(), nil
	case "gitlab":
		return NewGitLabProvider(baseURL, gitlabToken), nil
	case "gitea":
		if baseURL == "" {
			baseURL = "https://gitea.com"
		}
		return NewGiteaProvider(baseURL, giteaToken), nil
	case "codeberg":
		if baseURL == "" {
			baseURL = "https://codeberg.org"
		}
		return NewGiteaProvider(baseURL, giteaToken), nil
	case "forgejo":
		if baseURL == "" {
			baseURL = "https://codeberg.org"
		}
		return NewGiteaProvider(baseURL, giteaToken), nil
	default:
		return nil, fmt.Errorf("unknown provider: %s (supported: github, gitlab, gitea, codeberg, forgejo)", name)
	}
}
