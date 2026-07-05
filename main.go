package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
)

// ─── UI ─────────────────────────────────────────────────────────────────────

const (
	boxW = 52
	cCyan   = "\033[36m"
	cRed    = "\033[31m"
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cGray   = "\033[90m"
	cMagenta = "\033[35m"
	cReset  = "\033[0m"
)

func boxLine(text string) string {
	// strip ANSI for length calculation
	clean := text
	for i := 0; i < len(clean); i++ {
		if clean[i] == '\033' {
			end := strings.IndexByte(clean[i:], 'm')
			if end != -1 {
				clean = clean[:i] + clean[i+end+1:]
				i--
			}
		}
	}
	padding := boxW - 4 - len(clean)
	if padding < 1 {
		padding = 1
	}
	return fmt.Sprintf("%s║%s %s %s%s", cCyan, cReset, text, strings.Repeat(" ", padding), cCyan+"║"+cReset)
}

func boxTop() string    { return fmt.Sprintf("%s%s%s", cCyan, strings.Repeat("═", boxW), cReset) }
func boxBottom() string { return fmt.Sprintf("%s%s%s", cCyan, strings.Repeat("═", boxW), cReset) }

func printBox(title string, lines ...string) {
	fmt.Println()
	fmt.Printf("%s╔%s%s╗%s\n", cCyan, boxTop(), cCyan, cReset)
	fmt.Println(boxLine(title))
	for _, l := range lines {
		fmt.Println(boxLine(l))
	}
	fmt.Printf("%s╚%s%s╝%s\n", cCyan, boxBottom(), cCyan, cReset)
	fmt.Println()
}

func kvLine(key, val string) string {
	return fmt.Sprintf("%s%-12s%s %s", cYellow, key+":", cReset, val)
}

// ─── Patterns ───────────────────────────────────────────────────────────────

type CredentialPattern struct {
	Name     string
	Regex    *regexp.Regexp
	Severity string
	Service  string
}

var Patterns = []CredentialPattern{
	{Name: "AWS Access Key ID", Regex: regexp.MustCompile(`AKIA[0-9A-Z]{16}`), Severity: "CRITICAL", Service: "AWS"},
	{Name: "AWS Secret Key", Regex: regexp.MustCompile(`(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`), Severity: "CRITICAL", Service: "AWS"},

	{Name: "OpenAI API Key", Regex: regexp.MustCompile(`sk-proj-[A-Za-z0-9_-]{80,}`), Severity: "CRITICAL", Service: "OpenAI"},
	{Name: "OpenAI API Key (legacy)", Regex: regexp.MustCompile(`sk-[A-Za-z0-9]{48}`), Severity: "CRITICAL", Service: "OpenAI"},
	{Name: "OpenAI Org ID", Regex: regexp.MustCompile(`org-[A-Za-z0-9]{20,}`), Severity: "HIGH", Service: "OpenAI"},

	{Name: "Anthropic API Key", Regex: regexp.MustCompile(`sk-ant-api0[0-9]-[A-Za-z0-9_-]{80,}`), Severity: "CRITICAL", Service: "Anthropic"},
	{Name: "Anthropic OAuth Token", Regex: regexp.MustCompile(`sk-ant-oat0[0-9]-[A-Za-z0-9_-]{80,}`), Severity: "CRITICAL", Service: "Anthropic"},

	{Name: "GitHub PAT", Regex: regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`), Severity: "CRITICAL", Service: "GitHub"},
	{Name: "GitHub OAuth", Regex: regexp.MustCompile(`gho_[A-Za-z0-9]{36}`), Severity: "CRITICAL", Service: "GitHub"},
	{Name: "GitHub App Token", Regex: regexp.MustCompile(`(ghu|ghs)_[A-Za-z0-9]{36}`), Severity: "CRITICAL", Service: "GitHub"},
	{Name: "GitHub Fine-grained PAT", Regex: regexp.MustCompile(`github_pat_[A-Za-z0-9_]{82}`), Severity: "CRITICAL", Service: "GitHub"},

	{Name: "Google API Key", Regex: regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`), Severity: "HIGH", Service: "Google"},
	{Name: "Google OAuth Client ID", Regex: regexp.MustCompile(`[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com`), Severity: "MEDIUM", Service: "Google"},

	{Name: "Slack Bot Token", Regex: regexp.MustCompile(`xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}`), Severity: "CRITICAL", Service: "Slack"},
	{Name: "Slack User Token", Regex: regexp.MustCompile(`xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}`), Severity: "CRITICAL", Service: "Slack"},
	{Name: "Slack Webhook", Regex: regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{8}/B[A-Z0-9]{8}/[a-zA-Z0-9]{24}`), Severity: "HIGH", Service: "Slack"},

	{Name: "Stripe Live Secret Key", Regex: regexp.MustCompile(`sk_live_[0-9a-zA-Z]{24,}`), Severity: "CRITICAL", Service: "Stripe"},
	{Name: "Stripe Test Secret Key", Regex: regexp.MustCompile(`sk_test_[0-9a-zA-Z]{24,}`), Severity: "MEDIUM", Service: "Stripe"},
	{Name: "Stripe Live Publishable", Regex: regexp.MustCompile(`pk_live_[0-9a-zA-Z]{24,}`), Severity: "MEDIUM", Service: "Stripe"},
	{Name: "Stripe Webhook Secret", Regex: regexp.MustCompile(`whsec_[0-9a-zA-Z]{32,}`), Severity: "HIGH", Service: "Stripe"},

	{Name: "Twilio Account SID", Regex: regexp.MustCompile(`AC[a-f0-9]{32}`), Severity: "HIGH", Service: "Twilio"},
	{Name: "Twilio Auth Token", Regex: regexp.MustCompile(`(?i)twilio[_\-]?auth[_\-]?token\s*[:=]\s*["']?([a-f0-9]{32})["']?`), Severity: "CRITICAL", Service: "Twilio"},

	{Name: "SendGrid API Key", Regex: regexp.MustCompile(`SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`), Severity: "CRITICAL", Service: "SendGrid"},

	{Name: "Telegram Bot Token", Regex: regexp.MustCompile(`[0-9]{8,10}:[A-Za-z0-9_-]{35}`), Severity: "HIGH", Service: "Telegram"},

	{Name: "HuggingFace Token", Regex: regexp.MustCompile(`hf_[A-Za-z0-9]{34,}`), Severity: "HIGH", Service: "HuggingFace"},

	{Name: "Heroku API Key", Regex: regexp.MustCompile(`(?i)heroku[_\-]?api[_\-]?key\s*[:=]\s*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["']?`), Severity: "HIGH", Service: "Heroku"},

	{Name: "RSA Private Key", Regex: regexp.MustCompile(`-----BEGIN RSA PRIVATE KEY-----`), Severity: "CRITICAL", Service: "Crypto"},
	{Name: "EC Private Key", Regex: regexp.MustCompile(`-----BEGIN EC PRIVATE KEY-----`), Severity: "CRITICAL", Service: "Crypto"},
	{Name: "Generic Private Key", Regex: regexp.MustCompile(`-----BEGIN PRIVATE KEY-----`), Severity: "CRITICAL", Service: "Crypto"},

	{Name: "Database URL with password", Regex: regexp.MustCompile(`(mongodb(\+srv)?|postgres(ql)?|mysql|redis|amqp)://[^:]+:[^@]+@[^/\s]+`), Severity: "CRITICAL", Service: "Database"},

	{Name: "Generic Secret Assignment", Regex: regexp.MustCompile(`(?i)(password|secret|token|api[_\-]?key)\s*[:=]\s*["']([^"'\s]{16,})["']`), Severity: "MEDIUM", Service: "Generic"},

	{Name: "npm Token", Regex: regexp.MustCompile(`npm_[A-Za-z0-9]{36}`), Severity: "HIGH", Service: "npm"},

	{Name: "PyPI Token", Regex: regexp.MustCompile(`pypi-[A-Za-z0-9_-]{60,}`), Severity: "HIGH", Service: "PyPI"},

	{Name: "Discord Bot Token", Regex: regexp.MustCompile(`[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}`), Severity: "HIGH", Service: "Discord"},

	{Name: "OpenRouter API Key", Regex: regexp.MustCompile(`sk-or-v1-[A-Za-z0-9]{64,}`), Severity: "CRITICAL", Service: "OpenRouter"},

	{Name: "DigitalOcean Token", Regex: regexp.MustCompile(`dop_v1_[a-f0-9]{64}`), Severity: "CRITICAL", Service: "DigitalOcean"},
	{Name: "DigitalOcean Personal Token", Regex: regexp.MustCompile(`do_v1_[a-f0-9]{64}`), Severity: "CRITICAL", Service: "DigitalOcean"},

	{Name: "Shopify Access Token", Regex: regexp.MustCompile(`shpat_[a-fA-F0-9]{32}`), Severity: "CRITICAL", Service: "Shopify"},

	{Name: "Atlassian API Token", Regex: regexp.MustCompile(`(?i)atlassian[_\-]?api[_\-]?token\s*[:=]\s*["']?([A-Za-z0-9]{24})["']?`), Severity: "HIGH", Service: "Atlassian"},

	{Name: "Cloudflare API Key", Regex: regexp.MustCompile(`(?i)cloudflare[_\-]?api[_\-]?key\s*[:=]\s*["']?([A-Za-z0-9_-]{37})["']?`), Severity: "HIGH", Service: "Cloudflare"},

	{Name: "Vercel Token", Regex: regexp.MustCompile(`(?:vercel_token|VERCEL_TOKEN)\s*[:=]\s*["']?([A-Za-z0-9]{24})["']?`), Severity: "HIGH", Service: "Vercel"},

	{Name: "Netlify Token", Regex: regexp.MustCompile(`(?i)netlify[_\-]?auth[_\-]?token\s*[:=]\s*["']?([A-Za-z0-9_-]{40,})["']?`), Severity: "HIGH", Service: "Netlify"},

	{Name: "Datadog API Key", Regex: regexp.MustCompile(`(?i)datadog[_\-]?api[_\-]?key\s*[:=]\s*["']?([a-f0-9]{32})["']?`), Severity: "HIGH", Service: "Datadog"},

	{Name: "Sentry DSN", Regex: regexp.MustCompile(`https://[a-f0-9]+@[a-z0-9.-]+/[0-9]+`), Severity: "MEDIUM", Service: "Sentry"},

	{Name: "Cohere API Key", Regex: regexp.MustCompile(`(?i)cohere[_\-]?api[_\-]?key\s*[:=]\s*["']?([A-Za-z0-9]{40})["']?`), Severity: "HIGH", Service: "Cohere"},

	{Name: "Supabase Key", Regex: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}`), Severity: "MEDIUM", Service: "Supabase"},

	{Name: "Firebase Key", Regex: regexp.MustCompile(`AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}`), Severity: "HIGH", Service: "Firebase"},

	{Name: "Algolia API Key", Regex: regexp.MustCompile(`(?i)algolia[_\-]?api[_\-]?key\s*[:=]\s*["']?([a-f0-9]{32})["']?`), Severity: "HIGH", Service: "Algolia"},

	{Name: "Airtable API Key", Regex: regexp.MustCompile(`(?i)airtable[_\-]?api[_\-]?key\s*[:=]\s*["']?([A-Za-z0-9]{34})["']?`), Severity: "HIGH", Service: "Airtable"},

	{Name: "Contentful Token", Regex: regexp.MustCompile(`(?i)contentful[_\-]?delivery[_\-]?api[_\-]?token\s*[:=]\s*["']?([A-Za-z0-9_-]{40,})["']?`), Severity: "HIGH", Service: "Contentful"},

	{Name: "RapidAPI Key", Regex: regexp.MustCompile(`(?i)rapidapi[_\-]?key\s*[:=]\s*["']?([A-Za-z0-9_-]{50})["']?`), Severity: "HIGH", Service: "RapidAPI"},
}

// ─── Custom config (TOML) ──────────────────────────────────────────────────

type TOMLConfig struct {
	Rules []TOMLRule `toml:"rules"`
}

type TOMLRule struct {
	ID          string   `toml:"id"`
	Description string   `toml:"description"`
	Regex       string   `toml:"regex"`
	Entropy     float64  `toml:"entropy"`
	Keywords    []string `toml:"keywords"`
	Tags        []string `toml:"tags"`
}

func loadCustomConfig(path string) ([]CredentialPattern, error) {
	var cfg TOMLConfig
	if _, err := toml.DecodeFile(path, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", path, err)
	}

	var patterns []CredentialPattern
	for _, r := range cfg.Rules {
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  warning: skipping rule %s — bad regex: %v\n", r.ID, err)
			continue
		}

		severity := "MEDIUM"
		for _, tag := range r.Tags {
			switch strings.ToLower(tag) {
			case "critical":
				severity = "CRITICAL"
			case "high":
				if severity != "CRITICAL" {
					severity = "HIGH"
				}
			}
		}

		patterns = append(patterns, CredentialPattern{
			Name:     r.ID,
			Regex:    re,
			Severity: severity,
			Service:  strings.Join(r.Tags, ","),
		})
	}

	return patterns, nil
}

// ─── File extensions ───────────────────────────────────────────────────────

var ScanExtensions = map[string]bool{
	".env": true, ".env.local": true, ".env.production": true, ".env.development": true,
	".env.staging": true, ".env.backup": true, ".env.bak": true, ".env.old": true,
	".envrc": true, ".env.prod": true, ".env.dev": true,
	".py": true, ".js": true, ".ts": true, ".jsx": true, ".tsx": true,
	".go": true, ".rs": true, ".rb": true, ".java": true, ".php": true,
	".yml": true, ".yaml": true, ".toml": true, ".ini": true, ".cfg": true,
	".conf": true, ".config": true, ".json": true, ".xml": true,
	".sh": true, ".bash": true, ".zsh": true,
	".properties": true, ".tf": true, ".hcl": true,
	".sql": true, ".prisma": true,
	".dockerfile": true, "docker-compose.yml": true, "docker-compose.yaml": true,
	"Dockerfile": true, ".gitlab-ci.yml": true, "Jenkinsfile": true,
}

// ─── Results ────────────────────────────────────────────────────────────────

type Finding struct {
	Repo       string `json:"repo"`
	Branch     string `json:"branch"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	CommitHash string `json:"commit_hash,omitempty"`
	CommitMsg  string `json:"commit_msg,omitempty"`
	Pattern    string `json:"pattern"`
	Severity   string `json:"severity"`
	Service    string `json:"service"`
	Secret     string `json:"secret"`
	IsHistory  bool   `json:"is_history"`
}

type ScanStats struct {
	ReposScanned int       `json:"repos_scanned"`
	FilesScanned int       `json:"files_scanned"`
	LinesScanned int       `json:"lines_scanned"`
	Findings     int       `json:"findings"`
	Errors       int       `json:"errors"`
	StartTime    time.Time `json:"start_time"`
	EndTime      time.Time `json:"end_time"`
}

// ─── GitHub CLI (gh) ────────────────────────────────────────────────────────

type GitHubRepo struct {
	Name        string `json:"name"`
	FullName    string `json:"full_name"`
	Description string `json:"description"`
	HTMLURL     string `json:"html_url"`
	CloneURL    string `json:"clone_url"`
	SSHURL      string `json:"ssh_url"`
	Language    string `json:"language"`
	Topics      []string `json:"topics"`
	Stars       int      `json:"stargazers_count"`
	UpdatedAt   string   `json:"updated_at"`
	Fork        bool     `json:"fork"`
}

func ghInstalled() bool {
	_, err := exec.LookPath("gh")
	return err == nil
}

func ghExec(args ...string) (string, error) {
	cmd := exec.Command("gh", args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("gh %s: %s — %s", strings.Join(args, " "), err, string(out))
	}
	return string(out), nil
}

func ghGetToken() string {
	out, err := ghExec("auth", "token")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func ghIsAuthed() bool {
	_, err := ghExec("auth", "status")
	return err == nil
}

func ghSearchRepos(query string, limit int) ([]GitHubRepo, error) {
	args := []string{"search", "repos", query, "--limit", fmt.Sprintf("%d", limit), "--json",
		"name,owner,description,url,sshUrl,primaryLanguage,updatedAt,isFork,isArchived,stargazerCount"}

	out, err := ghExec(args...)
	if err != nil {
		return nil, err
	}

	var raw []struct {
		Name           string `json:"name"`
		Owner          struct{ Login string `json:"login"` } `json:"owner"`
		Description    string `json:"description"`
		URL            string `json:"url"`
		SSHURL         string `json:"sshUrl"`
		PrimaryLanguage *struct{ Name string `json:"name"` } `json:"primaryLanguage"`
		UpdatedAt      string `json:"updatedAt"`
		IsFork         bool   `json:"isFork"`
		IsArchived     bool   `json:"isArchived"`
		StargazerCount int    `json:"stargazerCount"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, fmt.Errorf("failed to parse gh output: %w", err)
	}

	var repos []GitHubRepo
	for _, r := range raw {
		if r.IsFork || r.IsArchived {
			continue
		}
		lang := ""
		if r.PrimaryLanguage != nil {
			lang = r.PrimaryLanguage.Name
		}
		cloneURL := "https://github.com/" + r.Owner.Login + "/" + r.Name + ".git"
		repos = append(repos, GitHubRepo{
			Name:        r.Name,
			FullName:    r.Owner.Login + "/" + r.Name,
			Description: r.Description,
			HTMLURL:     r.URL,
			CloneURL:    cloneURL,
			SSHURL:      r.SSHURL,
			Language:    lang,
			Stars:       r.StargazerCount,
			UpdatedAt:   r.UpdatedAt,
			Fork:        r.IsFork,
		})
	}
	return repos, nil
}

func ghListUserRepos(user string, limit int) ([]GitHubRepo, error) {
	args := []string{"repo", "list", user, "--limit", fmt.Sprintf("%d", limit), "--json",
		"name,owner,description,url,sshUrl,primaryLanguage,updatedAt,isFork,isArchived,stargazerCount"}

	out, err := ghExec(args...)
	if err != nil {
		return nil, err
	}

	var raw []struct {
		Name           string `json:"name"`
		Owner          struct{ Login string `json:"login"` } `json:"owner"`
		Description    string `json:"description"`
		URL            string `json:"url"`
		SSHURL         string `json:"sshUrl"`
		PrimaryLanguage *struct{ Name string `json:"name"` } `json:"primaryLanguage"`
		UpdatedAt      string `json:"updatedAt"`
		IsFork         bool   `json:"isFork"`
		IsArchived     bool   `json:"isArchived"`
		StargazerCount int    `json:"stargazerCount"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, fmt.Errorf("failed to parse gh output: %w", err)
	}

	var repos []GitHubRepo
	for _, r := range raw {
		if r.IsFork || r.IsArchived {
			continue
		}
		lang := ""
		if r.PrimaryLanguage != nil {
			lang = r.PrimaryLanguage.Name
		}
		cloneURL := "https://github.com/" + r.Owner.Login + "/" + r.Name + ".git"
		repos = append(repos, GitHubRepo{
			Name:        r.Name,
			FullName:    r.Owner.Login + "/" + r.Name,
			Description: r.Description,
			HTMLURL:     r.URL,
			CloneURL:    cloneURL,
			SSHURL:      r.SSHURL,
			Language:    lang,
			Stars:       r.StargazerCount,
			UpdatedAt:   r.UpdatedAt,
			Fork:        r.IsFork,
		})
	}
	return repos, nil
}

func ghRepoClone(cloneURL, destDir string) error {
	cmd := exec.Command("gh", "repo", "clone", cloneURL, destDir, "--", "--depth=1")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=echo")
	_, err := cmd.CombinedOutput()
	if err != nil {
		// fallback to git clone
		return gitClone(cloneURL, destDir)
	}
	return nil
}

func ghCloneFull(cloneURL, destDir string) error {
	cmd := exec.Command("git", "clone", cloneURL, destDir)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=echo")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("clone failed: %s — %s", err, string(output))
	}
	return nil
}

// ─── Git Operations ─────────────────────────────────────────────────────────

func gitClone(cloneURL, destDir string) error {
	cmd := exec.Command("git", "clone", "--depth=1", cloneURL, destDir)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=echo")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("clone failed: %s — %s", err, string(output))
	}
	return nil
}

func gitUnshallow(repoDir string) error {
	cmd := exec.Command("git", "-C", repoDir, "fetch", "--unshallow")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=echo")
	cmd.Run()
	return nil
}

func gitLogAll(repoDir string) ([]string, error) {
	cmd := exec.Command("git", "-C", repoDir, "log", "--all", "--format=%H|||%s")
	output, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	var results []string
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		results = append(results, scanner.Text())
	}
	return results, nil
}

func gitShowFile(repoDir, commitHash, filePath string) (string, error) {
	cmd := exec.Command("git", "-C", repoDir, "show", commitHash+":"+filePath)
	output, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(output), nil
}

func gitGetBranches(repoDir string) ([]string, error) {
	cmd := exec.Command("git", "-C", repoDir, "branch", "-a", "--format=%(refname:short)")
	output, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	var branches []string
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		b := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(b, "origin/HEAD") && b != "HEAD" {
			branches = append(branches, b)
		}
	}
	return branches, nil
}

// ─── Scanner ────────────────────────────────────────────────────────────────

type Scanner struct {
	token       string
	maxRepos    int
	cloneDir    string
	keepRepos   bool
	showHistory bool
	verbose     bool
	jsonOutput  bool
	silent      bool
	localPath   string
	allPatterns []CredentialPattern
	findings    []Finding
	stats       ScanStats
	mu          sync.Mutex
}

func NewScanner(token string, maxRepos int, cloneDir string, opts ...func(*Scanner)) *Scanner {
	s := &Scanner{
		token:       token,
		maxRepos:    maxRepos,
		cloneDir:    cloneDir,
		keepRepos:   false,
		showHistory: true,
		verbose:     false,
		jsonOutput:  false,
		silent:      false,
	}
	for _, opt := range opts {
		opt(s)
	}
	s.allPatterns = make([]CredentialPattern, len(Patterns))
	copy(s.allPatterns, Patterns)
	return s
}

func (s *Scanner) loadConfig(path string) error {
	patterns, err := loadCustomConfig(path)
	if err != nil {
		return err
	}
	s.allPatterns = append(s.allPatterns, patterns...)
	return nil
}

func (s *Scanner) shouldScanFile(relPath string) bool {
	ext := filepath.Ext(relPath)
	base := filepath.Base(relPath)
	if ScanExtensions[ext] || ScanExtensions[base] {
		return true
	}
	if strings.HasPrefix(base, ".env") || strings.HasPrefix(base, "docker-compose") {
		return true
	}
	if strings.HasSuffix(base, ".config") || strings.HasSuffix(base, ".conf") {
		return true
	}
	return false
}

func (s *Scanner) scanContent(content, filePath, repoName, branch, commitHash, commitMsg string, isHistory bool) {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		for _, pattern := range s.allPatterns {
			matches := pattern.Regex.FindAllString(line, -1)
			for _, match := range matches {
				lower := strings.ToLower(match)
				if strings.Contains(lower, "example") ||
					strings.Contains(lower, "test") ||
					strings.Contains(lower, "placeholder") ||
					strings.Contains(lower, "your-") ||
					strings.Contains(lower, "xxx") ||
					strings.Contains(lower, "dummy") ||
					strings.Contains(lower, "fake") ||
					strings.Contains(lower, "mock") ||
					match == "sk-ant-your-key-here" ||
					match == "sk-your-key-here" ||
					strings.HasSuffix(match, "EXAMPLE") {
					continue
				}

				finding := Finding{
					Repo:       repoName,
					Branch:     branch,
					File:       filePath,
					Line:       i + 1,
					CommitHash: commitHash,
					CommitMsg:  commitMsg,
					Pattern:    pattern.Name,
					Severity:   pattern.Severity,
					Service:    pattern.Service,
					Secret:     maskSecret(match),
					IsHistory:  isHistory,
				}

				s.mu.Lock()
				s.findings = append(s.findings, finding)
				s.stats.Findings++
				s.mu.Unlock()

				if !s.silent {
					s.printFinding(finding)
				}
			}
		}
	}
}

func (s *Scanner) scanFile(filePath, repoName, branch, commitHash, commitMsg string, isHistory bool) error {
	var content string

	if isHistory && commitHash != "" {
		repoDir := s.cloneDir + "/" + repoName
		if repoName == "" {
			repoDir = s.localPath
		}
		var err error
		content, err = gitShowFile(repoDir, commitHash, filePath)
		if err != nil {
			return err
		}
	} else {
		var fullPath string
		if s.localPath != "" {
			fullPath = filepath.Join(s.localPath, filePath)
		} else {
			fullPath = filepath.Join(s.cloneDir, repoName, filePath)
		}
		data, err := os.ReadFile(fullPath)
		if err != nil {
			return err
		}
		content = string(data)
	}

	s.mu.Lock()
	s.stats.LinesScanned += len(strings.Split(content, "\n"))
	s.mu.Unlock()

	s.scanContent(content, filePath, repoName, branch, commitHash, commitMsg, isHistory)
	return nil
}

func (s *Scanner) scanLocalDir() {
	dir := s.localPath

	if !s.silent {
		printBox(
			"CredScan — Local Directory Scan",
			kvLine("Path", dir),
			kvLine("Rules", fmt.Sprintf("%d patterns", len(s.allPatterns))),
		)
	}

	s.stats.StartTime = time.Now()

	filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if strings.Contains(path, "/.git/") || strings.Contains(path, "\\.git\\") {
			return nil
		}
		relPath, _ := filepath.Rel(dir, path)
		if !s.shouldScanFile(relPath) {
			return nil
		}
		s.mu.Lock()
		s.stats.FilesScanned++
		s.mu.Unlock()
		if s.verbose {
			fmt.Printf("  %s·%s %s\n", cGray, cReset, relPath)
		}
		s.scanFile(relPath, "", "", "", "", false)
		return nil
	})

	if s.showHistory {
		gitDir := filepath.Join(dir, ".git")
		if _, statErr := os.Stat(gitDir); statErr == nil {
			s.scanGitHistory(dir, "")
		}
	}

	s.stats.EndTime = time.Now()
	s.printSummary()
	s.outputResults()
}

func (s *Scanner) scanGitHistory(repoDir, repoName string) {
	if !s.silent {
		fmt.Printf("  %s·%s Scanning git history...\n", cGray, cReset)
	}

	gitUnshallow(repoDir)

	commits, err := gitLogAll(repoDir)
	if err != nil {
		return
	}

	maxCommits := len(commits)
	if maxCommits > 500 {
		maxCommits = 500
	}

	seen := make(map[string]bool)
	for i := 0; i < maxCommits; i++ {
		parts := strings.SplitN(commits[i], "|||", 2)
		if len(parts) < 2 {
			continue
		}
		hash := parts[0]
		msg := parts[1]
		if seen[hash] {
			continue
		}
		seen[hash] = true

		cmd := exec.Command("git", "-C", repoDir, "diff-tree", "--no-commit-id", "-r", "--name-only", "--diff-filter=AM", hash)
		output, cmdErr := cmd.Output()
		if cmdErr != nil {
			continue
		}

		scanner := bufio.NewScanner(strings.NewReader(string(output)))
		for scanner.Scan() {
			filePath := strings.TrimSpace(scanner.Text())
			if filePath == "" || !s.shouldScanFile(filePath) {
				continue
			}
			s.scanFile(filePath, repoName, "history", hash, msg, true)
		}
	}
}

func (s *Scanner) scanRepo(repo GitHubRepo) {
	repoName := repo.Name
	repoDir := s.cloneDir + "/" + repoName

	if !s.silent {
		fmt.Printf("  %s+ cloning%s %s\n", cGreen, cReset, repo.FullName)
	}

	if err := ghRepoClone(repo.CloneURL, repoDir); err != nil {
		if s.verbose {
			fmt.Printf("  %s!%s clone failed: %s\n", cRed, cReset, err)
		}
		s.mu.Lock()
		s.stats.Errors++
		s.mu.Unlock()
		return
	}

	s.mu.Lock()
	s.stats.ReposScanned++
	s.mu.Unlock()

	branches, _ := gitGetBranches(repoDir)
	if len(branches) == 0 {
		branches = []string{"main"}
	}

	for _, branch := range branches {
		if !s.silent && len(branches) > 1 {
			fmt.Printf("  %s·%s %s\n", cGray, cReset, branch)
		}

		cmd := exec.Command("git", "-C", repoDir, "checkout", branch, "--force")
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=echo")
		cmd.Run()

		filepath.Walk(repoDir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			if strings.Contains(path, "/.git/") || strings.Contains(path, "\\.git\\") {
				return nil
			}
			relPath, _ := filepath.Rel(repoDir, path)
			if !s.shouldScanFile(relPath) {
				return nil
			}
			s.mu.Lock()
			s.stats.FilesScanned++
			s.mu.Unlock()
			s.scanFile(relPath, repoName, branch, "", "", false)
			return nil
		})
	}

	if s.showHistory {
		s.scanGitHistory(repoDir, repoName)
	}

	if !s.keepRepos {
		os.RemoveAll(repoDir)
	}
}

func (s *Scanner) scanUser(username string) {
	if !s.silent {
		printBox(
			"CredScan — User Repository Scan",
			kvLine("User", username),
			kvLine("Rules", fmt.Sprintf("%d patterns", len(s.allPatterns))),
		)
	}

	s.stats.StartTime = time.Now()

	repos, err := ghListUserRepos(username, s.maxRepos)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s!%s %s\n", cRed, cReset, err)
		os.Exit(1)
	}

	if len(repos) == 0 {
		fmt.Printf("  %s!%s No repos found\n", cRed, cReset)
		return
	}

	if !s.silent {
		fmt.Println()
		for i, repo := range repos {
			fmt.Printf("    %s%d.%s %s (%d★)\n", cGray, i+1, cReset, repo.FullName, repo.Stars)
		}
		fmt.Println()
	}

	for i, repo := range repos {
		if !s.silent {
			fmt.Printf("  %s[%d/%d]%s %s\n", cGreen, i+1, len(repos), cReset, repo.FullName)
		}
		s.scanRepo(repo)
		if i < len(repos)-1 {
			time.Sleep(2 * time.Second)
		}
	}

	s.stats.EndTime = time.Now()
	s.printSummary()
	s.outputResults()
}

func (s *Scanner) scanRemoteRepo(repo RemoteRepo) {
	repoName := repo.Name
	repoDir := s.cloneDir + "/" + repoName

	if !s.silent {
		fmt.Printf("  %s+ cloning%s %s\n", cGreen, cReset, repo.FullName)
	}

	if err := gitClone(repo.CloneURL, repoDir); err != nil {
		if s.verbose {
			fmt.Printf("  %s!%s clone failed: %s\n", cRed, cReset, err)
		}
		s.mu.Lock()
		s.stats.Errors++
		s.mu.Unlock()
		return
	}

	s.mu.Lock()
	s.stats.ReposScanned++
	s.mu.Unlock()

	branches, _ := gitGetBranches(repoDir)
	if len(branches) == 0 {
		branches = []string{"main"}
	}

	for _, branch := range branches {
		if !s.silent && len(branches) > 1 {
			fmt.Printf("  %s·%s %s\n", cGray, cReset, branch)
		}

		cmd := exec.Command("git", "-C", repoDir, "checkout", branch, "--force")
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=echo")
		cmd.Run()

		filepath.Walk(repoDir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			if strings.Contains(path, "/.git/") || strings.Contains(path, "\\.git\\") {
				return nil
			}
			relPath, _ := filepath.Rel(repoDir, path)
			if !s.shouldScanFile(relPath) {
				return nil
			}
			s.mu.Lock()
			s.stats.FilesScanned++
			s.mu.Unlock()
			s.scanFile(relPath, repoName, branch, "", "", false)
			return nil
		})
	}

	if s.showHistory {
		s.scanGitHistory(repoDir, repoName)
	}

	if !s.keepRepos {
		os.RemoveAll(repoDir)
	}
}

func (s *Scanner) scanAccount(provider Provider, username string) {
	if !s.silent {
		printBox(
			"CredScan — Account Scan",
			kvLine("Provider", provider.Name()),
			kvLine("Account", username),
			kvLine("Rules", fmt.Sprintf("%d patterns", len(s.allPatterns))),
		)
	}

	s.stats.StartTime = time.Now()

	repos, err := provider.ListUserRepos(username)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s!%s %s\n", cRed, cReset, err)
		os.Exit(1)
	}

	if s.maxRepos > 0 && len(repos) > s.maxRepos {
		repos = repos[:s.maxRepos]
	}

	if len(repos) == 0 {
		fmt.Printf("  %s!%s No repos found for account %q\n", cRed, cReset, username)
		return
	}

	if !s.silent {
		fmt.Println()
		for i, repo := range repos {
			fmt.Printf("    %s%d.%s %s\n", cGray, i+1, cReset, repo.FullName)
		}
		fmt.Println()
	}

	os.MkdirAll(s.cloneDir, 0755)

	for i, repo := range repos {
		if !s.silent {
			fmt.Printf("  %s[%d/%d]%s %s\n", cGreen, i+1, len(repos), cReset, repo.FullName)
		}
		s.scanRemoteRepo(repo)
		if i < len(repos)-1 {
			time.Sleep(2 * time.Second)
		}
	}

	s.stats.EndTime = time.Now()
	s.printSummary()
	s.outputResults()
}

func (s *Scanner) scanInstance(provider Provider) {
	if !s.silent {
		printBox(
			"CredScan — Instance Scan",
			kvLine("Provider", provider.Name()),
			kvLine("Rules", fmt.Sprintf("%d patterns", len(s.allPatterns))),
		)
	}

	s.stats.StartTime = time.Now()

	repos, err := provider.ListAllRepos()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s!%s %s\n", cRed, cReset, err)
		os.Exit(1)
	}

	if s.maxRepos > 0 && len(repos) > s.maxRepos {
		repos = repos[:s.maxRepos]
	}

	if len(repos) == 0 {
		fmt.Printf("  %s!%s No repos found on instance\n", cRed, cReset)
		return
	}

	if !s.silent {
		fmt.Println()
		for i, repo := range repos {
			fmt.Printf("    %s%d.%s %s\n", cGray, i+1, cReset, repo.FullName)
		}
		fmt.Println()
	}

	os.MkdirAll(s.cloneDir, 0755)

	for i, repo := range repos {
		if !s.silent {
			fmt.Printf("  %s[%d/%d]%s %s\n", cGreen, i+1, len(repos), cReset, repo.FullName)
		}
		s.scanRemoteRepo(repo)
		if i < len(repos)-1 {
			time.Sleep(2 * time.Second)
		}
	}

	s.stats.EndTime = time.Now()
	s.printSummary()
	s.outputResults()
}

func (s *Scanner) printFinding(f Finding) {
	var sev string
	switch f.Severity {
	case "CRITICAL":
		sev = cRed + f.Severity + cReset
	case "HIGH":
		sev = cYellow + f.Severity + cReset
	case "MEDIUM":
		sev = cCyan + f.Severity + cReset
	default:
		sev = f.Severity
	}

	historyTag := ""
	if f.IsHistory {
		historyTag = " " + cMagenta + "[history]" + cReset
	}

	commitTag := ""
	if f.CommitHash != "" {
		commitTag = fmt.Sprintf(" %s@%s%s", cGray, f.CommitHash[:8], cReset)
	}

	fmt.Printf("  %s%s%s %s:%d%s%s%s\n",
		cCyan, sev, cReset,
		f.File, f.Line, cReset,
		commitTag, historyTag,
	)
	fmt.Printf("    %s%s%s %s\n", cYellow, f.Pattern, cReset, f.Secret)
}

func (s *Scanner) printSummary() {
	if s.silent {
		return
	}

	sevColor := cGreen
	if s.stats.Findings > 0 {
		sevColor = cRed
	}

	printBox("Summary",
		kvLine("Repos", fmt.Sprintf("%d", s.stats.ReposScanned)),
		kvLine("Files", fmt.Sprintf("%d", s.stats.FilesScanned)),
		kvLine("Lines", fmt.Sprintf("%d", s.stats.LinesScanned)),
		kvLine("Findings", fmt.Sprintf("%s%d%s", sevColor, s.stats.Findings, cReset)),
		kvLine("Duration", s.stats.EndTime.Sub(s.stats.StartTime).Round(time.Second).String()),
		kvLine("Errors", fmt.Sprintf("%d", s.stats.Errors)),
	)
}

func (s *Scanner) outputResults() {
	if s.jsonOutput {
		outputJSON("", s.findings, s.stats)
	}
}

func maskSecret(s string) string {
	if len(s) <= 8 {
		return s
	}
	return s[:4] + strings.Repeat("*", len(s)-8) + s[len(s)-4:]
}

// ─── Main ───────────────────────────────────────────────────────────────────

func main() {
	token := flag.String("token", os.Getenv("GITHUB_TOKEN"), "GitHub API token")
	query := flag.String("q", "", "Search query (topics, keywords)")
	language := flag.String("l", "", "Filter by language")
	maxRepos := flag.Int("n", 10, "Max repos to scan")
	cloneDir := flag.String("d", "/tmp/credscan", "Clone directory")
	keepRepos := flag.Bool("keep", false, "Keep cloned repos")
	noHistory := flag.Bool("no-history", false, "Skip git history scanning")
	verbose := flag.Bool("v", false, "Verbose output")
	jsonOut := flag.Bool("json", false, "JSON output")
	silent := flag.Bool("s", false, "Silent mode (only findings)")
	tags := flag.String("tags", "", "Comma-separated topics to search")
	configPath := flag.String("config", "", "Path to custom TOML rules config")
	gitlabToken := flag.String("gitlab-token", os.Getenv("GITLAB_TOKEN"), "GitLab API token")
	giteaToken := flag.String("gitea-token", os.Getenv("GITEA_TOKEN"), "Gitea/Codeberg/Forgejo API token")

	localPath := flag.String("local", "", "Scan a local directory")
	userMode := flag.String("user", "", "Scan all repos of a GitHub user")
	repoMode := flag.String("repo", "", "Scan a specific repo (owner/name)")
	accountMode := flag.String("account", "", "Scan all repos of an account: <provider>:<username> (github|gitlab|gitea|codeberg|forgejo)")
	instanceMode := flag.String("instance", "", "Scan all repos on a self-hosted instance: <provider>:<url>")

	flag.Usage = func() {
		authed := ""
		if ghInstalled() {
			if ghIsAuthed() {
				authed = " [authenticated]"
			} else {
				authed = " [not authenticated — run `gh auth login`]"
			}
		} else {
			authed = " [gh not found — using GITHUB_TOKEN]"
		}

		printBox("CredScan v2.0 — GitHub credential scanner",
			kvLine("Usage", "credscan -q <query> [options]"),
			kvLine("", "credscan -user <username>"),
			kvLine("", "credscan -repo <owner/name>"),
			kvLine("", "credscan -account <provider>:<user>"),
			kvLine("", "credscan -instance <provider>:<url>"),
			kvLine("", "credscan -local <path>"),
			kvLine("Auth", authed),
			kvLine("Examples", "credscan -q \"llm\" -l python -n 10"),
			kvLine("", "credscan -user lekt9 --no-history"),
			kvLine("", "credscan -account gitlab:myuser"),
			kvLine("", "credscan -account codeberg:myuser"),
			kvLine("", "credscan -instance gitea:https://git.example.com"),
			kvLine("", "credscan -local . -config custom-rules.toml"),
		)
		flag.PrintDefaults()
	}

	flag.Parse()

	scanner := NewScanner(*token, *maxRepos, *cloneDir,
		func(s *Scanner) {
			s.showHistory = !*noHistory
			s.verbose = *verbose
			s.jsonOutput = *jsonOut
			s.keepRepos = *keepRepos
			s.silent = *silent
		},
	)

	if *configPath != "" {
		if err := scanner.loadConfig(*configPath); err != nil {
			fmt.Fprintf(os.Stderr, "  %s!%s %s\n", cRed, cReset, err)
			os.Exit(1)
		}
		if !*silent {
			fmt.Printf("  %s+%s Loaded %d custom rules from %s\n", cGreen, cReset, len(scanner.allPatterns)-len(Patterns), *configPath)
		}
	}

	// Local mode
	if *localPath != "" {
		absPath, err := filepath.Abs(*localPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %s!%s Invalid path: %s\n", cRed, cReset, err)
			os.Exit(1)
		}
		if _, err := os.Stat(absPath); os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "  %s!%s Path does not exist: %s\n", cRed, cReset, absPath)
			os.Exit(1)
		}
		scanner.localPath = absPath
		scanner.scanLocalDir()
		return
	}

	// User mode
	if *userMode != "" {
		scanner.scanUser(*userMode)
		return
	}

	// Repo mode
	if *repoMode != "" {
		scanner.stats.StartTime = time.Now()

		parts := strings.SplitN(*repoMode, "/", 2)
		if len(parts) != 2 {
			fmt.Fprintf(os.Stderr, "  %s!%s Invalid repo format, use owner/name\n", cRed, cReset)
			os.Exit(1)
		}

		os.MkdirAll(*cloneDir, 0755)

		repo := GitHubRepo{
			Name:     parts[1],
			FullName: *repoMode,
			CloneURL: fmt.Sprintf("https://github.com/%s.git", *repoMode),
		}

		if !*silent {
			printBox(
				"CredScan — Single Repository Scan",
				kvLine("Repo", *repoMode),
				kvLine("Rules", fmt.Sprintf("%d patterns", len(scanner.allPatterns))),
			)
		}

		scanner.scanRepo(repo)
		scanner.stats.EndTime = time.Now()
		scanner.printSummary()
		scanner.outputResults()
		return
	}

	// Account mode
	if *accountMode != "" {
		parts := strings.SplitN(*accountMode, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			fmt.Fprintf(os.Stderr, "  %s!%s Invalid format, use <provider>:<username> (e.g. gitlab:myuser)\n", cRed, cReset)
			os.Exit(1)
		}
		provider, err := newProvider(parts[0], "", *gitlabToken, *giteaToken)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %s!%s %s\n", cRed, cReset, err)
			os.Exit(1)
		}
		scanner.scanAccount(provider, parts[1])
		return
	}

	// Instance mode
	if *instanceMode != "" {
		parts := strings.SplitN(*instanceMode, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			fmt.Fprintf(os.Stderr, "  %s!%s Invalid format, use <provider>:<url> (e.g. gitea:https://git.example.com)\n", cRed, cReset)
			os.Exit(1)
		}
		provider, err := newProvider(parts[0], parts[1], *gitlabToken, *giteaToken)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %s!%s %s\n", cRed, cReset, err)
			os.Exit(1)
		}
		scanner.scanInstance(provider)
		return
	}

	// Search mode (default)
	if *query == "" && *tags == "" {
		if len(flag.Args()) > 0 {
			*query = strings.Join(flag.Args(), " ")
		} else {
			flag.Usage()
			os.Exit(1)
		}
	}

	searchQuery := *query
	if *tags != "" {
		for _, t := range strings.Split(*tags, ",") {
			searchQuery += " topic:" + strings.TrimSpace(t)
		}
	}
	if *language != "" {
		searchQuery += " language:" + *language
	}

	os.MkdirAll(*cloneDir, 0755)
	scanner.stats.StartTime = time.Now()

	if !*silent {
		authMethod := "gh cli"
		if !ghInstalled() {
			if *token != "" {
				authMethod = "GITHUB_TOKEN"
			} else {
				authMethod = "anonymous (60 req/h)"
			}
		} else if !ghIsAuthed() {
			authMethod = "gh (not logged in)"
		}

		printBox("CredScan v2.0 — Credential Scanner",
			kvLine("Query", searchQuery),
			kvLine("Max repos", fmt.Sprintf("%d", *maxRepos)),
			kvLine("History", fmt.Sprintf("%v", !*noHistory)),
			kvLine("Auth", authMethod),
			kvLine("Rules", fmt.Sprintf("%d patterns", len(scanner.allPatterns))),
		)
	}

	repos, err := ghSearchRepos(searchQuery, *maxRepos)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s!%s %s\n", cRed, cReset, err)
		os.Exit(1)
	}

	if len(repos) == 0 {
		fmt.Printf("  %s!%s No repos found\n", cRed, cReset)
		os.Exit(0)
	}

	if !*silent {
		fmt.Printf("  %s+%s Found %d repos\n\n", cGreen, cReset, len(repos))
		for i, repo := range repos {
			fmt.Printf("    %s%d.%s %s (%d★)\n", cGray, i+1, cReset, repo.FullName, repo.Stars)
		}
		fmt.Println()
	}

	for i, repo := range repos {
		if !*silent {
			fmt.Printf("  %s[%d/%d]%s %s\n", cGreen, i+1, len(repos), cReset, repo.FullName)
		}
		scanner.scanRepo(repo)
	}

	scanner.stats.EndTime = time.Now()
	scanner.printSummary()
	scanner.outputResults()
}

func outputJSON(filePath string, findings []Finding, stats ScanStats) {
	result := map[string]interface{}{
		"stats":    stats,
		"findings": findings,
	}
	data, _ := json.MarshalIndent(result, "", "  ")
	if filePath != "" {
		os.WriteFile(filePath, data, 0644)
		fmt.Printf("  %s+%s Saved to %s\n", cGreen, cReset, filePath)
	} else {
		fmt.Println(string(data))
	}
}
