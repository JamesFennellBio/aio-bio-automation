// chatlog: rebuilds docs/CHATLOG.txt from Claude Code's session records.
//
// every prompt and every response, with date, time and model. tool calls and
// tool output are left out (they're in git history as code); the user's
// answers to Claude's questions and plan approvals ARE kept, because they're
// decisions.
//
// uncompacted: the full exchange, never the context-compaction summaries
// (those are condensed into CLAUDE.md instead).
//
// scope: only sessions that STARTED at or after the Q-SLIMS kickoff session
// (see since). earlier sessions in this directory aren't part of the log.
//
//	cd go && go run ./cmd/chatlog            (from anywhere inside the repo)
//
// runs automatically after every Claude response via the project Stop hook
// in .claude/settings.json; commit the file like any other change.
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
	"sort"
	"strings"
	"time"
)

// the session that started Q-SLIMS (aa76764a…). anything starting before it is excluded.
var since = time.Date(2026, 12, 18, 22, 23, 52, 0, time.UTC)

type record struct {
	Type        string          `json:"type"`
	Timestamp   time.Time       `json:"timestamp"`
	IsSidechain bool            `json:"isSidechain"`
	IsMeta      bool            `json:"isMeta"`
	IsSummary   bool            `json:"isCompactSummary"` // context compaction: goes to CLAUDE.md, not here
	SessionID   string          `json:"sessionId"`
	Message     json.RawMessage `json:"message"`
}

type message struct {
	Model   string          `json:"model"`
	Content json.RawMessage `json:"content"`
}

type block struct {
	Type    string          `json:"type"`
	Text    string          `json:"text"`
	Content json.RawMessage `json:"content"` // tool_result: string or blocks
}

type entry struct {
	kind  string // PROMPT, ANSWER, RESPONSE
	at    time.Time
	model string
	text  string
}

var (
	reminderRe = regexp.MustCompile(`(?s)<system-reminder>.*?</system-reminder>`)
	pasteTagRe = regexp.MustCompile(`</?pasted_content[^>]*>`)
	emailRe    = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

func clean(s string) string {
	s = reminderRe.ReplaceAllString(s, "")
	s = pasteTagRe.ReplaceAllString(s, "")
	s = emailRe.ReplaceAllString(s, "[email redacted]")
	return strings.TrimSpace(s)
}

func textOf(raw json.RawMessage) (texts []string, results []string) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{s}, nil
	}
	var bs []block
	if json.Unmarshal(raw, &bs) != nil {
		return nil, nil
	}
	for _, b := range bs {
		switch b.Type {
		case "text":
			texts = append(texts, b.Text)
		case "tool_result":
			var rs string
			if json.Unmarshal(b.Content, &rs) != nil {
				var rb []block
				_ = json.Unmarshal(b.Content, &rb)
				for _, x := range rb {
					rs += x.Text
				}
			}
			results = append(results, rs)
		}
	}
	return texts, results
}

// decisions the user made through Claude's question/plan dialogs
func isDecision(r string) bool {
	return strings.HasPrefix(r, "Your questions have been answered") ||
		strings.HasPrefix(r, "User has answered") ||
		strings.HasPrefix(r, "User has approved your plan")
}

func readSession(path string) ([]entry, time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()
	var out []entry
	var start time.Time
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<20), 64<<20)
	for sc.Scan() {
		var r record
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.Timestamp.IsZero() {
			continue
		}
		if start.IsZero() {
			start = r.Timestamp
		}
		if r.IsSidechain || r.IsMeta || r.IsSummary || (r.Type != "user" && r.Type != "assistant") {
			continue
		}
		var m message
		if json.Unmarshal(r.Message, &m) != nil {
			continue
		}
		texts, results := textOf(m.Content)
		if r.Type == "user" {
			for _, t := range texts {
				if t = clean(t); t != "" {
					out = append(out, entry{kind: "PROMPT", at: r.Timestamp, text: t})
				}
			}
			for _, res := range results {
				if isDecision(res) {
					// plan approvals echo the whole plan back: keep only the verdict line
					if i := strings.Index(res, "\n"); strings.HasPrefix(res, "User has approved") && i > 0 {
						res = res[:i]
					}
					out = append(out, entry{kind: "ANSWER", at: r.Timestamp, text: clean(res)})
				}
			}
			continue
		}
		for _, t := range texts {
			if t = clean(t); t == "" {
				continue
			}
			// consecutive assistant text in one turn = one RESPONSE
			if n := len(out); n > 0 && out[n-1].kind == "RESPONSE" {
				out[n-1].text += "\n\n" + t
				if !strings.Contains(out[n-1].model, m.Model) {
					out[n-1].model += ", " + m.Model
				}
				continue
			}
			out = append(out, entry{kind: "RESPONSE", at: r.Timestamp, model: m.Model, text: t})
		}
	}
	return out, start, sc.Err()
}

func repoRoot() (string, error) {
	b, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	return strings.TrimSpace(string(b)), err
}

func main() {
	root, err := repoRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "chatlog: not inside a git repo")
		os.Exit(1)
	}
	home, _ := os.UserHomeDir()
	defDir := filepath.Join(home, ".claude", "projects", strings.ReplaceAll(root, "/", "-"))
	dir := flag.String("sessions", defDir, "Claude Code session directory for this repo")
	out := flag.String("out", filepath.Join(root, "docs", "CHATLOG.txt"), "output file")
	flag.Parse()

	files, _ := filepath.Glob(filepath.Join(*dir, "*.jsonl"))
	type sess struct {
		id      string
		start   time.Time
		entries []entry
	}
	var ss []sess
	for _, f := range files {
		es, start, err := readSession(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "chatlog:", f, err)
			continue
		}
		if start.Before(since) || len(es) == 0 {
			continue
		}
		ss = append(ss, sess{strings.TrimSuffix(filepath.Base(f), ".jsonl"), start, es})
	}
	sort.Slice(ss, func(i, j int) bool { return ss[i].start.Before(ss[j].start) })

	var b strings.Builder
	rule := strings.Repeat("═", 78)
	fmt.Fprintf(&b, "%s\n Q-SLIMS · CHAT LOG\n%s\n", rule, rule)
	b.WriteString(" every prompt and response between James and Claude, oldest first.\n")
	b.WriteString(" generated from Claude Code session records by go/cmd/chatlog.\n")
	b.WriteString(" times are local (" + time.Now().Format("MST -07:00") + "). tool calls/output omitted;\n")
	b.WriteString(" answers to Claude's questions and plan approvals are kept as ANSWER.\n")
	for _, s := range ss {
		fmt.Fprintf(&b, "\n\n%s\n SESSION %s · started %s\n%s\n", rule, s.id[:8], s.start.Local().Format("2006-01-02 15:04:05"), rule)
		for _, e := range s.entries {
			who := "James"
			if e.kind == "RESPONSE" {
				who = "Claude (" + e.model + ")"
			}
			fmt.Fprintf(&b, "\n┌─ %s · %s · %s\n", e.kind, e.at.Local().Format("2006-01-02 15:04:05"), who)
			for _, l := range strings.Split(e.text, "\n") {
				b.WriteString("│ " + l + "\n")
			}
			b.WriteString("└─\n")
		}
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "chatlog:", err)
		os.Exit(1)
	}
	n := 0
	for _, s := range ss {
		n += len(s.entries)
	}
	fmt.Printf("chatlog: %d session(s), %d entries → %s\n", len(ss), n, *out)
}
