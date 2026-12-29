// Command publicscan checks what a push to the public mirror would publish:
// every file version, under each path it has, and every commit message in the
// range, also of files that a later commit changes or removes again. The rules
// are those of internal/publicscan. scripts/publish-mirrors of the private
// repository runs it before every push.
//
//	publicscan [-C <repository>] [-allow <file>] <revision> [^<revision>...]
//
// The arguments after the options are those of git rev-list. -allow names a
// file with one object ID per line, each followed by the reason: these versions
// pass, and any other version of the same file does not.
//
// Exit code 0 when nothing was found, 1 with a list on standard output (the
// commit, the file and the line of each find), and 2 when the check could not
// be made. Only 0 permits a push.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/blue126/remotecc-client/internal/publicscan"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const (
	exitClean = iota
	exitFound
	exitFailed
)

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("publicscan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("C", ".", "the git repository")
	allow := flags.String("allow", "", "the file with the object IDs that pass")
	if err := flags.Parse(args); err != nil {
		return exitFailed
	}
	summary, found, err := scan(*dir, *allow, flags.Args())
	if err != nil {
		fmt.Fprintln(stderr, "publicscan: the check could not be made:", err)
		return exitFailed
	}
	for _, f := range found {
		if _, err := fmt.Fprintln(stdout, f); err != nil {
			fmt.Fprintln(stderr, "publicscan:", err)
			return exitFailed
		}
	}
	fmt.Fprintln(stderr, "publicscan:", summary)
	if len(found) > 0 {
		return exitFound
	}
	return exitClean
}

// place is where a file version appears in the range.
type place struct{ commit, path string }

// scan returns what it looked at and what must not be published.
func scan(dir, allow string, revisions []string) (summary string, found []string, err error) {
	if len(revisions) == 0 {
		return "", nil, errors.New("no revision given")
	}
	for _, r := range revisions {
		if r == "" || strings.HasPrefix(r, "-") {
			return "", nil, fmt.Errorf("%q is not a revision", r)
		}
	}
	allowed, err := readAllowed(allow)
	if err != nil {
		return "", nil, err
	}
	// rev-list decides what is published; log only says where each is.
	listed, err := git(dir, nil, slices.Concat([]string{"rev-list", "--objects"}, revisions, []string{"--"})...)
	if err != nil {
		return "", nil, err
	}
	places, err := findPlaces(dir, revisions)
	if err != nil {
		return "", nil, err
	}
	var ids []string
	paths := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(listed), "\n"), "\n") {
		if line == "" {
			continue
		}
		id, path, _ := strings.Cut(line, " ")
		if !objectID.MatchString(id) {
			return "", nil, fmt.Errorf("git rev-list printed %q", line)
		}
		ids = append(ids, id)
		paths[id] = path
	}
	objects, err := readObjects(dir, ids)
	if err != nil {
		return "", nil, err
	}
	files, commits := 0, 0
	for _, o := range objects {
		switch o.kind {
		case "commit":
			commits++
		case "blob":
			files++
		}
		if allowed[o.id] {
			continue
		}
		switch o.kind {
		case "commit":
			_, message, _ := bytes.Cut(o.data, []byte("\n\n"))
			for _, f := range publicscan.CommitMessage(message) {
				found = append(found, o.id[:12]+" "+f)
			}
		case "blob":
			at := places[o.id]
			if len(at) == 0 {
				at = []place{{"(commit unknown)", paths[o.id]}}
			}
			seen := map[string]bool{}
			for _, p := range at { // the oldest commit first
				if seen[p.path] {
					continue
				}
				seen[p.path] = true
				for _, f := range publicscan.File(p.path, o.data) {
					found = append(found, fmt.Sprintf("%.12s %s (version %.12s)", p.commit, f, o.id))
				}
			}
		case "tree": // the names in it are the paths of its files
		default:
			return "", nil, fmt.Errorf("%s is a %s", o.id, o.kind)
		}
	}
	return fmt.Sprintf("%d file versions in %d commits, %d problems", files, commits, len(found)), found, nil
}

var objectID = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// readAllowed reads the file of -allow. A line it does not understand is an
// error: it could be an ID that somebody relies on, or one without a reason.
func readAllowed(name string) (map[string]bool, error) {
	allowed := map[string]bool{}
	if name == "" {
		return allowed, nil
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, reason, _ := strings.Cut(line, " ")
		if !objectID.MatchString(id) || strings.TrimSpace(reason) == "" {
			return nil, fmt.Errorf("%s:%d: not a full object ID and a reason", name, i+1)
		}
		allowed[id] = true
	}
	return allowed, nil
}

// findPlaces returns the commits and paths at which each file version of the
// range appears, the oldest first. A merge counts against each parent.
func findPlaces(dir string, revisions []string) (map[string][]place, error) {
	args := slices.Concat([]string{"log", "--reverse", "--topo-order", "-m", "--root", "--raw", "-z", "--no-abbrev",
		"--no-renames", "--no-show-signature", "--no-notes", "--format=commit %H"}, revisions, []string{"--"})
	out, err := git(dir, nil, args...)
	if err != nil {
		return nil, err
	}
	places := map[string][]place{}
	commit := ""
	fields := strings.Split(string(out), "\x00")
	for i := 0; i < len(fields); i++ {
		// ":<mode> <mode> <id> <id> <status>", and the path in the next field.
		f := strings.TrimLeft(fields[i], "\n")
		if id, ok := strings.CutPrefix(f, "commit "); ok {
			commit = strings.TrimSpace(id)
			continue
		}
		if f == "" {
			continue
		}
		change := strings.Fields(f)
		if len(change) != 5 || !strings.HasPrefix(f, ":") || i+1 == len(fields) || commit == "" {
			return nil, fmt.Errorf("git log printed %q", f)
		}
		i++
		places[change[3]] = append(places[change[3]], place{commit, fields[i]})
	}
	return places, nil
}

type object struct {
	id, kind string
	data     []byte
}

// readObjects returns every object of ids, or an error.
func readObjects(dir string, ids []string) ([]object, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	out, err := git(dir, strings.NewReader(strings.Join(ids, "\n")+"\n"), "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(bytes.NewReader(out))
	objects := make([]object, 0, len(ids))
	for _, id := range ids {
		// "<id> <type> <size>", the content and a line end.
		header, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("git cat-file: %s: %w", id, err)
		}
		f := strings.Fields(header)
		if len(f) != 3 || f[0] != id {
			return nil, fmt.Errorf("git cat-file: %s: %q", id, strings.TrimSpace(header))
		}
		size, err := strconv.Atoi(f[2])
		if err != nil || size < 0 || size >= len(out) {
			return nil, fmt.Errorf("git cat-file: %s: size %q", id, f[2])
		}
		data := make([]byte, size+1)
		if _, err := io.ReadFull(r, data); err != nil || data[size] != '\n' {
			return nil, fmt.Errorf("git cat-file: %s ends early", id)
		}
		objects = append(objects, object{id, f[1], data[:size]})
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return nil, errors.New("git cat-file: more than was asked for")
	}
	return objects, nil
}

// git runs git, which must succeed and complain about nothing.
func git(dir string, stdin io.Reader, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"--no-pager", "--no-replace-objects", "-C", dir}, args...)...)
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if message := strings.TrimSpace(stderr.String()); err == nil && message != "" {
		err = errors.New(message)
	} else if err != nil && message != "" {
		err = fmt.Errorf("%w: %s", err, message)
	}
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return stdout.Bytes(), nil
}
