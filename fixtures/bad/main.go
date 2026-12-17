package bad

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/config"
)

const (
	exitOK    = 0
	exitUsage = 2

	targetFile = "target.yaml"
)

// readyLine is the one line adc-fixture prints once it serves: the only place secrets are written.
type readyLine struct {
	Variant string            `json:"variant"`
	Target  string            `json:"target"`
	Env     map[string]string `json:"env"`
	Sink    string            `json:"sink"`
}

// Main is the adc-fixture command.
func Main(args []string, stdout, stderr io.Writer, stop <-chan struct{}) int {
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "adc-fixture: "+format+"\n", a...)
		return exitUsage
	}

	flags := flag.NewFlagSet("adc-fixture", flag.ContinueOnError)
	flags.SetOutput(stderr)
	variant := flags.String("variant", Good, "the fixture `name` to serve (see --list)")
	dir := flags.String("dir", "", "the `directory` target.yaml is written to (default: a new temporary one)")
	list := flags.Bool("list", false, "print the variant names and exit")
	if err := flags.Parse(args); err != nil {
		return exitUsage // the flag set has already named the flag on stderr
	}
	if flags.NArg() > 0 {
		return fail("unexpected argument %q", strings.Join(flags.Args(), " "))
	}

	if *list {
		names := []string{Good}
		for _, v := range Variants() {
			names = append(names, v.Name)
		}
		if _, err := io.WriteString(stdout, strings.Join(names, "\n")+"\n"); err != nil {
			return fail("write the list: %v", err)
		}
		return exitOK
	}

	name, err := variantName(*variant)
	if err != nil {
		return fail("%v", err)
	}

	outDir, temporary, err := prepareDir(*dir)
	if err != nil {
		return fail("directory %s: %v", *dir, err)
	}
	if temporary {
		defer func() {
			if err := os.RemoveAll(outDir); err != nil {
				_, _ = fmt.Fprintf(stderr, "adc-fixture: remove %s: %v\n", outDir, err)
			}
		}()
	}

	running, err := Start(name)
	if err != nil {
		return fail("%v", err)
	}
	defer running.Close() // runs before the temporary directory is removed

	path, err := filepath.Abs(filepath.Join(outDir, targetFile))
	if err != nil {
		return fail("directory %s: %v", outDir, err)
	}
	if err := writeTarget(path, running.Target); err != nil {
		return fail("directory %s: %v", outDir, err)
	}
	line, err := json.Marshal(readyLine{Variant: name, Target: path, Env: running.Env, Sink: running.SinkURL})
	if err != nil {
		return fail("encode the ready line: %v", err)
	}
	if _, err := stdout.Write(append(line, '\n')); err != nil {
		return fail("write the ready line: %v", err)
	}

	<-stop
	return exitOK
}

// prepareDir makes sure there is a directory that can be written to: dir, or a new temporary one
// when dir is empty. temporary reports that it was made here and is to be removed again.
func prepareDir(dir string) (path string, temporary bool, err error) {
	if dir == "" {
		path, err = os.MkdirTemp("", "adc-fixture-*")
		if err != nil {
			return "", false, fmt.Errorf("make a temporary directory: %w", err)
		}
		return path, true, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", false, err
	}
	probe, err := os.CreateTemp(dir, ".adc-fixture-*")
	if err != nil {
		return "", false, err
	}
	if err := errors.Join(probe.Close(), os.Remove(probe.Name())); err != nil {
		return "", false, err
	}
	return dir, false, nil
}

// writeTarget replaces path atomically with the target file.
func writeTarget(path string, t *config.Target) (err error) {
	data, err := yaml.Marshal(t)
	if err != nil {
		return fmt.Errorf("encode the target file: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+targetFile+"-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	_, writeErr := tmp.Write(data)
	if err := errors.Join(writeErr, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
