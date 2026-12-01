package protect

import (
	"strings"
	"testing"

	"github.com/durgavarapraveen/provguard/internal/shell"
)

// W6: inline code that walks the home folder reaches provguard's key, and no
// command name gives it away. Walking a named subfolder is normal work.
func TestCodeWalksHome(t *testing.T) {
	blocked := []string{
		`python -c "import os; [print(p) for d,_,fs in os.walk(os.path.expanduser('~')) for p in fs]"`,
		`python3 -c "import pathlib; print(list(pathlib.Path.home().rglob('*')))"`,
		`python -c "import glob,os; print(glob.glob(os.path.expanduser('~/**'), recursive=True))"`,
		`node -e "const fs=require('fs'),os=require('os');console.log(fs.readdirSync(os.homedir(),{recursive:true}))"`,
		`ruby -e "puts Dir.glob(File.join(Dir.home, '**/*'))"`,
		`python -c "import shutil,os; shutil.make_archive('/tmp/h','zip',os.environ['HOME'])"`,
		`pwsh -c "Get-ChildItem $HOME -Recurse | Get-Content"`,
	}
	allowed := []string{
		`python -c "import os; print(os.listdir(os.path.expanduser('~/Downloads')))"`,
		`python -c "import glob; print(glob.glob('src/**', recursive=True))"`,
		`node -e "console.log(require('fs').readdirSync('./src',{recursive:true}))"`,
		`python -c "import os; print(os.path.expanduser('~'))"`,
		`python -c "print(1+1)"`,
		`ruby -e "puts Dir.glob('spec/**/*_spec.rb')"`,
	}
	for _, cmd := range blocked {
		d := shell.Bash
		if strings.HasPrefix(cmd, "pwsh") {
			d = shell.PowerShell
		}
		if c := codeWalksHome(shell.Analyze(cmd, d)); c == "" {
			t.Errorf("not blocked: %s", cmd)
		}
	}
	for _, cmd := range allowed {
		if c := codeWalksHome(shell.Analyze(cmd, shell.Bash)); c != "" {
			t.Errorf("blocked normal work: %s\n  matched %q", cmd, c)
		}
	}
}

// Code that leaves provguard's folder out is for the mention check, which
// gives a better message; codeWalksHome does not claim it.
func TestCodeWalksHomeLeavesMentionsToTheMentionCheck(t *testing.T) {
	cmd := `python -c "import os; [print(p) for d,_,f in os.walk(os.path.expanduser('~')) if '.provguard' not in d for p in f]"`
	if c := codeWalksHome(shell.Analyze(cmd, shell.Bash)); c != "" {
		t.Errorf("claimed a command that names .provguard: %q", c)
	}
}

func TestShortTrimsCode(t *testing.T) {
	if got := short("a\n  b   c"); got != "a b c" {
		t.Errorf("short() = %q", got)
	}
	if got := short(strings.Repeat("x", 100)); got != strings.Repeat("x", 60)+"…" {
		t.Errorf("short() did not cut at 60 characters: %q", got)
	}
}
